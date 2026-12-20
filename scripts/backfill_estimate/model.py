from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from . import feasible as feas
from . import window

TIMING_SCHEMA = "bn.backfill.timing/v1"
MEASURED_ON = "idle-fleet-down-min-of-reps"
MEASURED_ON_PARALLEL = "parallel-contended-min-of-reps"
ACCEPTED_MARKERS = {MEASURED_ON, MEASURED_ON_PARALLEL}


class MissingTimingCellError(Exception):
    pass


class MissingOverheadError(Exception):
    pass


class TimingError(Exception):
    pass


def _bool(b: bool) -> str:
    return "true" if b else "false"


def _timing_key(cell_dict: dict) -> str:
    off = cell_dict.get("bias_offset")
    off_s = "-" if off is None else str(off)
    return (
        f"{cell_dict['bias_type']}|{cell_dict['bias_position']}|{off_s}|"
        f"{cell_dict['bias_size']}|{cell_dict['signature_count']}|"
        f"{_bool(cell_dict['normalized'])}|{_bool(cell_dict['eliminate_alpha'])}|"
        f"{_bool(cell_dict['centering'])}|{_bool(cell_dict['reconcile_orientation'])}"
    )


class TimingTable:
    def __init__(self, data: dict):
        if data.get("schema") != TIMING_SCHEMA:
            raise TimingError(f"timing table schema {data.get('schema')!r} != {TIMING_SCHEMA!r}")
        prov = data.get("provenance", {})
        self.measured_on = prov.get("measured_on")
        if self.measured_on not in ACCEPTED_MARKERS:
            raise TimingError(
                f"timing table measured_on {self.measured_on!r} not in "
                f"{sorted(ACCEPTED_MARKERS)!r}; the measurement provenance is unrecognised"
            )
        self.jobs = prov.get("jobs")
        self.curve = data["curve"]
        self.algo = data["algo"]
        self.reduction = data["reduction"]
        self._cells: dict[str, float] = {}
        for c in data["cells"]:
            t = c.get("t_full_seconds")
            if not isinstance(t, (int, float)) or isinstance(t, bool) or t <= 0:
                raise TimingError(f"cell [{_timing_key(c)}] has non-positive t_full_seconds {t!r}")
            self._cells[_timing_key(c)] = float(t)
        self._overhead: dict[int, float] = {}
        for o in data["per_job_overhead"]:
            t = o.get("t_overhead_seconds")
            if not isinstance(t, (int, float)) or isinstance(t, bool) or t <= 0:
                raise TimingError(
                    f"overhead snapshot_size {o.get('snapshot_size')} has non-positive time {t!r}"
                )
            self._overhead[int(o["snapshot_size"])] = float(t)

    @classmethod
    def load_path(cls, path: str) -> TimingTable:
        return cls(json.loads(Path(path).read_bytes()))

    def lookup(self, cell: feas.Cell, source_normalized: bool) -> float:
        key = feas.canonical_cell_string(cell, source_normalized)
        try:
            return self._cells[key]
        except KeyError as e:
            raise MissingTimingCellError(
                f"no t_full for cell [{key}] in timing table "
                f"({self.curve}/{self.algo}/{self.reduction})"
            ) from e

    def overhead(self, snapshot_size: int) -> float:
        try:
            return self._overhead[snapshot_size]
        except KeyError as e:
            raise MissingOverheadError(
                f"no per-job overhead measured for snapshot size {snapshot_size}"
            ) from e


def class_name(cell: feas.Cell) -> str:
    bt = "zero" if cell.bias_type == feas.BIAS_TYPE_ZERO else "common"
    if cell.bias_position == feas.BIAS_POSITION_PREFIX:
        return f"{bt}-prefix"
    if cell.bias_position == feas.BIAS_POSITION_SUFFIX:
        return f"{bt}-suffix"
    return f"{bt}-offset"


@dataclass
class ClassStat:
    core_hours: float = 0.0
    attempts: int = 0


@dataclass
class Estimate:
    fleet_core_hours: float
    total_attempts: int
    firing_pubkeys: int
    per_class: dict[str, ClassStat] = field(default_factory=dict)
    per_count: dict[int, dict] = field(default_factory=dict)


def estimate(
    histogram: dict,
    cfg: feas.Config,
    timing: TimingTable,
    curve: str,
    algo: str,
    source_normalized: bool,
    watermark: int = 0,
    mode: str = window.NONE,
    stride: int = 0,
) -> Estimate:
    rc = cfg.resolve(curve, algo)
    fleet_seconds = 0.0
    total_attempts = 0
    firing_pubkeys = 0
    per_class: dict[str, ClassStat] = {}
    per_count: dict[int, dict] = {}

    cap = feas.max_cap(rc)
    feasible_memo: dict[int, list] = {}

    def feasible_for(n_clamped: int) -> list:
        cells = feasible_memo.get(n_clamped)
        if cells is None:
            cells = feas.feasible(rc, source_normalized, watermark, n_clamped)
            feasible_memo[n_clamped] = cells
        return cells

    for n_str, count_pubkeys in histogram["hist"].items():
        n = int(n_str)
        cells = feasible_for(min(n, cap))
        if not cells:
            continue
        firing_pubkeys += count_pubkeys
        snapshot_size = max(c.signature_count for c in cells)
        per_pubkey = timing.overhead(snapshot_size)
        attempts_per_pubkey = 0
        for c in cells:
            t = timing.lookup(c, source_normalized)
            w = window.count_windows(mode, n, c.signature_count, stride)
            per_pubkey += w * t
            attempts_per_pubkey += w
            cls = per_class.setdefault(class_name(c), ClassStat())
            cls.core_hours += count_pubkeys * w * t / 3600.0
            cls.attempts += count_pubkeys * w
            total_attempts += count_pubkeys * w
        fleet_seconds += count_pubkeys * per_pubkey
        per_count[n] = {
            "pubkeys": count_pubkeys,
            "cells": len(cells),
            "attempts_per_pubkey": attempts_per_pubkey,
            "per_pubkey_seconds": per_pubkey,
        }

    return Estimate(
        fleet_core_hours=fleet_seconds / 3600.0,
        total_attempts=total_attempts,
        firing_pubkeys=firing_pubkeys,
        per_class=per_class,
        per_count=per_count,
    )


def needed_sets(
    histogram: dict,
    cfg: feas.Config,
    curve: str,
    algo: str,
    source_normalized: bool,
    watermark: int = 0,
) -> tuple[list, set[int]]:
    rc = cfg.resolve(curve, algo)
    cap = feas.max_cap(rc)
    by_canon: dict[str, object] = {}
    sizes: set[int] = set()
    memo: dict[int, list] = {}
    for n_str in histogram["hist"]:
        n_eff = min(int(n_str), cap)
        cells = memo.get(n_eff)
        if cells is None:
            cells = feas.feasible(rc, source_normalized, watermark, n_eff)
            memo[n_eff] = cells
        if not cells:
            continue
        sizes.add(max(c.signature_count for c in cells))
        for c in cells:
            by_canon[feas.canonical_cell_string(c, source_normalized)] = c
    return list(by_canon.values()), sizes
