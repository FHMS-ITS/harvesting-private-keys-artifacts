"""One-command backfill core-hour estimator.

Given a formula config (+ `--set` overrides) and an optional `--from` msgpack, this
scans (Go `bn scan`), measures only the cells it has not cached (Rust `tools
measure-backfill-timing --cells`), and renders the estimate — caching the histogram
and every measured cell under `.estimator_cache/` so repeat runs (e.g. an offset
sweep) are near-free. Explicit `--histogram` / `--timing` bypass the cache for that
artifact. The `bn`/`tools` binaries are built incrementally into the repo build dir
on demand (a no-op when current), or taken verbatim from `--bn-bin`/`--tools-bin` /
`$BN_BIN`/`$BN_TOOLS_BIN` when given.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import TextIO

from . import feasible as feas
from . import overrides, report, runners, window
from .cache import Cache
from .controller import ControllerReport, bottleneck
from .model import (
    MEASURED_ON,
    MEASURED_ON_PARALLEL,
    TIMING_SCHEMA,
    Estimate,
    TimingTable,
    estimate,
    needed_sets,
)
from .progress import Ui

HISTOGRAM_SCHEMA = "bn.backfill.histogram/v1"
MISSLIST_SCHEMA = "bn.backfill.misslist/v1"
_REPO_ROOT = Path(__file__).resolve().parents[2]


class InputError(Exception):
    pass


def _validate_histogram(
    h: dict, *, want_curve: str | None, want_algo: str | None, source_normalized: bool, where: str
) -> dict:
    if h.get("schema") != HISTOGRAM_SCHEMA:
        raise InputError(f"{where}: schema {h.get('schema')!r} != {HISTOGRAM_SCHEMA!r}")
    if h.get("truncated"):
        raise InputError(f"{where} is truncated (scan stopped before EOF); re-scan to completion.")
    if want_curve is not None and h.get("curve") != want_curve:
        raise InputError(f"--curve {want_curve} != histogram curve {h.get('curve')!r}")
    if want_algo is not None and h.get("algo") != want_algo:
        raise InputError(f"--algo {want_algo} != histogram algo {h.get('algo')!r}")
    if bool(h.get("normalized")) != source_normalized:
        raise InputError(
            f"--normalized {source_normalized} != histogram normalized {h.get('normalized')!r}; "
            "the scan recorded the source orientation"
        )
    total_pk = sum(int(v) for v in h["hist"].values())
    total_sig = sum(int(k) * int(v) for k, v in h["hist"].items())
    if total_pk != h.get("pubkeys") or total_sig != h.get("signatures"):
        raise InputError(
            f"{where}: self-check failed: hist totals ({total_pk} pubkeys, {total_sig} sigs) "
            f"!= header ({h.get('pubkeys')}, {h.get('signatures')})"
        )
    return h


def _scan_phase(args, cache: Cache, ui: Ui, source_normalized: bool) -> dict:
    if args.histogram:
        ui.line("Scan: explicit histogram")
        return json.loads(Path(args.histogram).read_bytes())
    if not args.msgpack:
        raise InputError("one of --from <msgpack> or --histogram is required")
    st = os.stat(args.msgpack)
    key = {
        "path": os.path.abspath(args.msgpack),
        "size": st.st_size,
        "mtime_ns": st.st_mtime_ns,
        "normalized": source_normalized,
        "curve": args.curve or "",
        "algo": args.algo or "",
    }
    hit = cache.histogram_lookup(key)
    if hit is not None:
        ui.cached("Scan")
        return json.loads(hit.read_bytes())
    bn = runners.ensure_bin(
        "bn",
        explicit=args.bn_bin,
        env_var="BN_BIN",
        build_argv=["go", "build", "-o", str(_REPO_ROOT / "bn"), "./cmd/bn"],
        build_cwd=_REPO_ROOT,
        build_output=_REPO_ROOT / "bn",
        announce=ui.line,
    )
    tmp = Path(args.cache_dir) / "_scan.tmp.json"
    with ui.scan_bar() as update:
        runners.run_scan(
            bn,
            msgpack=args.msgpack,
            normalized=source_normalized,
            out=tmp,
            curve=args.curve,
            algo=args.algo,
            on_progress=update,
        )
    cache.histogram_store(key, tmp)
    return json.loads(tmp.read_bytes())


def _measure_phase(
    args, cache, cfg, merged_path, histogram, curve, algo, source_normalized, basis, ui
) -> TimingTable:
    if args.timing:
        ui.line("Measure: explicit timing")
        return TimingTable.load_path(args.timing)

    rc = cfg.resolve(curve, algo)
    reduction, rparams = rc.reduction, rc.reduction_params
    cells, sizes = needed_sets(
        histogram, cfg, curve, algo, source_normalized, args.current_watermark
    )

    def lookup_cell(cell):
        return cache.cell_lookup(
            curve=curve,
            algo=algo,
            reduction=reduction,
            reduction_params=rparams,
            canonical=feas.canonical_cell_string(cell, source_normalized),
            reps=args.reps,
            basis=basis,
        )

    miss_cells = [c for c in cells if lookup_cell(c) is None]
    miss_sizes = sorted(
        s
        for s in sizes
        if cache.overhead_lookup(
            curve=curve, algo=algo, snapshot_size=s, reps=args.reps, basis=basis
        )
        is None
    )

    if miss_cells or miss_sizes:
        misslist = {
            "schema": MISSLIST_SCHEMA,
            "cells": [feas.coord_dict(c, source_normalized) for c in miss_cells],
            "overhead_sizes": miss_sizes,
        }
        ml_path = Path(args.cache_dir) / "_misslist.json"
        ml_path.write_text(json.dumps(misslist))
        tools = runners.ensure_bin(
            "tools",
            explicit=args.tools_bin,
            env_var="BN_TOOLS_BIN",
            build_argv=[
                "cargo",
                "build",
                "--release",
                "-p",
                "tools",
                "--manifest-path",
                str(_REPO_ROOT / "rust" / "Cargo.toml"),
            ],
            build_cwd=_REPO_ROOT,
            build_output=_REPO_ROOT / "rust" / "target" / "release" / "tools",
            announce=ui.line,
        )
        out = Path(args.cache_dir) / "_timing.tmp.json"
        with ui.spinner(f"Measure: {len(miss_cells)} cells, {len(miss_sizes)} overhead ({basis})"):
            runners.run_measure(
                tools,
                config=merged_path,
                curve=curve,
                algo=algo,
                reduction=reduction,
                reduction_params=rparams,
                reps=args.reps,
                jobs=args.jobs,
                cells=ml_path,
                out=out,
            )
        table = json.loads(out.read_bytes())
        cache.cell_upsert_many([
            {
                "curve": curve,
                "algo": algo,
                "reduction": reduction,
                "reduction_params": rparams,
                "canonical": _timing_key(c),
                "reps": args.reps,
                "basis": basis,
                "t_full_seconds": c["t_full_seconds"],
            }
            for c in table["cells"]
        ])
        cache.overhead_upsert_many([
            {
                "curve": curve,
                "algo": algo,
                "snapshot_size": o["snapshot_size"],
                "reps": args.reps,
                "basis": basis,
                "t_overhead_seconds": o["t_overhead_seconds"],
            }
            for o in table["per_job_overhead"]
        ])
    else:
        ui.cached("Measure")

    measured_on = MEASURED_ON if basis == "floor" else MEASURED_ON_PARALLEL
    cell_rows = []
    for c in cells:
        coord = feas.coord_dict(c, source_normalized)
        coord["t_full_seconds"] = lookup_cell(c)
        cell_rows.append(coord)
    overhead_rows = [
        {
            "snapshot_size": s,
            "t_overhead_seconds": cache.overhead_lookup(
                curve=curve, algo=algo, snapshot_size=s, reps=args.reps, basis=basis
            ),
        }
        for s in sorted(sizes)
    ]
    return TimingTable({
        "schema": TIMING_SCHEMA,
        "curve": curve,
        "algo": algo,
        "reduction": reduction,
        "reduction_params": rparams,
        "units": "seconds",
        "provenance": {
            "measured_on": measured_on,
            "reps": args.reps,
            "openblas_threads": None,
            "jobs": args.jobs,
        },
        "per_job_overhead": overhead_rows,
        "cells": cell_rows,
    })


def _timing_key(cell_dict: dict) -> str:
    off = cell_dict.get("bias_offset")
    off_s = "-" if off is None else str(off)

    def b(x):
        return "true" if x else "false"

    return (
        f"{cell_dict['bias_type']}|{cell_dict['bias_position']}|{off_s}|"
        f"{cell_dict['bias_size']}|{cell_dict['signature_count']}|"
        f"{b(cell_dict['normalized'])}|{b(cell_dict['eliminate_alpha'])}|"
        f"{b(cell_dict['centering'])}|{b(cell_dict['reconcile_orientation'])}"
    )


def _controller_report(args, histogram: dict, est: Estimate) -> ControllerReport | None:
    rates = (args.ingest_rate, args.relay_rate, args.result_rate)
    given = [r for r in rates if r is not None]
    if not given:
        return None
    if len(given) != len(rates):
        raise InputError(
            "--ingest-rate/--relay-rate/--result-rate are all-or-none: give all three "
            "for the controller-plane check, or none to skip it "
            f"(got {len(given)} of {len(rates)})"
        )
    return bottleneck(
        total_signatures=int(histogram["signatures"]),
        firing_pubkeys=est.firing_pubkeys,
        total_attempts=est.total_attempts,
        ingest_rate=args.ingest_rate,
        relay_rate=args.relay_rate,
        result_rate=args.result_rate,
    )


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="backfill-estimate", description=__doc__)
    p.add_argument("--config", required=True, help="formula params.json")
    p.add_argument(
        "--set",
        action="append",
        default=[],
        dest="sets",
        metavar="dotted.path=value",
        help="override a config field (repeatable); JSON-typed value",
    )
    p.add_argument("--from", dest="msgpack", help="msgpack to scan into a histogram")
    p.add_argument(
        "--curve", help="curve (e.g. SECP256K1); inferred from --from filename if omitted"
    )
    p.add_argument("--algo", help="ECDSA|SCHNORR; inferred from --from filename if omitted")
    p.add_argument(
        "--normalized",
        required=True,
        choices=["true", "false"],
        help="source orientation (true=low_s/even-Y); selects the zero prefix/suffix band",
    )
    p.add_argument(
        "--current-watermark", type=int, default=0, help="per-source watermark (default 0)"
    )
    p.add_argument(
        "--window-mode",
        choices=list(window.MODES),
        default=window.NONE,
        help="targeting window plan applied to every fired cell; default none "
        "(oldest-N single window). step/tile/slide multiply each cell by its window count",
    )
    p.add_argument(
        "--stride",
        type=int,
        default=0,
        help="stride for --window-mode step (>= 2); forbidden for the other modes",
    )
    p.add_argument(
        "--workers", type=int, required=True, help="fleet instance count, for wall-clock"
    )
    p.add_argument("--ingest-rate", type=float, help="measured ingest sigs/s")
    p.add_argument("--relay-rate", type=float, help="measured relay jobs/s")
    p.add_argument("--result-rate", type=float, help="measured result-handler attempts/s")
    p.add_argument(
        "--jobs", type=int, default=os.cpu_count() or 1, help="measure concurrency (1=floor)"
    )
    p.add_argument("--reps", type=int, default=5, help="measure min-of-reps count")
    p.add_argument("--histogram", help="bypass: use this histogram.json (skip scan/cache)")
    p.add_argument("--timing", help="bypass: use this timing table (skip measure/cache)")
    p.add_argument("--bn-bin", help="path to a prebuilt bn binary (else $BN_BIN, else auto-built)")
    p.add_argument(
        "--tools-bin",
        help="path to a prebuilt tools binary (else $BN_TOOLS_BIN, else auto-built)",
    )
    p.add_argument("--cache-dir", default=".estimator_cache", help="cache directory")
    p.add_argument(
        "--latex",
        action="store_true",
        help="render booktabs LaTeX table fragments instead of the plain-text report",
    )
    p.add_argument("--no-progress", action="store_true", help="disable progress bars (CI/tests)")
    return p


def main(argv: list[str] | None = None, stream: TextIO | None = None) -> int:
    stream = stream if stream is not None else sys.stdout
    args = _build_parser().parse_args(argv)

    if args.workers <= 0:
        raise InputError(f"--workers must be > 0, got {args.workers}")
    if args.jobs < 1:
        raise InputError(f"--jobs must be >= 1, got {args.jobs}")
    if args.reps < 1:
        raise InputError(f"--reps must be >= 1, got {args.reps}")
    try:
        window.validate_traversal(args.window_mode, args.stride)
    except window.WindowError as e:
        raise InputError(str(e)) from e

    source_normalized = args.normalized == "true"
    basis = "floor" if args.jobs == 1 else "contended"
    ui = Ui(enabled=not args.no_progress)
    cache = Cache(args.cache_dir)

    merged = overrides.apply_sets(json.loads(Path(args.config).read_bytes()), args.sets)
    merged_bytes = json.dumps(merged, indent=2).encode()
    cfg = feas.Config.load_bytes(merged_bytes)
    merged_path = Path(args.cache_dir) / "merged-params.json"
    merged_path.write_bytes(merged_bytes)

    histogram = _scan_phase(args, cache, ui, source_normalized)
    histogram = _validate_histogram(
        histogram,
        want_curve=args.curve,
        want_algo=args.algo,
        source_normalized=source_normalized,
        where=(args.histogram or "scanned histogram"),
    )
    curve, algo = histogram["curve"], histogram["algo"]

    timing = _measure_phase(
        args, cache, cfg, merged_path, histogram, curve, algo, source_normalized, basis, ui
    )
    if timing.curve != curve:
        raise InputError(f"timing-table curve {timing.curve!r} != histogram curve {curve!r}")
    if timing.algo != algo:
        raise InputError(f"timing-table algo {timing.algo!r} != histogram algo {algo!r}")

    est = estimate(
        histogram,
        cfg,
        timing,
        curve,
        algo,
        source_normalized,
        args.current_watermark,
        mode=args.window_mode,
        stride=args.stride,
    )
    ctrl = _controller_report(args, histogram, est)
    renderer = report.render_latex if args.latex else report.render
    renderer(
        est,
        ctrl,
        histogram,
        curve,
        source_normalized,
        args.workers,
        stream,
        measured_on=timing.measured_on,
        jobs=timing.jobs,
        window_mode=args.window_mode,
        stride=args.stride,
    )
    cache.close()
    return 0
