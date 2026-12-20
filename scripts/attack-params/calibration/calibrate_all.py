#!/usr/bin/env python3
"""Calibrate every (algo, curve, bias-class) cell in one run and emit the
scheduler's `config/attack-params.json`.

For each cell it invokes `tools calibrate` (single-threaded, one process per cell) at the cell's starting `min_bias` floor. One invocation runs the
tool's whole count search — up to ~`--trials` (100) BKZ reductions at the winning
count — so `--cap` is the budget for that *entire per-cell calibration*, NOT per
reduction. If a cell doesn't finish within `--cap` (a **timeout**) or fails the
100% bar (a **recovery-failure**), it **escalates**: it retries at `min_bias + 1`,
`+ 2`, … until it recovers, and the config records the `min_bias` that actually
worked with its calibrated `bias_loss`. The output labels each
escalation timeout vs recovery-failure: a timeout means `--cap` was too short
(raise it); a recovery-failure means the bias was genuinely too low. Because a
low-bias cell needs a large signature count (high lattice dimension) and thus
~100 slow reductions, `--cap` defaults to 300 s; a tighter cap pushes floors up.

Matrix (mirrors the summary the two legacy scripts produced):
  * ECDSA — the four active Weierstrass curves (brainpool deprecated as an active
    target). 256-bit curves get end cells + a step-8 offset grid; the two large
    curves get end cells only (offsets are high-dim and excluded), starting at
    `--large-min-bias` (default 8).
  * SCHNORR — secp256k1 only (BIP340's SHA-256 challenge caps attackable unknown
    bits at 256, so >256-bit Schnorr never recovers).
  * EDDSA — Ed25519 (end + offsets) and Ed448 (large: end only). Raw-only, no
    normalized fold.

Nothing is guessed: a cell that never recovers up to `--max-min-bias` is reported
unscheduled and omitted from the config (no fabricated `bias_loss`). Run
`--dry-run` first to print the full job list without executing.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Optional, Union

NBITS = {
    "SECP256K1": 256,
    "SECP256R1": 256,
    "SECP384R1": 384,
    "SECP521R1": 521,
    "edwards25519": 253,
    "edwards448": 446,
}

WEIERSTRASS_ALL = [
    "SECP256K1",
    "SECP256R1",
    "SECP384R1",
    "SECP521R1",
]

CURVES_BY_ALGO = {
    "ECDSA": WEIERSTRASS_ALL,
    "SCHNORR": ["SECP256K1"],
    "EDDSA": ["edwards25519", "edwards448"],
}

ALGO_ORDER = ["ECDSA", "SCHNORR", "EDDSA"]
CURVE_ORDER = WEIERSTRASS_ALL + ["edwards25519", "edwards448"]
CONFIG_CURVE_ORDER = [c.upper() for c in CURVE_ORDER]

END_KEY_ORDER = [
    "zero_prefix",
    "zero_suffix",
    "common_prefix",
    "common_suffix",
    "zero_prefix_normalized",
    "zero_suffix_normalized",
]

END_FLOOR_SMALL = 6
END_FLOOR_LARGE = 8
OFFSET_FLOOR = 16
OFFSET_STEP = 8
OFFSET_MAX = 232

SINGLE_THREAD_ENV = {
    "OMP_NUM_THREADS": "1",
    "OPENBLAS_NUM_THREADS": "1",
    "GOTO_NUM_THREADS": "1",
    "RAYON_NUM_THREADS": "1",
}


def is_large(curve: str) -> bool:
    return NBITS[curve] > 256


@dataclasses.dataclass(frozen=True)
class Cell:
    algo: str
    curve: str
    bias_type: str
    bias_position: str
    normalized: bool
    bias_offset: Optional[int]
    start_min_bias: int

    @property
    def nbits(self) -> int:
        return NBITS[self.curve]

    @property
    def kind(self) -> str:
        return "offset" if self.bias_position == "offset" else "end"

    def bias_class_arg(self) -> str:
        if self.bias_position == "offset":
            return f"{self.bias_type}-offset"
        return f"{self.bias_type}-{self.bias_position}"

    def label(self) -> str:
        orient = "norm" if self.normalized else "raw"
        pos = f"offset{self.bias_offset}" if self.kind == "offset" else self.bias_position
        return f"{self.algo}/{self.curve}/{self.bias_type}-{pos}/{orient}"

    def calibrate_args(
        self, min_bias: int, reduction: str, block_size: int, trials: int, seed: int
    ) -> list[str]:
        args = [
            "--algo",
            self.algo,
            "--curve",
            self.curve,
            "--bias-class",
            self.bias_class_arg(),
            "--min-bias",
            str(min_bias),
            "--reduction",
            reduction,
            "--block-size",
            str(block_size),
            "--trials",
            str(trials),
            "--seed",
            str(seed),
        ]
        if self.kind == "offset":
            args += ["--offsets", str(self.bias_offset)]
        args += ["--normalized"] if self.normalized else ["--no-normalized"]
        return args


def build_cells(
    algos: list[str],
    large_min_bias: int = END_FLOOR_LARGE,
    end_floor_small: int = END_FLOOR_SMALL,
    offset_floor: int = OFFSET_FLOOR,
    offset_step: int = OFFSET_STEP,
    offset_max: int = OFFSET_MAX,
) -> list[Cell]:
    cells: list[Cell] = []
    for algo in algos:
        weierstrass = algo in ("ECDSA", "SCHNORR")
        for curve in CURVES_BY_ALGO[algo]:
            large = is_large(curve)
            end_floor = large_min_bias if large else end_floor_small

            for bias_type in ("zero", "common"):
                for bias_position in ("prefix", "suffix"):
                    cells.append(
                        Cell(algo, curve, bias_type, bias_position, False, None, end_floor)
                    )
                    if weierstrass and bias_type == "zero":
                        cells.append(
                            Cell(algo, curve, bias_type, bias_position, True, None, end_floor)
                        )

            if not large:
                for offset in range(offset_step, offset_max + 1, offset_step):
                    for bias_type in ("zero", "common"):
                        cells.append(
                            Cell(algo, curve, bias_type, "offset", False, offset, offset_floor)
                        )
    return cells


@dataclasses.dataclass
class RunConfig:
    tools_bin: str
    cap: int
    trials: int
    reduction: str
    block_size: int
    max_min_bias: int
    seed_base: int


@dataclasses.dataclass
class Result:
    cell: Cell
    min_bias: int
    record: dict
    attempts: list = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class Unscheduled:
    cell: Cell
    attempts: list


class CalibrateError(RuntimeError):
    pass


def classify(returncode: int, stderr: str) -> str:
    if returncode == 0:
        return "ok"
    if "FAILED" in stderr and "cell(s)" in stderr:
        return "escalate"
    return "error"


def parse_record(stdout: str) -> dict:
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        raise CalibrateError("tools calibrate produced no record on stdout")
    rec = json.loads(lines[-1])
    for field in ("curve", "algo", "bias_type", "bias_position", "normalized", "bias_loss"):
        if field not in rec:
            raise CalibrateError(f"record missing required field {field!r}: {rec}")
    return rec


def run_attempt(tools_bin: str, args: list[str], cap: int) -> tuple[str, object]:
    try:
        proc = subprocess.run(
            [tools_bin, "calibrate", *args],
            capture_output=True,
            text=True,
            timeout=cap,
            env={**os.environ, **SINGLE_THREAD_ENV},
        )
    except subprocess.TimeoutExpired:
        return ("escalate", "timeout")

    action = classify(proc.returncode, proc.stderr)
    if action == "ok":
        return ("ok", parse_record(proc.stdout))
    if action == "escalate":
        return ("escalate", "recovery-failure")
    raise CalibrateError(
        f"tools calibrate failed unexpectedly (rc={proc.returncode}):\n{proc.stderr.strip()}"
    )


def default_attempt(cell: Cell, min_bias: int, cfg: RunConfig, seed: int) -> tuple[str, object]:
    args = cell.calibrate_args(min_bias, cfg.reduction, cfg.block_size, cfg.trials, seed)
    return run_attempt(cfg.tools_bin, args, cfg.cap)


def run_cell(
    cell: Cell,
    cfg: RunConfig,
    seed: int,
    attempt: Callable[[Cell, int, RunConfig, int], tuple[str, object]] = default_attempt,
) -> Union[Result, Unscheduled]:
    ceiling = min(cfg.max_min_bias, cell.nbits - 1)
    reasons: list = []
    min_bias = cell.start_min_bias
    while min_bias <= ceiling:
        kind, payload = attempt(cell, min_bias, cfg, seed)
        if kind == "ok":
            return Result(cell, min_bias, payload, reasons)
        reasons.append((min_bias, payload))
        min_bias += 1
    return Unscheduled(cell, reasons)


def summarize_attempts(attempts: list) -> str:
    by_reason: dict = {}
    for min_bias, reason in attempts:
        by_reason.setdefault(reason, []).append(min_bias)
    parts = []
    for reason in ("timeout", "recovery-failure"):
        biases = by_reason.get(reason)
        if not biases:
            continue
        span = f"mb{min(biases)}" if len(biases) == 1 else f"mb{min(biases)}-{max(biases)}"
        parts.append(f"{span} {reason}" + (f" ×{len(biases)}" if len(biases) > 1 else ""))
    return ", ".join(parts)


def end_class_key(bias_type: str, bias_position: str, normalized: bool) -> str:
    base = f"{bias_type}_{bias_position}"
    return f"{base}_normalized" if normalized else base


def aggregate(results: list[Result], block_size: int) -> dict:
    curves: dict = {}
    for r in results:
        c = r.cell
        cs = curves.setdefault(
            c.curve.upper(),
            {
                "reduction": "bkz",
                "reduction_params": {"block_size": block_size},
                "algos": {},
            },
        )
        algo = cs["algos"].setdefault(c.algo, {"end": {}, "offset": None})
        loss = r.record["bias_loss"]

        if c.kind == "end":
            key = end_class_key(c.bias_type, c.bias_position, c.normalized)
            algo["end"][key] = {"bias_loss": loss, "min_bias": r.min_bias}
        else:
            if algo["offset"] is None:
                algo["offset"] = {"step": OFFSET_STEP, "zero": None, "common": None}
            slot = algo["offset"][c.bias_type]
            if slot is None:
                algo["offset"][c.bias_type] = {"bias_loss": loss, "min_bias": r.min_bias}
            else:
                slot["bias_loss"] = max(slot["bias_loss"], loss)
                slot["min_bias"] = max(slot["min_bias"], r.min_bias)

    return {"curves": curves}


def canonicalize(config: dict) -> dict:
    out_curves: dict = {}
    for curve in CONFIG_CURVE_ORDER:
        if curve not in config["curves"]:
            continue
        cs = config["curves"][curve]
        out_algos: dict = {}
        for algo in ALGO_ORDER:
            if algo not in cs["algos"]:
                continue
            a = cs["algos"][algo]
            out_end = {k: a["end"][k] for k in END_KEY_ORDER if k in a["end"]}
            out_algo = {"end": out_end}
            if a.get("offset") is not None:
                off = a["offset"]
                out_off = {"step": off["step"]}
                for bt in ("zero", "common"):
                    if off.get(bt) is not None:
                        out_off[bt] = off[bt]
                out_algo["offset"] = out_off
            out_algos[algo] = out_algo
        out_curves[curve] = {
            "reduction": cs["reduction"],
            "reduction_params": cs["reduction_params"],
            "algos": out_algos,
        }
    return {"curves": out_curves}


def write_config(config: dict, path: Path) -> None:
    path.write_text(json.dumps(config, indent=2) + "\n")


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    p.add_argument("--algos", nargs="+", default=ALGO_ORDER, choices=ALGO_ORDER)
    p.add_argument("--jobs", "-j", type=int, default=200, help="parallel cells (default 200)")
    p.add_argument(
        "--cap",
        type=int,
        default=300,
        help="per-attempt (per cell, per min_bias) wall-clock cap in seconds; one attempt runs ~trials reductions, so this is NOT per reduction. Too low -> low-bias cells time out and escalate. Default 300",
    )
    p.add_argument(
        "--large-min-bias",
        type=int,
        default=END_FLOOR_LARGE,
        help="starting min_bias for large curves (default 8)",
    )
    p.add_argument(
        "--max-min-bias",
        type=int,
        default=64,
        help="escalation ceiling; clamped to nbits-1 (default 64)",
    )
    p.add_argument(
        "--trials", type=int, default=100, help="planted bundles per candidate count (default 100)"
    )
    p.add_argument("--reduction", default="bkz")
    p.add_argument("--block-size", type=int, default=20)
    p.add_argument(
        "--seed", type=int, default=0, help="base RNG seed; each cell gets a distinct seed"
    )
    p.add_argument("--tools-bin", default="./rust/target/release/tools")
    p.add_argument("--config-out", type=Path, default=Path("config/attack-params.json"))
    p.add_argument(
        "--results-out",
        type=Path,
        default=None,
        help="optional path to dump the merged LossRecord JSONL",
    )
    p.add_argument(
        "--dry-run", action="store_true", help="print the job matrix and exit without running"
    )
    return p.parse_args(argv)


def print_dry_run(cells: list[Cell]) -> None:
    print(f"{len(cells)} cells:")
    for i, c in enumerate(sorted(cells, key=_cell_sort_key)):
        off = "" if c.bias_offset is None else f" off={c.bias_offset}"
        print(f"  seed={i:<4} start_mb={c.start_min_bias:<3} {c.label()}{off}")


def _cell_sort_key(c: Cell) -> tuple:
    return (
        ALGO_ORDER.index(c.algo),
        CURVE_ORDER.index(c.curve),
        c.kind,
        c.bias_type,
        c.bias_position,
        c.bias_offset if c.bias_offset is not None else -1,
        c.normalized,
    )


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    cells = build_cells(args.algos, large_min_bias=args.large_min_bias)
    cells = sorted(cells, key=_cell_sort_key)

    if args.dry_run:
        print_dry_run(cells)
        return 0

    if not Path(args.tools_bin).exists():
        print(
            f"error: tools binary not found at {args.tools_bin} (build it: cargo build --release -p tools)",
            file=sys.stderr,
        )
        return 2

    cfg = RunConfig(
        tools_bin=args.tools_bin,
        cap=args.cap,
        trials=args.trials,
        reduction=args.reduction,
        block_size=args.block_size,
        max_min_bias=args.max_min_bias,
        seed_base=args.seed,
    )

    print(
        f"calibrating {len(cells)} cells | jobs={args.jobs} cap={args.cap}s "
        f"large_min_bias={args.large_min_bias} -> {args.config_out}",
        file=sys.stderr,
    )

    results: list[Result] = []
    unscheduled: list[Unscheduled] = []
    done = 0
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futs = {
            pool.submit(run_cell, cell, cfg, args.seed + i): cell for i, cell in enumerate(cells)
        }
        for fut in as_completed(futs):
            outcome = fut.result()
            done += 1
            tag = f"[{done}/{len(cells)}]"
            if isinstance(outcome, Result):
                results.append(outcome)
                if outcome.attempts:
                    print(
                        f"  {tag} mb{outcome.cell.start_min_bias}->mb{outcome.min_bias} "
                        f"{outcome.cell.label()}  ({summarize_attempts(outcome.attempts)})",
                        file=sys.stderr,
                    )
            else:
                unscheduled.append(outcome)
                ceiling = min(cfg.max_min_bias, outcome.cell.nbits - 1)
                print(
                    f"  {tag} UNSCHEDULED mb{outcome.cell.start_min_bias}..mb{ceiling} "
                    f"{outcome.cell.label()}  ({summarize_attempts(outcome.attempts)})",
                    file=sys.stderr,
                )

    if args.results_out is not None:
        args.results_out.write_text(
            "".join(json.dumps({**r.record, "min_bias": r.min_bias}) + "\n" for r in results)
        )

    config = canonicalize(aggregate(results, block_size=args.block_size))
    write_config(config, args.config_out)

    escalated = [r for r in results if r.attempts]
    at_floor = len(results) - len(escalated)
    all_attempts = [a for r in results for a in r.attempts]
    all_attempts += [a for u in unscheduled for a in u.attempts]
    n_timeout = sum(1 for _, reason in all_attempts if reason == "timeout")
    n_recovery = sum(1 for _, reason in all_attempts if reason == "recovery-failure")

    print(
        f"\nwrote {args.config_out}: {len(results)} scheduled "
        f"({at_floor} at floor, {len(escalated)} escalated), "
        f"{len(unscheduled)} unscheduled",
        file=sys.stderr,
    )
    print(
        f"failed attempts across all cells: {n_timeout} timeout "
        f"(raise --cap), {n_recovery} recovery-failure (bias genuinely too low)",
        file=sys.stderr,
    )
    if unscheduled:
        print("UNSCHEDULED cells (omitted from config — no fabricated bias_loss):", file=sys.stderr)
        for u in unscheduled:
            print(f"  {u.cell.label()}  ({summarize_attempts(u.attempts)})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
