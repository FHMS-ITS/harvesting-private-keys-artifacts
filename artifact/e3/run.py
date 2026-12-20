"""E3 orchestrator: claims preflight → `tools calibrate` + `tools ae-rung` per cell in parallel
subprocesses → judge cells and paper claims against the frozen window → table →
``RESULT: PASS|FAIL``. Stdlib only."""

from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, fields
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CELLS_SCHEMA = "bn.ae.e3-cells/v1"
CLAIMS_SCHEMA = "bn.ae.e3-claims/v1"
RUNG_SCHEMA = "bn.ae.e3-rung/v1"
REPORT_SCHEMA = "bn.ae.e3-report/v1"

NBITS = {
    "SECP256K1": 256,
    "SECP256R1": 256,
    "SECP384R1": 384,
    "SECP521R1": 521,
    "EDWARDS25519": 253,
    "EDWARDS448": 446,
}
HOLDOUT_FRACTION = 0.9


class JudgeError(Exception):
    pass


@dataclass(frozen=True)
class Cell:
    id: str
    curve: str
    calibrate_curve: str
    algo: str
    config_class: str
    bias_class: str
    normalized: bool
    bias: int
    offset: int | None
    role: str
    est_seconds: int


@dataclass(frozen=True)
class Window:
    lo: int
    hi: int


@dataclass(frozen=True)
class RungResult:
    trials: int
    recovered: int
    wrong: int


@dataclass(frozen=True)
class CellVerdict:
    id: str
    role: str
    bias: int
    loss_cfg: float
    m_cfg: int
    loss_meas: float | None
    m_meas: int | None
    delta: int | None
    holdout: RungResult | None
    passed: bool
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class ClaimVerdict:
    id: str
    paper: str
    verdict: str
    reason: str


def formula_count(loss: float, nbits: int, common: bool, b: int) -> int:
    base = math.ceil(float(nbits) / (float(b) - loss))
    if common:
        base += 1
    return max(3 if common else 2, base)


def class_spec(cfg: dict, cell: Cell) -> dict:
    try:
        algo = cfg["curves"][cell.curve]["algos"][cell.algo]
        if cell.config_class in ("zero_offset", "common_offset"):
            return algo["offset"][cell.config_class.split("_")[0]]
        return algo["end"][cell.config_class]
    except KeyError as e:
        raise JudgeError(f"config has no {cell.curve}/{cell.algo}/{cell.config_class}") from e


def config_count(cfg: dict, cell: Cell) -> tuple[float, int]:
    spec = class_spec(cfg, cell)
    loss = float(spec["bias_loss"])
    common = cell.config_class.startswith("common")
    return loss, formula_count(loss, NBITS[cell.curve], common, cell.bias)


def holdout_floor(trials: int) -> int:
    return math.ceil(HOLDOUT_FRACTION * trials)


def judge_cell(
    cell: Cell,
    loss_cfg: float,
    m_cfg: int,
    loss_meas: float | None,
    rung: RungResult | None,
    w: Window,
    errors: tuple[str, ...] = (),
) -> CellVerdict:
    reasons = list(errors)
    common = cell.config_class.startswith("common")
    m_meas = None
    delta = None
    if loss_meas is not None:
        m_meas = formula_count(loss_meas, NBITS[cell.curve], common, cell.bias)
        delta = m_meas - m_cfg
        if m_meas > NBITS[cell.curve]:
            reasons.append(f"measured count {m_meas} exceeds nbits")
    elif not errors:
        reasons.append("no calibration result")
    if delta is not None:
        if cell.role == "anchor" and not w.lo <= delta <= w.hi:
            reasons.append(f"Δm {delta:+d} outside [{w.lo:+d}, {w.hi:+d}]")
        if cell.role == "check" and delta > w.hi:
            reasons.append(f"Δm {delta:+d} above {w.hi:+d}")
    if rung is None:
        if not errors:
            reasons.append("no hold-out result")
    else:
        if rung.recovered < holdout_floor(rung.trials):
            reasons.append(
                f"hold-out {rung.recovered}/{rung.trials} < {holdout_floor(rung.trials)}"
            )
        if rung.wrong:
            reasons.append(f"hold-out returned {rung.wrong} wrong keys")
    return CellVerdict(
        cell.id,
        cell.role,
        cell.bias,
        loss_cfg,
        m_cfg,
        loss_meas,
        m_meas,
        delta,
        rung,
        not reasons,
        tuple(reasons),
    )


def _cell_pass(cells: dict[str, CellVerdict], cid: str) -> tuple[bool, str]:
    v = cells.get(cid)
    if v is None:
        return False, f"anchor {cid} not run"
    if not v.passed:
        return False, f"anchor {cid} fails ({'; '.join(v.reasons)})"
    return True, f"{cid} m={v.m_meas} hold-out {v.holdout.recovered if v.holdout else '?'}"


def _class_min_bias(cfg: dict, curve: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for aname, algo in cfg["curves"][curve]["algos"].items():
        for name, spec in algo.get("end", {}).items():
            out[f"{aname}/{name}"] = spec["min_bias"]
        for name, spec in algo.get("offset", {}).items():
            if name != "step":
                out[f"{aname}/offset.{name}"] = spec["min_bias"]
    return out


def _min_over_classes(cfg: dict, curve: str, want: int) -> tuple[str | None, str]:
    mins = _class_min_bias(cfg, curve)
    below = {k: v for k, v in mins.items() if v < want}
    reach = sorted(k for k, v in mins.items() if v == want)
    above = {k: v for k, v in mins.items() if v > want}
    if below:
        return f"{curve} classes below {want}: {below}", ""
    if not reach:
        return f"{curve} no class reaches {want} (min {min(mins.values())})", ""
    higher = f"; higher: {', '.join(f'{k} {v}' for k, v in above.items())}" if above else ""
    return None, f"{curve} min {want} (reached by {len(reach)}/{len(mins)} classes{higher})"


def judge_claims(
    claims: list[dict],
    cfg: dict,
    cells: dict[str, CellVerdict],
    cell_specs: dict[str, Cell],
    trials: int,
    measured: bool,
) -> list[ClaimVerdict]:
    out: list[ClaimVerdict] = []
    for c in claims:
        cid, paper, kind = c["id"], c["paper"], c["kind"]
        fails: list[str] = []
        notes: list[str] = []
        if kind == "count":
            spec = cell_specs.get(c["cell"])
            if spec is None:
                raise JudgeError(f"claim {cid}: unknown cell {c['cell']!r}")
            _, m_cfg = config_count(cfg, spec)
            if m_cfg != c["paper_count"]:
                fails.append(f"config count {m_cfg} != paper {c['paper_count']}")
            else:
                notes.append(f"config {m_cfg} = paper")
            anchors = [c["cell"]]
        elif kind == "min_bias":
            if c["reading"] != "min_over_classes":
                raise JudgeError(f"claim {cid}: reading {c['reading']!r}, want min_over_classes")
            if set(c["anchors"]) != set(c["values"]):
                raise JudgeError(f"claim {cid}: anchors {sorted(c['anchors'])} != values")
            for curve, want in c["values"].items():
                fail, note = _min_over_classes(cfg, curve, want)
                if fail:
                    fails.append(fail)
                else:
                    notes.append(note)
                a = cell_specs.get(c["anchors"][curve])
                if a is None or a.curve != curve or a.bias != want:
                    raise JudgeError(f"claim {cid}: anchor for {curve} must be a {want}-bit cell")
            anchors = list(c["anchors"].values())
        elif kind == "method":
            for curve, cs in cfg["curves"].items():
                if cs["reduction"] != c["reduction"]:
                    fails.append(f"{curve} reduction {cs['reduction']}")
                if cs.get("reduction_params", {}).get("block_size") != c["block_size"]:
                    fails.append(f"{curve} block_size {cs.get('reduction_params')}")
            if trials != c["trials"]:
                fails.append(f"E3 runs {trials} trials, paper {c['trials']}")
            notes.append(
                f"config {c['reduction']}/{c['block_size']} on every curve; trials={trials}"
            )
            anchors = []
        elif kind == "offset_min_bias":
            for curve, want in c["values"].items():
                for aname, algo in cfg["curves"][curve]["algos"].items():
                    got = algo.get("offset", {}).get("common", {}).get("min_bias")
                    if got != want:
                        fails.append(f"{curve}/{aname} offset.common.min_bias {got} != {want}")
            anchors = [c["anchor"]]
        else:
            raise JudgeError(f"claim {cid}: unknown kind {kind!r}")
        if measured:
            for a in anchors:
                ok, msg = _cell_pass(cells, a)
                (notes if ok else fails).append(msg)
        verdict = "FAIL" if fails else ("PASS" if measured or not anchors else "STATIC-OK")
        out.append(ClaimVerdict(cid, paper, verdict, "; ".join(fails or notes)))
    return out


class Failed(Exception):
    pass


@dataclass(frozen=True)
class Plan:
    seed: int
    holdout_seed: int
    trials: int
    holdout_trials: int
    cells: list[Cell]
    window: Window
    timeout: int


@dataclass
class Proc:
    code: int | None
    seconds: float
    timed_out: bool
    log: Path


def child_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ}
    env.update({
        "LANG": "C.UTF-8",
        "OMP_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "RUST_BACKTRACE": "1",
    })
    return env


def run_proc(argv: list[str], log: Path, timeout: int, env: dict[str, str]) -> Proc:
    start = time.monotonic()
    with log.open("wb") as fh:
        p = subprocess.Popen(
            argv, stdout=fh, stderr=subprocess.STDOUT, env=env, cwd=REPO, start_new_session=True
        )
        try:
            code = p.wait(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
            code, timed_out = None, True
    return Proc(code, time.monotonic() - start, timed_out, log)


def tail(path: Path, n: int = 15) -> str:
    return "\n".join(path.read_text(errors="replace").splitlines()[-n:])


def load_plan(path: Path, subset: str) -> Plan:
    doc = json.loads(path.read_text())
    if doc.get("schema") != CELLS_SCHEMA:
        raise Failed(f"{path}: schema {doc.get('schema')!r}, want {CELLS_SCHEMA!r}")
    names = {f.name for f in fields(Cell)}
    cells = []
    for c in doc["cells"]:
        if set(c) != names:
            raise Failed(f"{path}: cell {c.get('id')} fields {sorted(c)} != {sorted(names)}")
        cells.append(Cell(**c))
    if len({c.id for c in cells}) != len(cells):
        raise Failed(f"{path}: duplicate cell id")
    w = doc["window"]
    window = Window(int(w["lo"]), int(w["hi"]))
    if subset == "smoke":
        s = doc["smoke"]
        by_id = {c.id: c for c in cells}
        return Plan(
            s["seed"],
            s["holdout_seed"],
            s["trials"],
            s["holdout_trials"],
            [by_id[i] for i in s["cells"]],
            window,
            int(doc["per_cell_timeout_s"]),
        )
    return Plan(
        doc["seed"],
        doc["holdout_seed"],
        doc["trials"],
        doc["holdout_trials"],
        cells,
        window,
        int(doc["per_cell_timeout_s"]),
    )


def calibrate_argv(
    tools: Path, cfg: dict, cell: Cell, seed: int, trials: int, out: Path
) -> list[str]:
    cs = cfg["curves"][cell.curve]
    argv = [
        str(tools),
        "calibrate",
        "--algo",
        cell.algo,
        "--curve",
        cell.calibrate_curve,
        "--bias-class",
        cell.bias_class,
        "--min-bias",
        str(cell.bias),
        "--normalized" if cell.normalized else "--no-normalized",
        "--reduction",
        cs["reduction"],
    ]
    if "block_size" in cs.get("reduction_params", {}):
        argv += ["--block-size", str(cs["reduction_params"]["block_size"])]
    if cell.offset is not None:
        argv += ["--offsets", str(cell.offset)]
    return argv + [
        "--trials",
        str(trials),
        "--seed",
        str(seed),
        "--decimals",
        "1",
        "--out",
        str(out),
    ]


def rung_argv(
    tools: Path, config: Path, cell: Cell, count: int, seed: int, trials: int, out: Path
) -> list[str]:
    argv = [
        str(tools),
        "ae-rung",
        "--config",
        str(config),
        "--curve",
        cell.curve,
        "--algo",
        cell.algo,
        "--class",
        cell.bias_class,
        "--source-normalized",
        "true" if cell.normalized else "false",
        "--bias",
        str(cell.bias),
        "--count",
        str(count),
    ]
    if cell.offset is not None:
        argv += ["--offset", str(cell.offset)]
    return argv + ["--trials", str(trials), "--seed", str(seed), "--out", str(out)]


def parse_calibrate(path: Path, cell: Cell) -> float:
    lines = [json.loads(x) for x in path.read_text().splitlines() if x.strip()]
    if len(lines) != 1:
        raise JudgeError(f"{path}: {len(lines)} calibration lines, want 1")
    row = lines[0]
    bt, pos = cell.bias_class.split("-")
    if (row["bias_type"], row["bias_position"], row["normalized"]) != (bt, pos, cell.normalized):
        raise JudgeError(f"{path}: calibrated cell {row} does not match {cell.id}")
    if cell.offset is not None and row.get("bias_offset") != cell.offset:
        raise JudgeError(f"{path}: offset {row.get('bias_offset')} != {cell.offset}")
    return float(row["bias_loss"])


def parse_rung(path: Path, trials: int) -> RungResult:
    doc = json.loads(path.read_text())
    if doc.get("schema") != RUNG_SCHEMA or doc["trials"] != trials:
        raise JudgeError(f"{path}: unexpected rung output {doc}")
    return RungResult(doc["trials"], doc["recovered"], doc["wrong"])


def fmt_s(s: float) -> str:
    m, sec = divmod(int(round(s)), 60)
    return f"{m}m{sec:02d}s" if m else f"{sec}s"


def accepted_m(v: CellVerdict, w: Window) -> str:
    if v.role == "anchor":
        return f"[{v.m_cfg + w.lo}, {v.m_cfg + w.hi}]"
    return f"≤ {v.m_cfg + w.hi}"


def render_cells(vs: list[CellVerdict], w: Window) -> list[str]:
    out = [
        f"{'cell':14} {'b':>3} {'role':6} {'config loss→m':14} {'measured loss→m':16} "
        f"{'Δm':>4} {'accepted m':10}  {'hold-out':9} verdict"
    ]
    for v in vs:
        meas = f"{v.loss_meas} → {v.m_meas}" if v.loss_meas is not None else "—"
        d = f"{v.delta:+d}" if v.delta is not None else "—"
        h = f"{v.holdout.recovered}/{v.holdout.trials}" if v.holdout else "—"
        out.append(
            f"{v.id:14} {v.bias:>3} {v.role:6} {f'{v.loss_cfg} → {v.m_cfg}':14} "
            f"{meas:16} {d:>4} {accepted_m(v, w):10}  {h:9} {'PASS' if v.passed else 'FAIL'}"
        )
        out.extend(f"    - {r}" for r in v.reasons)
    return out


def run(a: argparse.Namespace, subset: str) -> int:
    t0 = time.monotonic()
    try:
        if not (a.bin / "tools").is_file():
            raise Failed(f"{a.bin} lacks tools: rebuild the image: artifact/run.sh build")
        plan = load_plan(a.cells, subset)
        cfg = json.loads(a.config.read_text())
        claims_doc = json.loads(a.claims.read_text())
        if claims_doc.get("schema") != CLAIMS_SCHEMA:
            raise Failed(f"{a.claims}: schema {claims_doc.get('schema')!r}")
        claims = claims_doc["claims"]
        print(
            f"E3 — calibration reproduction (subset {subset}; tools calibrate trials="
            f"{plan.trials}, seed={plan.seed}; hold-out {plan.holdout_trials} keys, "
            f"seed={plan.holdout_seed})"
        )
        print(
            f"anchors: m − m_cfg ∈ [{plan.window.lo:+d}, {plan.window.hi:+d}], "
            f"checks: m − m_cfg ≤ {plan.window.hi:+d} "
            "(frozen from the multi-seed spread run)"
        )
        print(
            "  the window is a loose sanity bound on the calibrated count; the sharp test is "
            f"the hold-out: >= {HOLDOUT_FRACTION:.0%} of fresh keys must be recovered at the "
            "configured count m_cfg"
        )
        cell_specs = {c.id: c for c in plan.cells}
        all_specs = {c.id: c for c in load_plan(a.cells, "full").cells}
        static = judge_claims(claims, cfg, {}, all_specs, plan.trials, measured=False)
        if subset == "full":
            for cv in static:
                if cv.verdict == "FAIL":
                    print(f"preflight FAIL {cv.id}: {cv.reason}")
        if a.out.exists():
            shutil.rmtree(a.out)
        a.out.mkdir(parents=True)
        env = child_env()
        tools = a.bin / "tools"
        counts = {c.id: config_count(cfg, c) for c in plan.cells}

        def task(kind: str, cell: Cell) -> tuple[str, str, Proc, Path]:
            if kind == "cal":
                out = a.out / f"cal-{cell.id}.jsonl"
                argv = calibrate_argv(tools, cfg, cell, plan.seed, plan.trials, out)
            else:
                out = a.out / f"rung-{cell.id}.json"
                argv = rung_argv(
                    tools,
                    a.config,
                    cell,
                    counts[cell.id][1],
                    plan.holdout_seed,
                    plan.holdout_trials,
                    out,
                )
            return (
                kind,
                cell.id,
                run_proc(argv, a.out / f"{kind}-{cell.id}.log", plan.timeout, env),
                out,
            )

        order = sorted(plan.cells, key=lambda c: -c.est_seconds)
        jobs = [("cal", c) for c in order] + [("rung", c) for c in order]
        with ThreadPoolExecutor(max_workers=a.procs) as pool:
            results = list(pool.map(lambda j: task(*j), jobs))
        by = {(k, cid): (p, out) for k, cid, p, out in results}
        verdicts = []
        for c in plan.cells:
            errs: list[str] = []
            loss = rung = None
            for kind in ("cal", "rung"):
                p, out = by[(kind, c.id)]
                what = "calibrate" if kind == "cal" else "ae-rung"
                if p.timed_out:
                    errs.append(f"{what} timeout after {fmt_s(p.seconds)}")
                elif p.code != 0:
                    errs.append(f"{what} exit {p.code}: {tail(p.log, 5)}")
                elif kind == "cal":
                    loss = parse_calibrate(out, c)
                else:
                    rung = parse_rung(out, plan.holdout_trials)
            loss_cfg, m_cfg = counts[c.id]
            verdicts.append(judge_cell(c, loss_cfg, m_cfg, loss, rung, plan.window, tuple(errs)))
        print()
        print("\n".join(render_cells(verdicts, plan.window)))
        cells_ok = all(v.passed for v in verdicts)
        claim_vs: list[ClaimVerdict] = []
        if subset == "full":
            claim_vs = judge_claims(
                claims,
                cfg,
                {v.id: v for v in verdicts},
                cell_specs,
                plan.trials,
                measured=True,
            )
            print("\npaper claims")
            for cv in claim_vs:
                print(f"  {cv.id} {cv.verdict:5} {cv.paper}\n        {cv.reason}")
        else:
            print("\nsmoke: mechanics only — paper claims are judged by `artifact/run.sh E3`")
        claims_ok = all(cv.verdict == "PASS" for cv in claim_vs)
        for kind in ("cal", "rung"):
            print(
                f"info: {kind} wall s: "
                + ", ".join(f"{c.id} {by[(kind, c.id)][0].seconds:.0f}" for c in plan.cells)
            )
        report = {
            "schema": REPORT_SCHEMA,
            "subset": subset,
            "seed": plan.seed,
            "holdout_seed": plan.holdout_seed,
            "window": asdict(plan.window),
            "cells": {v.id: asdict(v) for v in verdicts},
            "claims": [asdict(cv) for cv in claim_vs],
        }
        (a.out / "report.json").write_text(json.dumps(report, indent=1) + "\n")
        print(f"wall time {fmt_s(time.monotonic() - t0)} on {a.procs} procs")
        passed = cells_ok and claims_ok
        print(f"RESULT: {'PASS' if passed else 'FAIL'}")
        return 0 if passed else 1
    except (Failed, JudgeError) as e:
        print(f"FAIL {e}")
        print(f"wall time {fmt_s(time.monotonic() - t0)}")
        print("RESULT: FAIL")
        return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m artifact.e3.run", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "run-smoke"):
        p = sub.add_parser(name)
        for flag in ("bin", "config", "cells", "claims", "out"):
            p.add_argument(f"--{flag}", type=Path, required=True)
        p.add_argument("--procs", type=int, required=True)
    a = ap.parse_args(argv)
    if a.procs < 1:
        ap.error("--procs must be >= 1")
    for attr in ("bin", "config", "cells", "claims", "out"):
        p = getattr(a, attr)
        setattr(a, attr, p if p.is_absolute() else Path.cwd() / p)
    return run(a, "full" if a.cmd == "run" else "smoke")


if __name__ == "__main__":
    sys.exit(main())
