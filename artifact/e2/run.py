"""E2 orchestrator: gen → bloom → detect → lattice → score, each a subprocess with its own process
group, hard timeout and log; always ends with ``RESULT: PASS`` or ``RESULT: FAIL``."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

SEED = 2027
SMALL_NONCE_BITS = 20
BLOOM_FP = "1e-6"
REUSE_DEADLINE = "60s"
GEN_PROCS = 8

BLOOM_NAMES = {
    "SECP256K1": "secp256k1",
    "SECP256R1": "secp256r1",
    "SECP384R1": "secp384r1",
    "SECP521R1": "secp521r1",
    "EDWARDS25519": "ed25519",
    "EDWARDS448": "ed448",
}

TIMEOUTS = {
    "full": {"gen": 300, "bloom": 300, "detect": 300, "lattice": 3600, "score": 120},
    "smoke": {"gen": 60, "bloom": 60, "detect": 60, "lattice": 60, "score": 60},
}


@dataclass
class Step:
    name: str
    argv: list[str]
    timeout: int


@dataclass
class StepResult:
    name: str
    code: int | None
    seconds: float
    timed_out: bool
    log: Path


class Failed(Exception):
    pass


def child_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ}
    env.update({
        "LANG": "C.UTF-8",
        "OMP_NUM_THREADS": "1",
        "OPENBLAS_NUM_THREADS": "1",
        "RUST_BACKTRACE": "1",
        "PYTHONPATH": str(REPO),
    })
    return env


def run_step(step: Step, out: Path, env: dict[str, str]) -> StepResult:
    log = out / f"{step.name}.log"
    start = time.monotonic()
    with log.open("wb") as fh:
        proc = subprocess.Popen(
            step.argv,
            stdout=fh,
            stderr=subprocess.STDOUT,
            env=env,
            cwd=REPO,
            start_new_session=True,
        )
        try:
            code = proc.wait(timeout=step.timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            code, timed_out = None, True
    return StepResult(step.name, code, time.monotonic() - start, timed_out, log)


def tail(path: Path, n: int = 20) -> str:
    lines = path.read_text(errors="replace").splitlines()
    return "\n".join(lines[-n:])


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fmt_seconds(s: float) -> str:
    m, sec = divmod(int(round(s)), 60)
    return f"{m}m{sec:02d}s" if m else f"{sec}s"


def dataset_curves(dataset: Path) -> list[str]:
    curves: list[str] = []
    with dataset.open() as fh:
        next(fh)
        for line in fh:
            c = json.loads(line)["curve"]
            if c not in curves:
                curves.append(c)
    return [BLOOM_NAMES[c] for c in curves]


def check_bins(bin_dir: Path) -> None:
    missing = [n for n in ("bn", "tools") if not (bin_dir / n).is_file()]
    if missing:
        raise Failed(
            f"{bin_dir} lacks {', '.join(missing)}: rebuild the image: artifact/run.sh build"
        )


def determinism(reference: Path, dataset: Path, labels: Path, subset: str) -> tuple[bool, str]:
    combined = hashlib.sha256(dataset.read_bytes() + labels.read_bytes()).hexdigest()
    lock = sha256(REPO / "pixi.lock")
    if not reference.exists():
        return False, (
            f"criterion 1: no reference {reference} (dataset+labels sha {combined}, "
            f"pixi.lock {lock[:12]})"
        )
    ref = json.loads(reference.read_text())
    if ref.get("subset") != subset or ref.get("seed") != SEED:
        return (
            False,
            f"criterion 1: reference is for subset {ref.get('subset')} seed {ref.get('seed')}",
        )
    if ref.get("pixi_lock_sha256") != lock:
        return False, (
            "criterion 1: SHA not comparable — different pixi.lock than the reference "
            "(authors: re-pin with `python -m artifact.e2.run write-reference`)"
        )
    if ref.get("combined_sha256") != combined:
        return False, (
            f"criterion 1: dataset+labels sha {combined} != reference {ref.get('combined_sha256')}"
        )
    return True, f"dataset sha OK ({combined[:12]}, pixi.lock matches reference)"


def run(a: argparse.Namespace, subset: str) -> int:
    out: Path = a.out
    results: list[StepResult] = []

    def summary() -> None:
        steps = "  ".join(f"{r.name} {fmt_seconds(r.seconds)}" for r in results)
        print(f"steps: {steps}   total {fmt_seconds(sum(r.seconds for r in results))}")

    try:
        check_bins(a.bin)
        print(f"E2 — weak-nonce detection, blind production ladder (subset {subset}, seed {SEED})")
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        env = child_env()
        py = sys.executable
        t = TIMEOUTS[subset]
        ds, labels = out / "dataset.jsonl", out / "labels.jsonl"
        alg, jobs, lat = out / "algebraic.jsonl", out / "lattice-jobs.jsonl", out / "lattice.jsonl"
        bloom = out / "bloom"

        def step(s: Step) -> None:
            r = run_step(s, out, env)
            results.append(r)
            if r.timed_out or r.code != 0:
                what = "timed out" if r.timed_out else f"exited {r.code}"
                raise Failed(
                    f"step {s.name} {what} after {fmt_seconds(r.seconds)}; last lines "
                    f"of {r.log}:\n{tail(r.log)}"
                )

        step(
            Step(
                "gen",
                [
                    py,
                    "-m",
                    "artifact.e2.gen",
                    "--config",
                    str(a.config),
                    "--seed",
                    str(SEED),
                    "--subset",
                    subset,
                    "--procs",
                    str(GEN_PROCS),
                    "--out-dataset",
                    str(ds),
                    "--out-labels",
                    str(labels),
                ],
                t["gen"],
            )
        )
        det_ok, det_msg = determinism(a.reference, ds, labels, subset)
        step(
            Step(
                "bloom",
                [
                    str(a.bin / "bn"),
                    "build-small-nonce-bloom",
                    "--dir",
                    str(bloom),
                    "--max-bits",
                    str(SMALL_NONCE_BITS),
                    "--fp",
                    BLOOM_FP,
                    "--curves",
                    ",".join(dataset_curves(ds)),
                ],
                t["bloom"],
            )
        )
        step(
            Step(
                "detect",
                [
                    str(a.bin / "bn"),
                    "ae-detect",
                    "--dataset",
                    str(ds),
                    "--config",
                    str(a.config),
                    "--bloom-dir",
                    str(bloom),
                    "--bloom-max-bits",
                    str(SMALL_NONCE_BITS),
                    "--bloom-fp",
                    BLOOM_FP,
                    "--reuse-deadline",
                    REUSE_DEADLINE,
                    "--algebraic-out",
                    str(alg),
                    "--jobs-out",
                    str(jobs),
                ],
                t["detect"],
            )
        )
        step(
            Step(
                "lattice",
                [
                    str(a.bin / "tools"),
                    "ae-lattice",
                    "--jobs-in",
                    str(jobs),
                    "--out",
                    str(lat),
                    "--procs",
                    str(a.procs),
                ],
                t["lattice"],
            )
        )
        score = run_step(
            Step(
                "score",
                [
                    py,
                    "-m",
                    "artifact.e2.score",
                    "--dataset",
                    str(ds),
                    "--labels",
                    str(labels),
                    "--algebraic",
                    str(alg),
                    "--jobs",
                    str(jobs),
                    "--lattice",
                    str(lat),
                    "--report-out",
                    str(out / "report.json"),
                ],
                t["score"],
            ),
            out,
            env,
        )
        results.append(score)
        if score.timed_out or score.code not in (0, 1):
            raise Failed(
                f"step score failed (exit {score.code}, timed_out={score.timed_out}):\n"
                f"{tail(score.log)}"
            )
        print(score.log.read_text().rstrip())
        print(det_msg if det_ok else f"FAIL {det_msg}")
        summary()
        passed = score.code == 0 and det_ok
        print(f"RESULT: {'PASS' if passed else 'FAIL'}")
        return 0 if passed else 1
    except Failed as e:
        print(f"FAIL {e}")
        summary()
        print("RESULT: FAIL")
        return 1


def write_reference(config: Path, subset: str, out: Path) -> int:
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        ds, labels = Path(tmp) / "dataset.jsonl", Path(tmp) / "labels.jsonl"
        subprocess.run(
            [
                sys.executable,
                "-m",
                "artifact.e2.gen",
                "--config",
                str(config),
                "--seed",
                str(SEED),
                "--subset",
                subset,
                "--procs",
                str(GEN_PROCS),
                "--out-dataset",
                str(ds),
                "--out-labels",
                str(labels),
            ],
            check=True,
            env=child_env(),
            cwd=REPO,
        )
        ref = {
            "schema": "bn.ae.e2-reference/v1",
            "subset": subset,
            "seed": SEED,
            "small_nonce_bits": SMALL_NONCE_BITS,
            "config_sha256": sha256(config),
            "dataset_sha256": sha256(ds),
            "labels_sha256": sha256(labels),
            "combined_sha256": hashlib.sha256(ds.read_bytes() + labels.read_bytes()).hexdigest(),
            "pixi_lock_sha256": sha256(REPO / "pixi.lock"),
        }
    out.write_text(json.dumps(ref, indent=1) + "\n")
    print(json.dumps(ref, indent=1))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m artifact.e2.run", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write-reference", help="record the determinism reference (authors)")
    w.add_argument("--config", type=Path, required=True)
    w.add_argument("--subset", choices=("full", "smoke"), required=True)
    w.add_argument("--out", type=Path, required=True)
    for name in ("run", "run-smoke"):
        p = sub.add_parser(name)
        p.add_argument("--bin", type=Path, required=True)
        p.add_argument("--config", type=Path, required=True)
        p.add_argument("--reference", type=Path, required=True)
        p.add_argument("--out", type=Path, required=True)
        p.add_argument("--procs", type=int, required=True)
    a = ap.parse_args(argv)
    if a.cmd == "write-reference":
        return write_reference(a.config.resolve(), a.subset, a.out)
    if a.procs < 1:
        ap.error("--procs must be >= 1")
    for attr in ("bin", "config", "reference", "out"):
        p = getattr(a, attr)
        setattr(a, attr, p if p.is_absolute() else (Path.cwd() / p))
    return run(a, "full" if a.cmd == "run" else "smoke")


if __name__ == "__main__":
    sys.exit(main())
