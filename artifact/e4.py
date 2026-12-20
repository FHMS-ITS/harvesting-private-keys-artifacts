"""E4: run build-artifacts.sh on the sample data and compare its output with the reference.

    python -m artifact.e4 --pg-url DSN --ch-url DSN --jobs N --expected DIR --paper-macros DIR
        --out DIR

Runs as the ``tables`` service of artifact/e5/compose.yaml (project bn-ae-e4): a migrated, empty
Postgres and ClickHouse. Seeds the analysis.seed catalog, writes one attempts-ledger row per
seeded (key, source) so the compute-time macros have input, runs build-artifacts.sh (funds step
skipped), compares numbers.tex (apart from its timestamp line) and sources.tex with the reference,
and checks that every generated macro Table I of the paper reads is produced.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path

import clickhouse_driver
import psycopg

from analysis.numbers.naming import source_ident

REPO_ROOT = Path(__file__).resolve().parents[1]
BUILD_SCRIPT = REPO_ROOT / "build-artifacts.sh"
WALL_TIME_US_PER_SCOPE = 3_600_000_000
LEDGER_OUTCOME_FAILURE = 2
LEDGER_BIAS_TYPE_ZERO = 1
LEDGER_BIAS_POSITION_PREFIX = 1
LEDGER_BIAS_SIZE = 8

NUMBERS = "tables/numbers.tex"
SOURCES = "tables/sources.tex"
_GENERATED_LINE = re.compile(r"% Generated: \d{4}-\d\d-\d\d \d\d:\d\d")
EXPECTED_STEPS = (
    "[1/5] funds — SKIPPED (--skip-funds)",
    "[2/5] correlate (per-signature correlation hunt)",
    "[3/5] paper-artifacts (analyze SQLite + sources.tex + numbers.tex + findings.tex)",
    "[4/5] figures (per-key bias scatter + funds-over-time)",
    "[5/5] snapshot sqlites into artifacts dir",
)
_STEP_LINE = re.compile(r"^\d\d:\d\d:\d\d == (\[\d/\d\] .*) ==$")
HEADLINE = (
    ("totalsigs", "signatures analysed"),
    ("totalkeys", "public keys"),
    ("totalrecovered", "recovered private keys"),
    ("totalcpuyears", "attack compute (CPU-years)"),
    ("totalcpuhours", "attack compute (CPU-hours)"),
    ("totalfundsusd", "USD in recovered-key wallets"),
)
PAPER_GENERATED = "data/gen-numbers.tex"
PAPER_TABLE1 = "tables/signature_sources.tex"
PROVENANCE = "PROVENANCE.txt"
_SHA_LINE = re.compile(r"^([0-9a-f]{64})  (\S+)$", re.MULTILINE)

GENERAL_SECTION = "General"
_DEFINITION = re.compile(
    r"\\(?:newcommand|renewcommand|providecommand|DeclareRobustCommand)\{\\([A-Za-z]+)\}(?:\[\d\])?"
)
_BANNER = re.compile(r"^%{3,} (\S.*?) %{3,}$", re.MULTILINE)
_COMMAND = re.compile(r"\\([A-Za-z]+)")
_COMMENT = re.compile(r"(?<!\\)%.*$", re.MULTILINE)


class E4Error(RuntimeError):
    pass


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str


@dataclass(frozen=True)
class Macro:
    name: str
    value: str
    section: str | None


def _brace_group(text: str, start: int) -> tuple[str, int]:
    if start >= len(text) or text[start] != "{":
        raise E4Error(f"expected '{{' at offset {start}")
    depth = 0
    i = start
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : i], i + 1
        i += 1
    raise E4Error(f"unbalanced braces from offset {start}")


def parse_macros(text: str) -> dict[str, Macro]:
    banners = [(m.start(), m.group(1)) for m in _BANNER.finditer(text)]
    out: dict[str, Macro] = {}
    pos = 0
    while (m := _DEFINITION.search(text, pos)) is not None:
        value, pos = _brace_group(text, m.end())
        name = m.group(1)
        if name in out:
            raise E4Error(f"\\{name} is defined twice")
        section = None
        for start, title in banners:
            if start > m.start():
                break
            section = title
        out[name] = Macro(name, value, section)
    return out


def family(macro: Macro) -> str | None:
    if macro.section is None or macro.section == GENERAL_SECTION:
        return None
    ident = source_ident(macro.section)
    if not macro.name.startswith(ident) or macro.name == ident:
        raise E4Error(f"\\{macro.name} in section {macro.section!r} lacks prefix {ident!r}")
    return macro.name[len(ident) :]


def check_paper_files(paper: Path) -> Check:
    text = (paper / PROVENANCE).read_text("utf-8")
    listed = {rel: digest for digest, rel in _SHA_LINE.findall(text)}
    shipped = sorted(p.relative_to(paper).as_posix() for p in paper.rglob("*") if p.is_file())
    if sorted([*listed, PROVENANCE]) != shipped:
        raise E4Error(f"{PROVENANCE} lists {sorted(listed)}, {paper} holds {shipped}")
    bad = [rel for rel, digest in listed.items() if sha256(paper / rel) != digest]
    detail = f"sha256 mismatch: {bad}" if bad else f"{len(listed)} files match {PROVENANCE}"
    return Check("paper macro files", not bad, detail)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_table1(paper: Path, sample: dict[str, Macro]) -> Check:
    paper_generated = parse_macros((paper / PAPER_GENERATED).read_text("utf-8"))
    table1 = (paper / PAPER_TABLE1).read_text("utf-8")
    used = sorted(set(_COMMAND.findall(_COMMENT.sub("", table1))) & paper_generated.keys())
    if not used:
        raise E4Error(f"{PAPER_TABLE1} reads no macro of {PAPER_GENERATED}")
    sample_families = {f for m in sample.values() if (f := family(m)) is not None}
    by_name = [n for n in used if n in sample]
    by_family = [
        n for n in used if n not in sample and family(paper_generated[n]) in sample_families
    ]
    missing = sorted(set(used) - set(by_name) - set(by_family))
    detail = (
        f"{len(used) - len(missing)}/{len(used)} generated macros Table I reads are covered "
        f"({len(by_name)} by name, {len(by_family)} by family)"
    )
    return Check(
        "Table I macro coverage", not missing, detail + (f"; missing {missing}" if missing else "")
    )


def compare_outputs(build: Path, expected: Path) -> Check:
    reference = sorted(
        p.relative_to(expected).as_posix() for p in expected.rglob("*") if p.is_file()
    )
    if reference != sorted([NUMBERS, SOURCES]):
        raise E4Error(f"{expected} holds {reference}, expected exactly {[NUMBERS, SOURCES]}")
    differ: list[str] = []
    for rel in (NUMBERS, SOURCES):
        if not (build / rel).is_file():
            raise E4Error(f"build-artifacts.sh did not produce {rel}")
        got = (build / rel).read_text("utf-8").split("\n")
        want = (expected / rel).read_text("utf-8").split("\n")
        if rel == NUMBERS:
            for label, lines in (("produced", got), ("reference", want)):
                if not _GENERATED_LINE.fullmatch(lines[0]):
                    raise E4Error(f"{label} {rel} line 1 is {lines[0]!r}, not a timestamp line")
            got, want = got[1:], want[1:]
        if got != want:
            differ.append(rel)
    detail = f"{2 - len(differ)}/2 files identical" + (f"; differ: {differ}" if differ else "")
    return Check("reference output", not differ, detail)


def check_steps(log: str) -> Check:
    got = [m.group(1) for line in log.splitlines() if (m := _STEP_LINE.match(line))]
    if got != list(EXPECTED_STEPS):
        return Check(
            "build-artifacts.sh steps", False, f"log shows {got}, expected {EXPECTED_STEPS}"
        )
    return Check("build-artifacts.sh steps", True, "funds skipped (offline), steps 2-5 ran")


def print_headline(paper: Path, sample: dict[str, Macro]) -> None:
    paper_values = parse_macros((paper / PAPER_GENERATED).read_text("utf-8"))
    print(
        f"\nPaper headline numbers, read from the shipped {PAPER_GENERATED} (not reproduced by E4):"
    )
    paper_col, sample_col = "paper (arXiv 2612.18307v1)", "this run (sample data)"
    print(f"  {'macro':<16} {paper_col:>28}  {sample_col:>24}  meaning")
    for name, meaning in HEADLINE:
        if name not in paper_values or name not in sample:
            raise E4Error(f"\\{name} missing from the paper file or the sample run")
        print(f"  \\{name:<15} {paper_values[name].value:>28}  {sample[name].value:>24}  {meaning}")


def seed_sample_data(pg_url: str, log: Path) -> Check:
    with log.open("w", encoding="utf-8") as fh:
        proc = subprocess.run(
            [sys.executable, "-m", "analysis.seed", "seed", "--pg-url", pg_url],
            cwd=REPO_ROOT,
            stdout=fh,
            stderr=subprocess.STDOUT,
            check=False,
        )
    lines = log.read_text("utf-8").splitlines()
    last = lines[-1] if lines else "(no output)"
    return Check("seed sample data", proc.returncode == 0, f"exit {proc.returncode}: {last}")


def seed_ledger(pg_url: str, ch_url: str) -> Check:
    with psycopg.connect(pg_url) as conn:
        scopes = conn.execute(
            "SELECT k.pubkey, k.source, k.curve, k.algo, k.signature_count, s.normalized "
            "FROM bn.keys k JOIN bn.sources s ON s.source = k.source "
            "ORDER BY k.source, k.pubkey"
        ).fetchall()
    if not scopes:
        raise E4Error("no seeded (key, source) scopes to write ledger rows for")
    client = clickhouse_driver.Client.from_url(ch_url)
    existing = client.execute("SELECT count() FROM bn.attempts_ledger")[0][0]
    if existing != 0:
        raise E4Error(f"bn.attempts_ledger already holds {existing} rows; E4 needs an empty one")
    rows = [
        (
            bytes(pubkey).hex(),
            source,
            LEDGER_BIAS_TYPE_ZERO,
            LEDGER_BIAS_POSITION_PREFIX,
            LEDGER_BIAS_SIZE,
            signature_count,
            normalized,
            WALL_TIME_US_PER_SCOPE,
            1,
            0,
            LEDGER_OUTCOME_FAILURE,
            curve,
            algo,
            uuid.UUID(int=0),
            None,
        )
        for pubkey, source, curve, algo, signature_count, normalized in scopes
    ]
    client.execute(
        "INSERT INTO bn.attempts_ledger (pubkey, source, bias_type, bias_position, bias_size, "
        "signature_count, normalized, wall_time_us, reductions, completed_at_ms, outcome, curve, "
        "algo, job_id, error_message) VALUES",
        rows,
    )
    stored = client.execute("SELECT count() FROM bn.attempts_ledger")[0][0]
    return Check(
        "ClickHouse ledger rows",
        stored == len(rows),
        f"{stored} rows, 1 CPU-hour per seeded (key, source)",
    )


def run_build(pg_url: str, ch_url: str, jobs: int, build: Path, log: Path) -> Check:
    argv = [
        str(BUILD_SCRIPT),
        "--rebuild",
        "--skip-funds",
        "--jobs",
        str(jobs),
        "--pg-url",
        pg_url,
        "--ch-url",
        ch_url,
        "--out-dir",
        str(build),
    ]
    with log.open("w", encoding="utf-8") as fh:
        proc = subprocess.run(argv, cwd=REPO_ROOT, stdout=fh, stderr=subprocess.STDOUT, check=False)
    return Check("build-artifacts.sh", proc.returncode == 0, f"exit {proc.returncode}")


def finish(checks: list[Check]) -> int:
    print("\nResult:")
    width = max(len(c.name) for c in checks)
    for c in checks:
        print(f"  {c.name:<{width}}  {'OK  ' if c.ok else 'FAIL'}  {c.detail}")
    ok = all(c.ok for c in checks)
    print(f"RESULT: {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def run(args: argparse.Namespace) -> int:
    out = Path(args.out)
    paper = Path(args.paper_macros)
    if out.exists() and any(out.iterdir()):
        raise E4Error(f"--out {out} is not empty")
    out.mkdir(parents=True, exist_ok=True)
    build = out / "build"
    print("E4: build-artifacts.sh on the sample data (analysis.seed catalog), offline")

    checks = [check_paper_files(paper), seed_sample_data(args.pg_url, out / "seed.log")]
    if not checks[-1].ok:
        return finish(checks)
    checks.append(seed_ledger(args.pg_url, args.ch_url))
    checks.append(
        run_build(args.pg_url, args.ch_url, args.jobs, build, out / "build-artifacts.log")
    )
    if not checks[-1].ok:
        print(f"build-artifacts.sh failed; see {out / 'build-artifacts.log'}")
        return finish(checks)
    checks.append(check_steps((build / "build.log").read_text("utf-8")))
    checks.append(compare_outputs(build, Path(args.expected)))
    sample = parse_macros((build / NUMBERS).read_text("utf-8"))
    checks.append(check_table1(paper, sample))
    print_headline(paper, sample)
    return finish(checks)


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m artifact.e4", description=__doc__)
    parser.add_argument("--pg-url", required=True, help="migrated, empty throw-away Postgres")
    parser.add_argument("--ch-url", required=True, help="migrated, empty throw-away ClickHouse")
    parser.add_argument("--jobs", type=int, required=True, help="build-artifacts.sh --jobs")
    parser.add_argument("--expected", required=True, help="reference dir (artifact/expected/e4)")
    parser.add_argument("--paper-macros", required=True, help="paper files (artifact/paper-macros)")
    parser.add_argument("--out", required=True, help="output dir (absent or empty)")
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be >= 1")
    try:
        return run(args)
    except E4Error as exc:
        sys.stdout.flush()
        print(f"error: {exc}", file=sys.stderr, flush=True)
        print("RESULT: FAIL")
        return 1


if __name__ == "__main__":
    sys.exit(main())
