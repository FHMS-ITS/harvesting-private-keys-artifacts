"""CLI for the paper-artifacts umbrella build (numbers.tex generator plan).

    python -m analysis.paper_artifacts --out-dir DIR [--pg-url DSN] [--sqlite PATH]
        [--jobs N] [--rebuild] [--ch-url DSN] [--funds-dir DIR]
    # e.g. via pixi:  pixi run paper-artifacts --out-dir paper/tables

Builds the ``analyze`` SQLite fresh (the same call ``pixi run analyze`` makes — so
``--sqlite``'s default, ``analysis/dashboard.sqlite``, doubles as the dashboard's file,
refreshed as a side effect), then in one PG session writes ``sources.tex``,
``numbers.tex``, the Findings-section cluster tables (``fingerprints.tex``,
``reuse-clusters.tex``, ``episodes.tex``), and the Findings-section prose skeleton
``findings.tex`` into ``--out-dir``. See :mod:`analysis.paper_artifacts.orchestrate`.

``findings.tex`` is **generate-once**: written only when absent (so an in-place prose copy is
never overwritten); once it exists each build refreshes a facts-only ``findings.facts.tex``
sidecar to diff numbers against.

**Deliberately does NOT expose --sources/--algos/--curves** (``analyze``'s population
filters) — a paper-numbers build should always cover the full population.

``--ch-url``/``--funds-dir``/``--correlations`` are optional: absent, the CPU-hours/years and
funds macros render bare ``\\todo{MISSING}`` and the findings igo/cross-field auto-split is
skipped, each with a logged warning. A present-but-broken/-empty ``--funds-dir`` crashes loud
instead (never silently indistinguishable from "not configured").
"""

from __future__ import annotations

import argparse
import logging
import os
import pathlib
import sys

from analysis.analyze.config import (
    DEFAULT_PG_URL,
    PG_URL_ENV,
    env_default,
    floor_bits_from_env,
)
from analysis.paper_artifacts.orchestrate import Config, run

log = logging.getLogger("analysis.paper_artifacts")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"
_DEFAULT_JOBS = min(8, os.cpu_count() or 1)
_DEFAULT_ATTACK_PARAMS = str(
    pathlib.Path(__file__).resolve().parents[2] / "config" / "attack-params.json"
)
_DEFAULT_KNOWN_NONCES = str(
    pathlib.Path(__file__).resolve().parents[2] / "config" / "known-nonces.json"
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.paper_artifacts", description=__doc__)
    parser.add_argument(
        "--pg-url",
        default=env_default(PG_URL_ENV, DEFAULT_PG_URL),
        help=f"PostgreSQL DSN, read read-only (default: ${PG_URL_ENV}, else {DEFAULT_PG_URL})",
    )
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"analyze SQLite to (re)build (default: {DEFAULT_SQLITE_PATH}, same as `analyze`)",
    )
    parser.add_argument(
        "--out-dir",
        required=True,
        help=(
            "directory to write the .tex artifacts into — sources.tex, numbers.tex, the cluster "
            "tables, and findings.tex (created if absent)"
        ),
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=_DEFAULT_JOBS,
        help=(
            f"worker processes for the analyze build's per-scope fan-out (default: {_DEFAULT_JOBS})"
        ),
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="delete --sqlite and rebuild it from scratch instead of incrementally",
    )
    parser.add_argument(
        "--attack-params",
        default=_DEFAULT_ATTACK_PARAMS,
        help=f"attack-params.json for the configured per-curve min bias (default: "
        f"{_DEFAULT_ATTACK_PARAMS})",
    )
    parser.add_argument(
        "--known-nonces",
        default=_DEFAULT_KNOWN_NONCES,
        help=f"known-nonces.json catalog for the findings fingerprint auto-split (default: "
        f"{_DEFAULT_KNOWN_NONCES})",
    )
    parser.add_argument(
        "--correlations",
        default=None,
        help="correlations.sqlite for findings.tex igo/cross-field structures (default: "
        "unconfigured -> auto-split skipped); read read-only",
    )
    parser.add_argument(
        "--cross-source-scan",
        action="store_true",
        help="scan the FULL cross-source reuse population for findings.tex (~2 B-row read-only "
        "scan of bn.keys; default off -> the index-served broken cohort only)",
    )
    parser.add_argument(
        "--ch-url",
        default=env_default("BN_CH_URL", None),
        help="ClickHouse DSN for the CPU-hours/years macros (default: $BN_CH_URL, else "
        "unconfigured -> \\todo{MISSING})",
    )
    parser.add_argument(
        "--funds-dir",
        default=None,
        help="directory of funds-<chain>.sqlite artifacts for the cross-chain \\totalfundsusd "
        "+ per-chain native-coin \\<chain>funds (default: unconfigured -> \\todo{MISSING})",
    )
    parser.add_argument(
        "--overrides",
        default=None,
        help="content-keyed manual-eval sidecar (analysis.eval_viewer) whose reviewed corrections "
        "are baked onto a COPY of the freshly-built dashboard; every table reads that copy while "
        "dashboard.sqlite stays classifier-only (default: unconfigured -> no overrides applied)",
    )
    parser.add_argument(
        "--overridden-out",
        default=None,
        help="where to write the overridden dashboard copy when --overrides is set "
        "(default: the --sqlite sibling <name>-overridden<ext>)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)

    if not args.pg_url.strip():
        raise SystemExit("error: --pg-url was given but is blank")
    if not args.sqlite.strip():
        raise SystemExit("error: --sqlite was given but is blank")
    if not args.out_dir.strip():
        raise SystemExit("error: --out-dir was given but is blank")
    if not args.known_nonces.strip():
        raise SystemExit("error: --known-nonces was given but is blank")

    cfg = Config(
        pg_url=args.pg_url,
        sqlite_path=args.sqlite,
        out_dir=args.out_dir,
        jobs=args.jobs,
        floor_bits=floor_bits_from_env(),
        rebuild=args.rebuild,
        attack_params_path=args.attack_params,
        known_nonces_path=args.known_nonces,
        ch_url=args.ch_url,
        funds_dir=args.funds_dir,
        correlations_path=args.correlations,
        cross_source_full=args.cross_source_scan,
        overrides_path=args.overrides,
        overridden_out=args.overridden_out,
    )
    result = run(cfg)

    for warning in result.warnings:
        log.warning("%s", warning)
    if result.overridden_sqlite_path is not None:
        log.info(
            "tables read from overridden dashboard %s (point scatter/figures at it)",
            result.overridden_sqlite_path,
        )
    log.info("wrote %s", result.sources_tex_path)
    log.info("wrote %s", result.numbers_tex_path)
    for path in result.cluster_tex_paths:
        log.info("wrote %s", path)
    log.info("wrote %s", result.findings_tex_path)
    for path in result.findings_csv_paths:
        log.info("wrote %s", path)
    for path in result.findings_details_paths:
        log.info("wrote %s", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
