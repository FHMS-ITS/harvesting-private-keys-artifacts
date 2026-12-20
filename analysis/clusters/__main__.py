"""CLI for the paper's cluster tables (over an analyze-built SQLite).

    python -m analysis.clusters [--sqlite PATH] [--out DIR]
    # e.g. via pixi:  pixi run clusters --sqlite /tmp/dashboard.sqlite --out paper/tables/

Reads an ``analyze``-built SQLite **read-only** and writes three LaTeX ``table`` fragments to
``--out`` (default ``paper/tables/``): ``fingerprints.tex`` (HNP bias shapes),
``reuse-clusters.tex`` (shared-nonce cluster sizes), and ``episodes.tex`` (per-bias-class
spread over block/slot height). We only observe *broken* keys, so these describe the broken
population's structure, not a hit-rate.
"""

from __future__ import annotations

import argparse
import logging
import pathlib
import sqlite3
import sys
import urllib.parse

from analysis.clusters import build

log = logging.getLogger("analysis.clusters")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"
DEFAULT_OUT_DIR = "paper/tables"

_FRAGMENTS = {
    "fingerprints.tex": build.fingerprints_latex,
    "reuse-clusters.tex": build.reuse_clusters_latex,
    "episodes.tex": build.episodes_latex,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.clusters", description=__doc__)
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"analyze-built SQLite to read read-only (default: {DEFAULT_SQLITE_PATH})",
    )
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT_DIR,
        help=f"output directory for the .tex fragments (default: {DEFAULT_OUT_DIR})",
    )
    return parser


def _read_only(path: str) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(str(pathlib.Path(path).resolve())) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("SELECT 1")
    return conn


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    if not args.sqlite.strip():
        raise SystemExit("error: --sqlite was given but is blank")
    if not args.out.strip():
        raise SystemExit("error: --out was given but is blank")

    try:
        conn = _read_only(args.sqlite)
    except sqlite3.OperationalError as exc:
        raise SystemExit(f"error: cannot open --sqlite {args.sqlite!r} read-only: {exc}") from exc
    try:
        out_dir = pathlib.Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, render in _FRAGMENTS.items():
            path = out_dir / name
            path.write_text(render(conn), encoding="utf-8")
            log.info("wrote %s", path)
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
