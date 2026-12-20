"""CLI for the on-demand temporal figures (paper figures over the analyze SQLite).

    python -m analysis.figures [--sqlite PATH] [--out DIR] [--formats png,pdf]
    # e.g. via pixi:  pixi run figures --sqlite /tmp/dashboard.sqlite --out paper/figures/

Reads an ``analyze``-built SQLite **read-only** and writes the paper's temporal figures to
``--out`` (default ``paper/figures/``): recovered keys over block/slot height, by bias class, one
panel per source. Requires an analyze build that carries ``key_scope.first_seen_height`` (rebuild
with ``pixi run analyze --rebuild`` over an older SQLite). We only observe *broken* keys, so this
is the temporal distribution of the broken population, not a hit-rate.
"""

from __future__ import annotations

import argparse
import logging
import pathlib
import sqlite3
import sys
import urllib.parse

from analysis.figures import build

log = logging.getLogger("analysis.figures")

DEFAULT_SQLITE_PATH = "analysis/dashboard.sqlite"
DEFAULT_OUT_DIR = "paper/figures"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.figures", description=__doc__)
    parser.add_argument(
        "--sqlite",
        default=DEFAULT_SQLITE_PATH,
        help=f"analyze-built SQLite to read read-only (default: {DEFAULT_SQLITE_PATH})",
    )
    parser.add_argument(
        "--out",
        default=DEFAULT_OUT_DIR,
        help=f"output directory for the figure files (default: {DEFAULT_OUT_DIR})",
    )
    parser.add_argument(
        "--formats",
        default="png,pdf",
        metavar="png,pdf",
        help="comma-separated output formats (default: png,pdf)",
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
    formats = tuple(f.strip().lower() for f in args.formats.split(",") if f.strip())
    if not formats:
        raise SystemExit("error: --formats resolved to nothing")

    try:
        conn = _read_only(args.sqlite)
    except sqlite3.OperationalError as exc:
        raise SystemExit(f"error: cannot open --sqlite {args.sqlite!r} read-only: {exc}") from exc
    try:
        data = build.keys_by_source_bias_height(conn)
        placed_by_source = {
            source: sum(len(hs) for hs in by_class.values()) for source, by_class in data.items()
        }
        total_by_source = {
            row["source"]: row["n"]
            for row in conn.execute(
                "SELECT ks.source AS source, count(*) AS n "
                "FROM finding f JOIN key_scope ks ON ks.scope_id = f.scope_id "
                "GROUP BY ks.source"
            ).fetchall()
        }
    finally:
        conn.close()

    out_dir = pathlib.Path(args.out)
    written = build.render_keys_over_blockheight(data, out_dir, formats=formats)
    if not written:
        log.warning(
            "no recovered keys carry a block/slot height — nothing to plot (%s)", args.sqlite
        )
    else:
        log.info("wrote %d figure(s) to %s: %s", len(written), out_dir, [p.name for p in written])

    placed_total = sum(placed_by_source.values())
    findings_total = sum(total_by_source.values())
    log.info(
        "placed %d of %d (key, bias) findings on the block-height axis (%d have no height)",
        placed_total,
        findings_total,
        findings_total - placed_total,
    )
    for source in sorted(total_by_source):
        log.info(
            "  %s: %d/%d (key, bias) findings placed",
            source,
            placed_by_source.get(source, 0),
            total_by_source[source],
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
