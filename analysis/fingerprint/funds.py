from __future__ import annotations

import logging
import pathlib
import sqlite3

from analysis.funds import store as funds_store

log = logging.getLogger("analysis.fingerprint.funds")

SOURCE_CHAIN = {"bitcoin": "bitcoin", "eth-mainnet": "ethereum"}


def load_funds_usd(funds_conn: sqlite3.Connection) -> dict[int, float]:
    report = funds_store.read_report(funds_conn)
    out: dict[int, float] = {}
    for row in report.rows:
        usd = row.usd_balance
        if usd is None:
            continue
        out[row.key_id] = out.get(row.key_id, 0.0) + float(usd)
    return out


def load_source_funds(funds_dir: str | None, source: str) -> dict[int, float]:
    if not funds_dir or source not in SOURCE_CHAIN:
        return {}
    path = pathlib.Path(funds_dir) / f"funds-{SOURCE_CHAIN[source]}.sqlite"
    if not path.exists():
        log.warning("no funds file %s — value-at-risk omitted for %s", path, source)
        return {}
    conn = funds_store.connect(str(path))
    try:
        return load_funds_usd(conn)
    finally:
        conn.close()
