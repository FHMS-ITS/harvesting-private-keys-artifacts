from __future__ import annotations

import pathlib
import sqlite3

import psycopg

from analysis.analyze.build import run as analyze_run
from analysis.analyze.config import AnalyzeConfig
from analysis.correlate import store
from analysis.correlate.build import run as correlate_run
from analysis.seed import catalog
from analysis.seed import pg as seed_pg

_FLOOR_BITS = 16


def _seed(conn: psycopg.Connection, *names: str) -> None:
    subset = tuple(next(s for s in catalog.CATALOG if s.name == n) for n in names)
    seed_pg.seed(conn, subset)
    conn.commit()


def _cfg(pg_url: str, sqlite_path: str) -> AnalyzeConfig:
    return AnalyzeConfig(pg_url=pg_url, sqlite_path=sqlite_path, jobs=1, floor_bits=_FLOOR_BITS)


def test_run_populates_leads_and_is_incremental(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "k-equal-d/secp256k1/ecdsa/raw", "zero-prefix/secp256k1/ecdsa/raw")
    corr_path = str(tmp_path / "correlations.sqlite")

    first = correlate_run(_cfg(pg_url, corr_path))
    assert first.correlated == first.total_scopes > 0

    db = store.connect(corr_path)
    try:
        n_leads = db.execute("SELECT count(*) FROM correlation_lead").fetchone()[0]
        assert n_leads > 0
        bad = db.execute(
            "SELECT count(*) FROM correlation_lead WHERE r IS NULL OR msg_hash IS NULL "
            "OR length(r) = 0 OR length(msg_hash) = 0"
        ).fetchone()[0]
        assert bad == 0
    finally:
        db.close()

    second = correlate_run(_cfg(pg_url, corr_path))
    assert second.correlated == 0
    assert second.skipped == second.total_scopes == first.total_scopes


def test_lead_content_key_joins_the_matching_analyze_signature(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "k-equal-d/secp256k1/ecdsa/raw", "zero-prefix/secp256k1/ecdsa/raw")
    dash_path = str(tmp_path / "dashboard.sqlite")
    corr_path = str(tmp_path / "correlations.sqlite")
    analyze_run(_cfg(pg_url, dash_path))
    correlate_run(_cfg(pg_url, corr_path))

    db = sqlite3.connect(dash_path)
    db.row_factory = sqlite3.Row
    try:
        db.execute("ATTACH DATABASE ? AS corr", (corr_path,))
        total_leads = db.execute("SELECT count(*) FROM corr.correlation_lead").fetchone()[0]
        assert total_leads > 0
        joined = db.execute(
            "SELECT count(*) FROM corr.correlation_lead cl "
            "JOIN key_scope ks ON ks.pubkey = cl.pubkey AND ks.source = cl.source "
            "JOIN signature s ON s.scope_id = ks.scope_id "
            "AND s.r = cl.r AND s.msg_hash = cl.msg_hash"
        ).fetchone()[0]
        assert joined == total_leads, f"{total_leads - joined} leads did not join a signature"

        rows = db.execute(
            "SELECT ks.recovered_private_key AS d, s.nonce AS nonce "
            "FROM corr.correlation_lead cl "
            "JOIN key_scope ks ON ks.pubkey = cl.pubkey AND ks.source = cl.source "
            "JOIN signature s ON s.scope_id = ks.scope_id "
            "AND s.r = cl.r AND s.msg_hash = cl.msg_hash "
            "WHERE cl.target = 'cross-field' AND cl.target_input = 'd' AND cl.length_bits >= 200"
        ).fetchall()
        assert rows, "the k==d scope must yield a full-length cross-field/d lead"
        for row in rows:
            assert bytes(row["nonce"]) == bytes(row["d"])
    finally:
        db.close()
