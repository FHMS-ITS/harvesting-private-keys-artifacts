from __future__ import annotations

import psycopg
import pytest

from analysis.analyze import store
from analysis.analyze.build import run
from analysis.analyze.config import AnalyzeConfig
from analysis.analyze.errors import AnalyzeError
from analysis.analyze.store import FindingResult, ScopeResult
from analysis.seed import pg as seed_pg

_OLD_FINDING_TABLE = (
    "CREATE TABLE finding (finding_id INTEGER PRIMARY KEY, scope_id INTEGER, class INTEGER, "
    "bias_class TEXT, bias_size INTEGER, position TEXT, bias_offset INTEGER, "
    "shared_pattern BLOB, needs_review INTEGER, review_reason TEXT);"
)

_PRE_SOURCE_TABLES = (
    "CREATE TABLE finding (finding_id INTEGER PRIMARY KEY, scope_id INTEGER, class INTEGER, "
    "bias_class TEXT, bias_size INTEGER, position TEXT, bias_offset INTEGER, shared_pattern BLOB, "
    "needs_review INTEGER, review_reason TEXT, window_offset INTEGER);"
    "CREATE TABLE signature (sig_id INTEGER PRIMARY KEY, scope_id INTEGER, ordinal INTEGER, "
    "r BLOB, s BLOB, msg_hash BLOB, nonce BLOB, block_time INTEGER, block_height INTEGER);"
)


def _finding(bias_class: str, *, window_offset: int | None) -> FindingResult:
    return FindingResult(
        break_class=1,
        bias_class=bias_class,
        bias_size=8,
        position="prefix",
        bias_offset=None,
        shared_pattern=None,
        needs_review=False,
        review_reason=None,
        biased_ordinals=(),
        orientations=(),
        window_offset=window_offset,
    )


def _scope(pubkey: bytes, *findings: FindingResult) -> ScopeResult:
    return ScopeResult(
        pubkey=pubkey,
        source="bitcoin",
        curve="secp256k1",
        algo=1,
        recovered_private_key=b"\x11" * 32,
        signature_count=1,
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=(),
        findings=findings,
    )


@pytest.fixture
def db(tmp_path):
    conn = store.connect(str(tmp_path / "t.sqlite"))
    store.ensure_schema(conn)
    yield conn
    conn.close()


def test_window_offset_round_trip(db) -> None:
    pk = b"\x02" + b"\x30" * 32
    store.write_scope(db, _scope(pk, _finding("zero-prefix", window_offset=7)))
    db.commit()

    scope_id = db.execute("SELECT scope_id FROM key_scope WHERE pubkey = ?", (pk,)).fetchone()[0]
    header = store.scope_header(db, scope_id)

    assert header["findings"][0]["window_offset"] == 7


def test_window_offset_none_round_trips_as_null(db) -> None:
    pk = b"\x02" + b"\x31" * 32
    store.write_scope(db, _scope(pk, _finding("nonce-is-hash", window_offset=None)))
    db.commit()

    scope_id = db.execute("SELECT scope_id FROM key_scope WHERE pubkey = ?", (pk,)).fetchone()[0]
    header = store.scope_header(db, scope_id)

    assert header["findings"][0]["window_offset"] is None


def test_ensure_schema_migrates_an_old_finding_table(tmp_path) -> None:
    old = store.connect(str(tmp_path / "old.sqlite"))
    old.executescript(
        "CREATE TABLE finding (finding_id INTEGER PRIMARY KEY, scope_id INTEGER, class INTEGER, "
        "bias_class TEXT, bias_size INTEGER, position TEXT, bias_offset INTEGER, "
        "shared_pattern BLOB, needs_review INTEGER, review_reason TEXT);"
    )
    old.commit()
    assert not store._has_column(old, "finding", "window_offset")

    store.ensure_schema(old)

    assert store._has_column(old, "finding", "window_offset")
    old.execute(
        "INSERT INTO finding (scope_id, class, bias_class, bias_size, position, bias_offset, "
        "shared_pattern, needs_review, review_reason, window_offset) "
        "VALUES (1, 1, 'zero-prefix', 8, 'prefix', NULL, NULL, 0, NULL, 3)"
    )
    old.commit()
    old.close()


def test_run_refuses_incremental_over_a_pre_window_offset_sqlite(pg_url, tmp_path) -> None:
    sqlite_path = str(tmp_path / "old.sqlite")
    old = store.connect(sqlite_path)
    old.executescript(_OLD_FINDING_TABLE)
    old.commit()
    old.close()

    cfg = AnalyzeConfig(pg_url=pg_url, sqlite_path=sqlite_path, jobs=1, floor_bits=16)
    with pytest.raises(AnalyzeError, match="window_offset"):
        run(cfg)


def test_needs_rebuild_forces_rebuild_when_signature_source_absent(tmp_path) -> None:
    old = store.connect(str(tmp_path / "old.sqlite"))
    old.executescript(_PRE_SOURCE_TABLES)
    old.commit()
    assert store._has_column(old, "signature", "block_time")
    assert not store._has_column(old, "signature", "source")
    assert store.needs_rebuild(old) is True
    old.close()


def test_run_refuses_incremental_over_a_pre_source_sqlite(pg_url, tmp_path) -> None:
    sqlite_path = str(tmp_path / "old.sqlite")
    old = store.connect(sqlite_path)
    old.executescript(_PRE_SOURCE_TABLES)
    old.commit()
    old.close()

    cfg = AnalyzeConfig(pg_url=pg_url, sqlite_path=sqlite_path, jobs=1, floor_bits=16)
    with pytest.raises(AnalyzeError, match="source"):
        run(cfg)


def test_run_rebuild_flag_wipes_and_rebuilds(pg_url, tmp_path) -> None:
    with psycopg.connect(pg_url) as conn:
        seed_pg.seed(conn)
        conn.commit()

    sqlite_path = str(tmp_path / "old2.sqlite")
    orphan_pubkey = b"\xff" * 33
    old = store.connect(sqlite_path)
    old.executescript(
        "CREATE TABLE key_scope (scope_id INTEGER PRIMARY KEY, pubkey BLOB, source TEXT, "
        "curve TEXT, algo INTEGER, recovered_private_key BLOB, signature_count INTEGER, "
        "analyzed_at_signature_count INTEGER, exhibits_reuse INTEGER, reuse_r BLOB, "
        "reuse_kind INTEGER);" + _OLD_FINDING_TABLE
    )
    old.execute(
        "INSERT INTO key_scope VALUES (1, ?, 'nowhere-in-pg', 'secp256k1', 1, x'11', 1, 1, 0, "
        "NULL, NULL)",
        (orphan_pubkey,),
    )
    old.commit()
    old.close()

    cfg = AnalyzeConfig(pg_url=pg_url, sqlite_path=sqlite_path, jobs=1, floor_bits=16, rebuild=True)
    run(cfg)

    fresh = store.connect(sqlite_path)
    assert store._has_column(fresh, "finding", "window_offset")
    survivor = fresh.execute(
        "SELECT 1 FROM key_scope WHERE pubkey = ?", (orphan_pubkey,)
    ).fetchone()
    fresh.close()
    assert survivor is None, "the orphan scope survived — this migrated in place, not rebuilt"
