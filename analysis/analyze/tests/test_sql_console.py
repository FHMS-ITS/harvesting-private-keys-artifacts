from __future__ import annotations

import pytest

from analysis.analyze import store
from analysis.analyze.store import SqlConsoleError


def _finding() -> store.FindingResult:
    return store.FindingResult(
        break_class=1,
        bias_class="zero-prefix",
        bias_size=8,
        position="prefix",
        bias_offset=None,
        shared_pattern=None,
        needs_review=False,
        review_reason=None,
        biased_ordinals=(),
        orientations=(),
        window_offset=0,
    )


@pytest.fixture
def db(tmp_path):
    conn = store.connect(str(tmp_path / "t.sqlite"))
    store.ensure_schema(conn)
    for i in range(5):
        conn_scope = store.ScopeResult(
            pubkey=b"\x02" + bytes([i + 1]) * 32,
            source="bitcoin",
            curve="secp256k1",
            algo=1,
            recovered_private_key=b"\x11" * 32,
            signature_count=i + 1,
            exhibits_reuse=False,
            reuse_r=None,
            reuse_kind=None,
            signatures=(),
            findings=(_finding(),),
        )
        store.write_scope(conn, conn_scope)
    conn.commit()
    yield conn
    conn.close()


def test_select_returns_columns_and_rows(db) -> None:
    result = store.run_readonly_select(db, "SELECT source, signature_count FROM key_scope")
    assert result.columns == ["source", "signature_count"]
    assert len(result.rows) == 5
    assert not result.truncated


def test_with_cte_is_allowed(db) -> None:
    result = store.run_readonly_select(
        db, "WITH s AS (SELECT signature_count AS c FROM key_scope) SELECT sum(c) FROM s"
    )
    assert result.rows == [(1 + 2 + 3 + 4 + 5,)]


@pytest.mark.parametrize(
    "query",
    [
        "INSERT INTO key_scope (pubkey) VALUES (x'02')",
        "UPDATE key_scope SET source = 'x'",
        "DELETE FROM key_scope",
        "DROP TABLE key_scope",
        "ALTER TABLE key_scope ADD COLUMN z INTEGER",
        "CREATE TABLE evil (x)",
        "PRAGMA writable_schema = 1",
        "ATTACH DATABASE 'x.db' AS x",
    ],
)
def test_non_select_is_rejected(db, query: str) -> None:
    with pytest.raises(SqlConsoleError):
        store.run_readonly_select(db, query)
    assert store.run_readonly_select(db, "SELECT count(*) FROM key_scope").rows == [(5,)]


def test_multi_statement_is_rejected(db) -> None:
    with pytest.raises(SqlConsoleError):
        store.run_readonly_select(db, "SELECT 1; DROP TABLE key_scope")


def test_authorizer_blocks_a_write_that_passes_the_text_gate(db) -> None:
    with pytest.raises(SqlConsoleError):
        store.run_readonly_select(db, "WITH t AS (SELECT 1) DELETE FROM key_scope")
    assert store.run_readonly_select(db, "SELECT count(*) FROM key_scope").rows == [(5,)]


def test_row_cap_truncates(db) -> None:
    result = store.run_readonly_select(db, "SELECT scope_id FROM key_scope", row_cap=2)
    assert len(result.rows) == 2
    assert result.truncated


def test_malformed_sql_is_a_friendly_error(db) -> None:
    with pytest.raises(SqlConsoleError):
        store.run_readonly_select(db, "SELECT no_such_column FROM key_scope")


def test_connection_is_writable_again_after_a_console_run(db) -> None:
    store.run_readonly_select(db, "SELECT 1")
    db.execute("UPDATE key_scope SET source = 'electrum' WHERE signature_count = 1")
    db.commit()


def test_schema_sql_lists_the_create_tables(db) -> None:
    schema = store.schema_sql(db)
    joined = "\n".join(schema)
    assert "CREATE TABLE" in joined
    assert "key_scope" in joined
    assert "signature_finding" in joined
