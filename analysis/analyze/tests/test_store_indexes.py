from __future__ import annotations

from analysis.analyze import store


def _plan(conn, sql: str) -> str:
    return " ".join(row["detail"] for row in conn.execute("EXPLAIN QUERY PLAN " + sql))


def test_signature_finding_sig_id_cascade_delete_uses_an_index() -> None:
    conn = store.connect(":memory:")
    store.ensure_schema(conn)

    detail = _plan(conn, "DELETE FROM signature_finding WHERE sig_id = 1")

    assert "SCAN" not in detail, f"unindexed cascade child delete would be O(N^2): {detail!r}"
    assert "idx_signature_finding_sig" in detail, detail
