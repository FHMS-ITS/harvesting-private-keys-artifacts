from __future__ import annotations

import psycopg

from analysis.seed import catalog, pg


def test_seed_and_self_test_round_trip(conn: psycopg.Connection) -> None:
    planted = pg.seed(conn)
    conn.commit()
    verified = pg.self_test(conn)
    assert planted == len(catalog.CATALOG)
    assert verified == len(catalog.CATALOG)


def test_reseed_is_idempotent(conn: psycopg.Connection) -> None:
    pg.seed(conn)
    conn.commit()
    first = _counts(conn)
    pg.seed(conn)
    conn.commit()
    assert _counts(conn) == first


def test_eddsa_and_replay_blob_present(conn: psycopg.Connection) -> None:
    pg.seed(conn)
    conn.commit()
    eddsa = conn.execute("SELECT count(*) FROM bn.pubkeys WHERE curve IN (8, 9)").fetchone()[0]
    assert eddsa > 0
    missing = conn.execute(
        "SELECT count(*) FROM bn.key_break_class WHERE replay IS NULL"
    ).fetchone()[0]
    assert missing == 0
    pooled_keys = conn.execute("SELECT count(*) FROM bn.keys WHERE source = '@pooled'").fetchone()[
        0
    ]
    assert pooled_keys > 0


def _counts(conn: psycopg.Connection) -> dict[str, int]:
    tables = (
        "bn.pubkeys",
        "bn.keys",
        "bn.signatures",
        "bn.key_break_class",
    )
    return {t: conn.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in tables}
