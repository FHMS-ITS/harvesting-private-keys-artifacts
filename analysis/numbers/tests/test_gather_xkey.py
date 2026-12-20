from __future__ import annotations

import psycopg

from analysis.numbers.macros import xkey_stats_by_source

_CURVE = 1
_PK_A = b"\x02" + b"\xaa" * 32
_PK_B = b"\x02" + b"\xbb" * 32
_PK_C = b"\x02" + b"\xcc" * 32
_PK_D = b"\x02" + b"\xdd" * 32

_STATUS_BROKEN = 2


def _truncate(conn: psycopg.Connection) -> None:
    conn.execute("TRUNCATE bn.nonce_reuse_members, bn.key_break_class, bn.keys CASCADE")
    conn.commit()


def _member(
    conn: psycopg.Connection, *, r: bytes, pubkey: bytes, source: str, msg_hash: bytes
) -> None:
    conn.execute(
        "INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash) "
        "VALUES (%s, %s, %s, %s, %s)",
        (_CURVE, r, pubkey, source, msg_hash),
    )


def _key(conn: psycopg.Connection, *, pubkey: bytes, source: str, status: int) -> None:
    conn.execute(
        "INSERT INTO bn.keys (pubkey, source, curve, algo, status) VALUES (%s, %s, 1, 1, %s)",
        (pubkey, source, status),
    )


def test_a_pair_sharing_two_msg_hashes_under_one_r_counts_once(
    pg_conn: psycopg.Connection,
) -> None:
    _truncate(pg_conn)
    r = b"\x11" * 32
    _member(pg_conn, r=r, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=r, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x02" * 32)
    _member(pg_conn, r=r, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x03" * 32)
    pg_conn.commit()

    assert xkey_stats_by_source(pg_conn)["bitcoin"].pairs == 1


def test_a_pair_sharing_two_different_r_values_counts_once(pg_conn: psycopg.Connection) -> None:
    _truncate(pg_conn)
    _member(pg_conn, r=b"\x11" * 32, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=b"\x11" * 32, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x02" * 32)
    _member(pg_conn, r=b"\x22" * 32, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x03" * 32)
    _member(pg_conn, r=b"\x22" * 32, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x04" * 32)
    pg_conn.commit()

    stats = xkey_stats_by_source(pg_conn)["bitcoin"]
    assert stats.pairs == 1
    assert stats.nonces == 2
    assert stats.clusters == 1
    assert stats.total == 2


def test_cross_source_pairs_are_not_counted_in_either_source(pg_conn: psycopg.Connection) -> None:
    _truncate(pg_conn)
    r = b"\x11" * 32
    _member(pg_conn, r=r, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=r, pubkey=_PK_B, source="electrum", msg_hash=b"\x02" * 32)
    pg_conn.commit()

    assert xkey_stats_by_source(pg_conn) == {}


def test_three_way_collision_counts_three_pairs(pg_conn: psycopg.Connection) -> None:
    _truncate(pg_conn)
    r = b"\x11" * 32
    _member(pg_conn, r=r, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=r, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x02" * 32)
    _member(pg_conn, r=r, pubkey=_PK_C, source="bitcoin", msg_hash=b"\x03" * 32)
    pg_conn.commit()

    stats = xkey_stats_by_source(pg_conn)["bitcoin"]
    assert stats.pairs == 3
    assert stats.total == 3
    assert stats.clusters == 1


def test_large_reuse_group_pair_count_at_scale(pg_conn: psycopg.Connection) -> None:
    _truncate(pg_conn)
    r = b"\x11" * 32
    pubkeys = [b"\x02" + i.to_bytes(32, "big") for i in range(1, 201)]
    for i, pk in enumerate(pubkeys):
        _member(pg_conn, r=r, pubkey=pk, source="bitcoin", msg_hash=bytes([i % 256]) * 32)
    pg_conn.commit()

    stats = xkey_stats_by_source(pg_conn)["bitcoin"]
    assert stats.pairs == 200 * 199 // 2
    assert stats.total == 200
    assert stats.clusters == 1


def test_h1_small_nonce_precedence_excludes_the_group(pg_conn: psycopg.Connection) -> None:
    _truncate(pg_conn)
    r = b"\x11" * 32
    _member(pg_conn, r=r, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=r, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x02" * 32)
    pg_conn.execute(
        "INSERT INTO bn.key_break_class (pubkey, source, class, replay) VALUES (%s, %s, 5, %s)",
        (
            _PK_A,
            "bitcoin",
            psycopg.types.json.Jsonb({
                "v": 1,
                "class": 5,
                "curve": _CURVE,
                "signatures": [{"r": r.hex(), "msg_hash": (b"\x01" * 32).hex()}],
            }),
        ),
    )
    pg_conn.commit()

    assert xkey_stats_by_source(pg_conn) == {}


def test_total_broken_unbroken_and_nonces_for_a_simple_group(pg_conn: psycopg.Connection) -> None:
    _truncate(pg_conn)
    r = b"\x11" * 32
    _member(pg_conn, r=r, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=r, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x02" * 32)
    _key(pg_conn, pubkey=_PK_A, source="bitcoin", status=_STATUS_BROKEN)
    _key(pg_conn, pubkey=_PK_B, source="bitcoin", status=1)
    pg_conn.commit()

    stats = xkey_stats_by_source(pg_conn)["bitcoin"]
    assert stats.total == 2
    assert stats.broken == 1
    assert stats.unbroken == 1
    assert stats.nonces == 1
    assert stats.clusters == 1


def test_broken_counts_recovery_by_any_attack_not_the_member_flag(
    pg_conn: psycopg.Connection,
) -> None:
    _truncate(pg_conn)
    r = b"\x11" * 32
    _member(pg_conn, r=r, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=r, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x02" * 32)
    _key(pg_conn, pubkey=_PK_A, source="bitcoin", status=_STATUS_BROKEN)
    pg_conn.commit()

    stats = xkey_stats_by_source(pg_conn)["bitcoin"]
    assert stats.broken == 1
    assert stats.unbroken == 1


def test_clusters_merge_transitively_across_two_nonces(pg_conn: psycopg.Connection) -> None:
    _truncate(pg_conn)
    _member(pg_conn, r=b"\x11" * 32, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=b"\x11" * 32, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x02" * 32)
    _member(pg_conn, r=b"\x22" * 32, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x03" * 32)
    _member(pg_conn, r=b"\x22" * 32, pubkey=_PK_C, source="bitcoin", msg_hash=b"\x04" * 32)
    pg_conn.commit()

    stats = xkey_stats_by_source(pg_conn)["bitcoin"]
    assert stats.total == 3
    assert stats.nonces == 2
    assert stats.pairs == 2
    assert stats.clusters == 1


def test_disjoint_groups_are_separate_clusters(pg_conn: psycopg.Connection) -> None:
    _truncate(pg_conn)
    _member(pg_conn, r=b"\x11" * 32, pubkey=_PK_A, source="bitcoin", msg_hash=b"\x01" * 32)
    _member(pg_conn, r=b"\x11" * 32, pubkey=_PK_B, source="bitcoin", msg_hash=b"\x02" * 32)
    _member(pg_conn, r=b"\x22" * 32, pubkey=_PK_C, source="bitcoin", msg_hash=b"\x03" * 32)
    _member(pg_conn, r=b"\x22" * 32, pubkey=_PK_D, source="bitcoin", msg_hash=b"\x04" * 32)
    pg_conn.commit()

    stats = xkey_stats_by_source(pg_conn)["bitcoin"]
    assert stats.total == 4
    assert stats.nonces == 2
    assert stats.clusters == 2
    assert stats.pairs == 2
