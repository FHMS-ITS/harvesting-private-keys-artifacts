from __future__ import annotations

import psycopg
import pytest

from analysis.fingerprint import cross_source as fp_cross


@pytest.fixture(autouse=True)
def _isolated_keys(pg_conn: psycopg.Connection):
    pg_conn.execute("TRUNCATE bn.keys, bn.key_break_class CASCADE")
    yield
    pg_conn.rollback()


def _key(conn: psycopg.Connection, pubkey: bytes, source: str, *, status: int) -> None:
    conn.execute(
        "INSERT INTO bn.keys (pubkey, source, curve, algo, status) VALUES (%s, %s, 1, 1, %s)",
        (pubkey, source, status),
    )


_A = bytes([0xA1]) + bytes(32)
_B = bytes([0xB2]) + bytes(32)
_C = bytes([0xC3]) + bytes(32)
_D = bytes([0xD4]) + bytes(32)
_E = bytes([0xE5]) + bytes(32)

_ACTIVE = 1
_BROKEN = 2


def test_full_population_combos_and_broken_subset_reconcile(pg_conn: psycopg.Connection) -> None:
    _key(pg_conn, _A, "bitcoin", status=_BROKEN)
    _key(pg_conn, _A, "eth-mainnet", status=_BROKEN)
    _key(pg_conn, _B, "bitcoin", status=_ACTIVE)
    _key(pg_conn, _B, "eth-mainnet", status=_ACTIVE)
    _key(pg_conn, _B, "solana", status=_ACTIVE)
    _key(pg_conn, _C, "bitcoin", status=_ACTIVE)
    _key(pg_conn, _D, "bitcoin", status=_ACTIVE)
    _key(pg_conn, _D, "@pooled", status=_ACTIVE)
    _key(pg_conn, _E, "eth-mainnet", status=_BROKEN)
    _key(pg_conn, _E, "solana", status=_BROKEN)

    facts = fp_cross.build(pg_conn, full_population=True)

    assert facts.scanned_full is True
    assert facts.total_keys == 3
    assert facts.broken_keys == 2

    combos = {c.sources: c for c in facts.combos}
    assert set(combos) == {
        ("bitcoin", "eth-mainnet"),
        ("bitcoin", "eth-mainnet", "solana"),
        ("eth-mainnet", "solana"),
    }
    assert (combos[("bitcoin", "eth-mainnet")].keys, combos[("bitcoin", "eth-mainnet")].broken) == (
        1,
        1,
    )
    assert (
        combos[("bitcoin", "eth-mainnet", "solana")].keys,
        combos[("bitcoin", "eth-mainnet", "solana")].broken,
    ) == (1, 0)
    assert (combos[("eth-mainnet", "solana")].keys, combos[("eth-mainnet", "solana")].broken) == (
        1,
        1,
    )

    for combo in facts.combos:
        assert combo.broken <= combo.keys


def test_full_population_excludes_pooled_only_and_single_source(
    pg_conn: psycopg.Connection,
) -> None:
    _key(pg_conn, _D, "bitcoin", status=_ACTIVE)
    _key(pg_conn, _D, "@pooled", status=_ACTIVE)
    _key(pg_conn, _C, "solana", status=_ACTIVE)

    facts = fp_cross.build(pg_conn, full_population=True)

    assert facts.total_keys == 0
    assert facts.combos == ()
