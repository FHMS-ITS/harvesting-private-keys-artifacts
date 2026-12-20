from __future__ import annotations

import pathlib
import types
from decimal import Decimal

import pytest

from analysis.funds import store
from analysis.funds.report import WalletRow
from analysis.numbers.macros import BitcoinAlgoFunds, ChainFunds
from analysis.paper_artifacts.orchestrate import _bitcoin_algo_funds

_ECDSA_PK_A = b"\x02" + bytes(range(32))
_ECDSA_PK_B = b"\x03" + bytes(range(1, 33))
_SCHNORR_PK = bytes(range(100, 132))


def _native(key_id: int, balance_base: int, usd_rate: str | None) -> WalletRow:
    return WalletRow(
        key_id=key_id,
        chain="bitcoin",
        address=f"addr-{key_id}",
        address_type="p2wpkh",
        symbol="BTC",
        asset_kind="native",
        asset_id=None,
        decimals=8,
        balance_base=balance_base,
        volume_base=balance_base,
        max_base=balance_base,
        usd_rate=None if usd_rate is None else Decimal(usd_rate),
    )


def _write_bitcoin_funds(
    path: pathlib.Path,
    wallets: list[WalletRow],
    recovered: list[tuple[int, bytes]],
) -> None:
    conn = store.connect(str(path))
    try:
        store.ensure_schema(conn, "bitcoin")
        store.upsert_keys(
            conn, [types.SimpleNamespace(key_id=kid, pubkey=pk) for kid, pk in recovered]
        )
        for wallet in wallets:
            store.insert_wallet(conn, wallet, series=[])
        store.write_build_meta(
            conn,
            store.BuildMeta(
                chain="bitcoin",
                built_at="2026-01-01T00:00:00+00:00",
                as_of=None,
                cutoff_block=1,
                cutoff_date="2026-01-01",
                n_recovered_keys=len(recovered),
                coingecko_cache_hash="deadbeef",
                schema_provenance=None,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def test_splits_funds_by_recovery_algo(tmp_path: pathlib.Path) -> None:
    _write_bitcoin_funds(
        tmp_path / "funds-bitcoin.sqlite",
        wallets=[
            _native(key_id=1, balance_base=100_000_000, usd_rate="50000"),
            _native(key_id=2, balance_base=50_000_000, usd_rate="50000"),
            _native(key_id=3, balance_base=200_000_000, usd_rate="50000"),
        ],
        recovered=[(1, _ECDSA_PK_A), (2, _ECDSA_PK_B), (3, _SCHNORR_PK)],
    )
    result = _bitcoin_algo_funds(str(tmp_path))
    assert result == BitcoinAlgoFunds(
        ecdsa=ChainFunds(native_base=150_000_000, decimals=8, symbol="btc", usd_total=75_000.0),
        schnorr=ChainFunds(native_base=200_000_000, decimals=8, symbol="btc", usd_total=100_000.0),
    )


def test_all_one_algo_gives_the_other_a_real_zero(tmp_path: pathlib.Path) -> None:
    _write_bitcoin_funds(
        tmp_path / "funds-bitcoin.sqlite",
        wallets=[_native(key_id=1, balance_base=100_000_000, usd_rate="50000")],
        recovered=[(1, _ECDSA_PK_A)],
    )
    result = _bitcoin_algo_funds(str(tmp_path))
    assert result is not None
    assert result.schnorr == ChainFunds(native_base=0, decimals=8, symbol="btc", usd_total=0.0)
    assert result.ecdsa.native_base == 100_000_000


def test_returns_none_when_no_bitcoin_funds_built(tmp_path: pathlib.Path) -> None:
    eth = WalletRow(
        key_id=1,
        chain="ethereum",
        address="0xabc",
        address_type=None,
        symbol="ETH",
        asset_kind="native",
        asset_id=None,
        decimals=18,
        balance_base=10**18,
        volume_base=10**18,
        max_base=10**18,
        usd_rate=Decimal("2000"),
    )
    conn = store.connect(str(tmp_path / "funds-ethereum.sqlite"))
    try:
        store.ensure_schema(conn, "ethereum")
        store.upsert_keys(conn, [types.SimpleNamespace(key_id=1, pubkey=_ECDSA_PK_A)])
        store.insert_wallet(conn, eth, series=[])
        store.write_build_meta(
            conn,
            store.BuildMeta(
                chain="ethereum",
                built_at="2026-01-01T00:00:00+00:00",
                as_of=None,
                cutoff_block=1,
                cutoff_date="2026-01-01",
                n_recovered_keys=1,
                coingecko_cache_hash="deadbeef",
                schema_provenance=None,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    assert _bitcoin_algo_funds(str(tmp_path)) is None


def test_wallet_without_recovered_key_fails_loud(tmp_path: pathlib.Path) -> None:
    _write_bitcoin_funds(
        tmp_path / "funds-bitcoin.sqlite",
        wallets=[_native(key_id=7, balance_base=1, usd_rate=None)],
        recovered=[],
    )
    with pytest.raises(ValueError, match="recovered_key"):
        _bitcoin_algo_funds(str(tmp_path))


def test_non_secp256k1_pubkey_length_fails_loud(tmp_path: pathlib.Path) -> None:
    _write_bitcoin_funds(
        tmp_path / "funds-bitcoin.sqlite",
        wallets=[_native(key_id=1, balance_base=1, usd_rate=None)],
        recovered=[(1, bytes(31))],
    )
    with pytest.raises(ValueError, match="pubkey"):
        _bitcoin_algo_funds(str(tmp_path))
