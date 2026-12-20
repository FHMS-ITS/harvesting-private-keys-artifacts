from __future__ import annotations

import dataclasses
import pathlib
from decimal import Decimal

import pytest

from analysis.funds import store
from analysis.funds.report import WalletRow
from analysis.numbers.macros import ChainFunds
from analysis.paper_artifacts.orchestrate import _funds_by_chain


def _native(chain: str, *, key_id: int, balance_base: int, usd_rate: str | None) -> WalletRow:
    return WalletRow(
        key_id=key_id,
        chain=chain,
        address=f"addr-{chain}-{key_id}",
        address_type="p2wpkh" if chain == "bitcoin" else None,
        symbol="BTC" if chain == "bitcoin" else "ETH",
        asset_kind="native",
        asset_id=None,
        decimals=8 if chain == "bitcoin" else 18,
        balance_base=balance_base,
        volume_base=balance_base,
        max_base=balance_base,
        usd_rate=None if usd_rate is None else Decimal(usd_rate),
    )


def _evm_token(
    chain: str, *, key_id: int, contract: str, balance_base: int, decimals: int, usd_rate: str
) -> WalletRow:
    return WalletRow(
        key_id=key_id,
        chain=chain,
        address=f"addr-{chain}-{key_id}",
        address_type=None,
        symbol="USDC",
        asset_kind="erc20",
        asset_id=contract,
        decimals=decimals,
        balance_base=balance_base,
        volume_base=balance_base,
        max_base=balance_base,
        usd_rate=Decimal(usd_rate),
        measures_complete=False,
    )


def _write_funds_sqlite(path: pathlib.Path, chain: str, wallets: list[WalletRow]) -> None:
    conn = store.connect(str(path))
    try:
        store.ensure_schema(conn, chain)
        for wallet in wallets:
            store.insert_wallet(conn, wallet, series=[])
        store.write_build_meta(
            conn,
            store.BuildMeta(
                chain=chain,
                built_at="2026-01-01T00:00:00+00:00",
                as_of=None,
                cutoff_block=1,
                cutoff_date="2026-01-01",
                n_recovered_keys=len(wallets),
                coingecko_cache_hash="deadbeef",
                schema_provenance=None,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def test_native_base_and_usd_total_per_chain(tmp_path: pathlib.Path) -> None:
    _write_funds_sqlite(
        tmp_path / "funds-bitcoin.sqlite",
        "bitcoin",
        [
            _native("bitcoin", key_id=1, balance_base=100_000_000, usd_rate="50000"),
            _native("bitcoin", key_id=2, balance_base=50_000_000, usd_rate="50000"),
            _native("bitcoin", key_id=3, balance_base=999, usd_rate=None),
        ],
    )
    _write_funds_sqlite(
        tmp_path / "funds-ethereum.sqlite",
        "ethereum",
        [
            _native("ethereum", key_id=1, balance_base=2 * 10**18, usd_rate="2000"),
            _evm_token(
                "ethereum",
                key_id=1,
                contract="0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                balance_base=1_000_000,
                decimals=6,
                usd_rate="1",
            ),
        ],
    )

    result = _funds_by_chain(str(tmp_path))
    assert result == {
        "bitcoin": ChainFunds(
            native_base=150_000_999, decimals=8, symbol="btc", usd_total=75_000.0
        ),
        "ethereum": ChainFunds(
            native_base=2 * 10**18, decimals=18, symbol="eth", usd_total=4_001.0
        ),
    }
    assert result["bitcoin"].whole_coins == Decimal("1.50000999")
    assert result["ethereum"].whole_coins == Decimal("2")


def test_tokens_only_chain_has_zero_native_with_authoritative_decimals(
    tmp_path: pathlib.Path,
) -> None:
    _write_funds_sqlite(
        tmp_path / "funds-ethereum.sqlite",
        "ethereum",
        [
            _evm_token(
                "ethereum",
                key_id=1,
                contract="0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                balance_base=5_000_000,
                decimals=6,
                usd_rate="1",
            )
        ],
    )
    result = _funds_by_chain(str(tmp_path))
    assert result == {
        "ethereum": ChainFunds(native_base=0, decimals=18, symbol="eth", usd_total=5.0)
    }
    assert result["ethereum"].whole_coins == Decimal(0)


def test_native_decimals_drift_fails_loud(tmp_path: pathlib.Path) -> None:
    native = _native("bitcoin", key_id=1, balance_base=100_000_000, usd_rate="50000")
    bad = dataclasses.replace(native, decimals=6)
    _write_funds_sqlite(tmp_path / "funds-bitcoin.sqlite", "bitcoin", [bad])
    with pytest.raises(ValueError, match="decimals"):
        _funds_by_chain(str(tmp_path))


def test_empty_dir_fails_loud(tmp_path: pathlib.Path) -> None:
    with pytest.raises(ValueError, match="funds-\\*.sqlite"):
        _funds_by_chain(str(tmp_path))


def test_two_files_same_chain_fails_loud(tmp_path: pathlib.Path) -> None:
    _write_funds_sqlite(
        tmp_path / "funds-ethereum.sqlite",
        "ethereum",
        [_native("ethereum", key_id=1, balance_base=10**18, usd_rate="2000")],
    )
    _write_funds_sqlite(
        tmp_path / "funds-ethereum-current.sqlite",
        "ethereum",
        [_native("ethereum", key_id=2, balance_base=10**18, usd_rate="2000")],
    )
    with pytest.raises(ValueError, match="ethereum"):
        _funds_by_chain(str(tmp_path))
