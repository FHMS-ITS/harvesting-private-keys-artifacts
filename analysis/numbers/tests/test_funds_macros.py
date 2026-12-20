from __future__ import annotations

from decimal import Decimal

import pytest

from analysis.numbers.macros import (
    BitcoinAlgoFunds,
    ChainFunds,
    ConsistencyError,
    Gathered,
    Totals,
    Unavailable,
    _assert_bitcoin_algo_funds_consistent,
    _bitcoin_algo_funds_macros,
    _fmt_coins,
    _format_value,
    _funds_chain_macros,
    _totalfundsusd,
)

_EMPTY_TOTALS = Totals(
    total_recovered=0,
    by_algo={},
    hnp_recovered=0,
    reuse_recovered=0,
    intra_reuse_recovered=0,
    cross_reuse_recovered=0,
    single_sig_recovered=0,
    known_nonce_recovered=0,
    small_nonce_recovered=0,
    small_privatekey_recovered=0,
    ehnp_recovered=0,
    known_nonce_by_class={},
    bias_by_class={},
)


def _gathered(*, funds_by_chain, bitcoin_algo_funds=None) -> Gathered:
    return Gathered(
        population={},
        totals=_EMPTY_TOTALS,
        sixbit_needed_sigs=52,
        min_bias_by_curve={},
        ch_comptime_by_source=None,
        funds_by_chain=funds_by_chain,
        bitcoin_algo_funds=bitcoin_algo_funds,
    )


def _btc(native_base: int, *, usd_total: float) -> ChainFunds:
    return ChainFunds(native_base=native_base, decimals=8, symbol="btc", usd_total=usd_total)


def _eth(native_base: int, *, usd_total: float) -> ChainFunds:
    return ChainFunds(native_base=native_base, decimals=18, symbol="eth", usd_total=usd_total)


def test_whole_coins_is_exact_across_magnitudes() -> None:
    assert _btc(150_000_000, usd_total=0.0).whole_coins == Decimal("1.5")
    assert _eth(2_250_000_000_000_000_000, usd_total=0.0).whole_coins == Decimal("2.25")


def test_fmt_coins_trims_zeros_groups_thousands() -> None:
    assert _fmt_coins(Decimal("1.50000000")) == "1.5"
    assert _fmt_coins(Decimal("2.25")) == "2.25"
    assert _fmt_coins(Decimal("12")) == "12"
    assert _fmt_coins(Decimal("1234.5")) == "1,234.5"
    assert _fmt_coins(Decimal("0E-8")) == "0"


def test_format_value_coins_branch_renders_whole_coins() -> None:
    assert _format_value(Decimal("1234.50"), "coins") == "1,234.5"


def test_totalfundsusd_sums_every_built_chain() -> None:
    g = _gathered(
        funds_by_chain={
            "bitcoin": _btc(150_000_000, usd_total=75_000.0),
            "ethereum": _eth(2_250_000_000_000_000_000, usd_total=4_000.0),
        }
    )
    assert _totalfundsusd(g) == 79_000


def test_totalfundsusd_is_whole_dollars_lower_bound() -> None:
    g = _gathered(
        funds_by_chain={
            "bitcoin": _btc(1, usd_total=75_000.6),
            "ethereum": _eth(1, usd_total=4_000.6),
        }
    )
    assert _totalfundsusd(g) == 79_001


def test_totalfundsusd_unavailable_when_no_funds_dir_configured() -> None:
    result = _totalfundsusd(_gathered(funds_by_chain=None))
    assert isinstance(result, Unavailable)


def test_per_chain_funds_macros_emit_one_native_macro_per_built_chain_sorted() -> None:
    g = _gathered(
        funds_by_chain={
            "ethereum": _eth(2_250_000_000_000_000_000, usd_total=4_000.0),
            "bitcoin": _btc(150_000_000, usd_total=75_000.0),
        }
    )
    macros = _funds_chain_macros(g)
    assert [m.name for m in macros] == ["bitcoinfunds", "ethereumfunds"]
    assert all(m.kind == "coins" for m in macros)
    assert {m.name: m.derive(g) for m in macros} == {
        "bitcoinfunds": Decimal("1.5"),
        "ethereumfunds": Decimal("2.25"),
    }


def test_a_built_but_empty_chain_renders_a_real_zero_not_missing() -> None:
    g = _gathered(funds_by_chain={"cardano": ChainFunds(0, 6, "ada", 0.0)})
    macros = _funds_chain_macros(g)
    assert [m.name for m in macros] == ["cardanofunds"]
    assert macros[0].derive(g) == Decimal(0)
    assert _format_value(macros[0].derive(g), macros[0].kind) == "0"


def test_no_per_chain_macros_when_funds_unconfigured() -> None:
    assert _funds_chain_macros(_gathered(funds_by_chain=None)) == ()


def test_bitcoin_algo_funds_macros_emit_native_and_usd_per_algo() -> None:
    g = _gathered(
        funds_by_chain={"bitcoin": _btc(150_000_000, usd_total=6_581_494.72)},
        bitcoin_algo_funds=BitcoinAlgoFunds(
            ecdsa=_btc(50_000_000, usd_total=118_320.0),
            schnorr=_btc(100_000_000, usd_total=6_463_174.80),
        ),
    )
    macros = _bitcoin_algo_funds_macros(g)
    assert [m.name for m in macros] == [
        "bitcoinecdsafunds",
        "bitcoinecdsafundsusd",
        "bitcoinschnorrfunds",
        "bitcoinschnorrfundsusd",
    ]
    kinds = {m.name: m.kind for m in macros}
    assert kinds["bitcoinecdsafunds"] == "coins"
    assert kinds["bitcoinschnorrfunds"] == "coins"
    assert kinds["bitcoinecdsafundsusd"] == "int"
    assert kinds["bitcoinschnorrfundsusd"] == "int"
    rendered = {m.name: _format_value(m.derive(g), m.kind) for m in macros}
    assert rendered == {
        "bitcoinecdsafunds": "0.5",
        "bitcoinecdsafundsusd": "118,320",
        "bitcoinschnorrfunds": "1",
        "bitcoinschnorrfundsusd": "6,463,174",
    }


def test_bitcoin_algo_native_funds_sum_to_bitcoinfunds() -> None:
    g = _gathered(
        funds_by_chain={"bitcoin": _btc(150_000_000, usd_total=0.0)},
        bitcoin_algo_funds=BitcoinAlgoFunds(
            ecdsa=_btc(50_000_000, usd_total=0.0),
            schnorr=_btc(100_000_000, usd_total=0.0),
        ),
    )
    macros = {m.name: m for m in _bitcoin_algo_funds_macros(g)}
    bitcoinfunds = {m.name: m for m in _funds_chain_macros(g)}["bitcoinfunds"]
    assert macros["bitcoinecdsafunds"].derive(g) + macros["bitcoinschnorrfunds"].derive(
        g
    ) == bitcoinfunds.derive(g)


def test_no_bitcoin_algo_funds_macros_when_absent() -> None:
    assert _bitcoin_algo_funds_macros(_gathered(funds_by_chain=None)) == ()


def test_bitcoin_algo_funds_consistency_partition_holds() -> None:
    g = _gathered(
        funds_by_chain={"bitcoin": _btc(150_000_000, usd_total=0.0)},
        bitcoin_algo_funds=BitcoinAlgoFunds(
            ecdsa=_btc(50_000_000, usd_total=0.0),
            schnorr=_btc(100_000_000, usd_total=0.0),
        ),
    )
    _assert_bitcoin_algo_funds_consistent(g)


def test_bitcoin_algo_funds_consistency_fails_loud_on_drift() -> None:
    g = _gathered(
        funds_by_chain={"bitcoin": _btc(150_000_000, usd_total=0.0)},
        bitcoin_algo_funds=BitcoinAlgoFunds(
            ecdsa=_btc(50_000_000, usd_total=0.0),
            schnorr=_btc(99_999_999, usd_total=0.0),
        ),
    )
    with pytest.raises(ConsistencyError):
        _assert_bitcoin_algo_funds_consistent(g)


def test_bitcoin_algo_funds_consistency_noop_when_split_absent() -> None:
    _assert_bitcoin_algo_funds_consistent(
        _gathered(funds_by_chain={"bitcoin": _btc(1, usd_total=0.0)})
    )
    _assert_bitcoin_algo_funds_consistent(_gathered(funds_by_chain=None))
