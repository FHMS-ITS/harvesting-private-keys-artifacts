from __future__ import annotations

from analysis.numbers.macros import (
    _HOURS_PER_YEAR,
    Gathered,
    Totals,
    Unavailable,
    _corpus_evaluated,
    _corpus_keys,
    _corpus_sigs,
    _cpu_source_macros,
    _source_corpus_overall,
    _source_groups,
    _source_signatures,
)
from analysis.tables.signature_sources import SourcePopulation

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


def _gathered(*, population, ch_comptime_by_source=None) -> Gathered:
    return Gathered(
        population=population,
        totals=_EMPTY_TOTALS,
        sixbit_needed_sigs=52,
        min_bias_by_curve={},
        ch_comptime_by_source=ch_comptime_by_source,
        funds_by_chain=None,
    )


def test_solana_signatures_aliases_the_source_total_sigs() -> None:
    g = _gathered(
        population={
            ("solana", 3): SourcePopulation(
                keys=10, signatures=500, evaluated=10, curve_codes=frozenset({8})
            ),
        }
    )

    assert _source_signatures(g, source="solana") == 500
    totalsigs = dict(
        (name, value)
        for name, value, *_ in _source_corpus_overall(
            _source_groups(g.population, "solana"), "solana", "solana"
        )
    )["solanatotalsigs"]
    assert _source_signatures(g, source="solana") == totalsigs


def test_solana_signatures_unavailable_when_no_solana_population() -> None:
    g = _gathered(
        population={
            ("bitcoin", 1): SourcePopulation(
                keys=1, signatures=1, evaluated=1, curve_codes=frozenset({1})
            )
        }
    )

    result = _source_signatures(g, source="solana")

    assert isinstance(result, Unavailable)
    assert "solana" in result.reason


def test_cpu_source_macros_render_missing_when_ch_unconfigured() -> None:
    g = _gathered(
        population={
            ("bitcoin", 1): SourcePopulation(
                keys=1, signatures=1, evaluated=1, curve_codes=frozenset({1})
            )
        },
        ch_comptime_by_source=None,
    )

    macros = _cpu_source_macros(g)

    assert [m.name for m in macros] == ["bitcoincpuhours", "bitcoincpuyears"]
    assert all(isinstance(m.derive(g), Unavailable) for m in macros)


def test_cpu_source_macros_render_real_hours_and_years_when_ch_configured() -> None:
    g = _gathered(
        population={
            ("bitcoin", 1): SourcePopulation(
                keys=1, signatures=1, evaluated=1, curve_codes=frozenset({1})
            )
        },
        ch_comptime_by_source={"bitcoin": 3.6e9 * 2.5},
    )

    hours_macro, years_macro = _cpu_source_macros(g)

    assert hours_macro.derive(g) == 2.5
    assert _HOURS_PER_YEAR == 8760
    assert years_macro.derive(g) == 2.5 / 8760


def test_cpu_source_macros_default_to_zero_for_a_source_ch_never_saw() -> None:
    g = _gathered(
        population={
            ("cardano", 1): SourcePopulation(
                keys=1, signatures=1, evaluated=1, curve_codes=frozenset({1})
            )
        },
        ch_comptime_by_source={"bitcoin": 3.6e9},
    )

    hours_macro, years_macro = _cpu_source_macros(g)

    assert hours_macro.derive(g) == 0.0
    assert years_macro.derive(g) == 0.0


def test_corpus_sigs_total_and_split_by_algo() -> None:
    g = _gathered(
        population={
            ("bitcoin", 1): SourcePopulation(
                keys=1, signatures=100, evaluated=1, curve_codes=frozenset({1})
            ),
            ("bitcoin", 2): SourcePopulation(
                keys=1, signatures=40, evaluated=1, curve_codes=frozenset({1})
            ),
            ("solana", 3): SourcePopulation(
                keys=1, signatures=7, evaluated=1, curve_codes=frozenset({8})
            ),
        }
    )

    assert _corpus_sigs(g) == 147
    assert _corpus_sigs(g, algo=1) == 100
    assert _corpus_sigs(g, algo=2) == 40
    assert _corpus_sigs(g, algo=3) == 7


def test_corpus_keys_total_and_split_by_algo() -> None:
    g = _gathered(
        population={
            ("bitcoin", 1): SourcePopulation(
                keys=12, signatures=100, evaluated=1, curve_codes=frozenset({1})
            ),
            ("bitcoin", 2): SourcePopulation(
                keys=5, signatures=40, evaluated=1, curve_codes=frozenset({1})
            ),
            ("solana", 3): SourcePopulation(
                keys=3, signatures=7, evaluated=1, curve_codes=frozenset({8})
            ),
        }
    )

    assert _corpus_keys(g) == 20
    assert _corpus_keys(g, algo=1) == 12
    assert _corpus_keys(g, algo=2) == 5
    assert _corpus_keys(g, algo=3) == 3
    assert _corpus_keys(g, algo=1) + _corpus_keys(g, algo=2) + _corpus_keys(g, algo=3) == (
        _corpus_keys(g)
    )


def test_corpus_evaluated_total_and_split_by_algo() -> None:
    g = _gathered(
        population={
            ("bitcoin", 1): SourcePopulation(
                keys=12, signatures=100, evaluated=9, curve_codes=frozenset({1})
            ),
            ("bitcoin", 2): SourcePopulation(
                keys=5, signatures=40, evaluated=2, curve_codes=frozenset({1})
            ),
            ("solana", 3): SourcePopulation(
                keys=3, signatures=7, evaluated=1, curve_codes=frozenset({8})
            ),
        }
    )

    assert _corpus_evaluated(g) == 12
    assert _corpus_evaluated(g, algo=1) == 9
    assert _corpus_evaluated(g, algo=2) == 2
    assert _corpus_evaluated(g, algo=3) == 1
    assert _corpus_evaluated(g, algo=1) <= _corpus_keys(g, algo=1)
