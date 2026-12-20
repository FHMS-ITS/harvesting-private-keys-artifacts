from __future__ import annotations

import pytest

from analysis.numbers.macros import (
    ConsistencyError,
    _assert_per_source_splits_consistent,
    _per_source_entries,
)
from analysis.tables.signature_sources import SourcePopulation


def _entries_dict(population) -> dict[str, int]:
    return {name: value for name, value, *_ in _per_source_entries(population)}


def test_per_source_overall_and_per_algo_keys_and_sigs() -> None:
    population = {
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

    d = _entries_dict(population)

    assert d["bitcointotalkeys"] == 17
    assert d["bitcointotalsigs"] == 140
    assert d["solanatotalkeys"] == 3
    assert d["solanatotalsigs"] == 7

    assert d["bitcointotalkeysecdsa"] == 12
    assert d["bitcointotalsigsecdsa"] == 100
    assert d["bitcointotalkeysschnorr"] == 5
    assert d["bitcointotalsigsschnorr"] == 40
    assert d["solanatotalkeyseddsa"] == 3
    assert d["solanatotalsigseddsa"] == 7

    assert d["bitcointotaltwosigkeys"] == 11
    assert d["bitcointotaltwosigkeysecdsa"] == 9
    assert d["bitcointotaltwosigkeysschnorr"] == 2
    assert d["solanatotaltwosigkeys"] == 1
    assert d["solanatotaltwosigkeyseddsa"] == 1
    assert "bitcointotaltwosigkeyssecpKOne" not in d


def test_per_source_per_curve_keys_and_sigs() -> None:
    population = {
        ("dnssec", 1): SourcePopulation(
            keys=10,
            signatures=100,
            evaluated=8,
            curve_codes=frozenset({2, 3}),
            keys_by_curve={2: 4, 3: 6},
            signatures_by_curve={2: 40, 3: 60},
        ),
        ("dnssec", 3): SourcePopulation(
            keys=5,
            signatures=50,
            evaluated=5,
            curve_codes=frozenset({8}),
            keys_by_curve={8: 5},
            signatures_by_curve={8: 50},
        ),
    }

    d = _entries_dict(population)

    assert d["dnssectotalkeys"] == 15
    assert d["dnssectotalsigs"] == 150
    assert d["dnssectotalkeysecdsa"] == 10
    assert d["dnssectotalkeyseddsa"] == 5

    assert d["dnssectotalkeyssecpRTwoFiveSix"] == 4
    assert d["dnssectotalsigssecpRTwoFiveSix"] == 40
    assert d["dnssectotalkeyssecpRThreeEightFour"] == 6
    assert d["dnssectotalsigssecpRThreeEightFour"] == 60
    assert d["dnssectotalkeysedwardsTwoFiveFive"] == 5
    assert d["dnssectotalsigsedwardsTwoFiveFive"] == 50


def test_per_curve_aggregates_across_algos_on_the_same_curve() -> None:
    population = {
        ("mixed", 1): SourcePopulation(
            keys=2,
            signatures=20,
            evaluated=2,
            curve_codes=frozenset({1}),
            keys_by_curve={1: 2},
            signatures_by_curve={1: 20},
        ),
        ("mixed", 2): SourcePopulation(
            keys=3,
            signatures=30,
            evaluated=3,
            curve_codes=frozenset({1}),
            keys_by_curve={1: 3},
            signatures_by_curve={1: 30},
        ),
    }

    d = _entries_dict(population)

    assert d["mixedtotalkeyssecpKOne"] == 5
    assert d["mixedtotalsigssecpKOne"] == 50


def test_consistency_guard_passes_on_coherent_population() -> None:
    population = {
        ("dnssec", 1): SourcePopulation(
            keys=10,
            signatures=100,
            evaluated=8,
            curve_codes=frozenset({2, 3}),
            keys_by_curve={2: 4, 3: 6},
            signatures_by_curve={2: 40, 3: 60},
        ),
    }
    _assert_per_source_splits_consistent(population)


def test_consistency_guard_fails_when_per_curve_keys_disagree_with_group_total() -> None:
    population = {
        ("dnssec", 1): SourcePopulation(
            keys=10,
            signatures=100,
            evaluated=8,
            curve_codes=frozenset({2, 3}),
            keys_by_curve={2: 4, 3: 5},
            signatures_by_curve={2: 40, 3: 60},
        ),
    }
    with pytest.raises(ConsistencyError, match="per-curve"):
        _assert_per_source_splits_consistent(population)


def test_consistency_guard_fails_when_per_curve_sigs_disagree_with_group_total() -> None:
    population = {
        ("dnssec", 1): SourcePopulation(
            keys=10,
            signatures=100,
            evaluated=8,
            curve_codes=frozenset({2, 3}),
            keys_by_curve={2: 4, 3: 6},
            signatures_by_curve={2: 40, 3: 59},
        ),
    }
    with pytest.raises(ConsistencyError, match="signatures"):
        _assert_per_source_splits_consistent(population)
