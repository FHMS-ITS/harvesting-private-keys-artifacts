import datetime

import pytest

from analysis.funds.errors import IncompleteHistoryError, ReconciliationError
from analysis.funds.measures import (
    Measures,
    encode_base_unit,
    fold_deltas,
    reconcile,
    running_balance_series,
)
from analysis.nspace import blob_to_int


def test_deposit_then_full_withdraw_does_not_conflate_measures():
    m = fold_deltas([100, -100])
    assert m == Measures(balance_at_cutoff=0, total_volume=100, max_balance=100)


def test_mixed_credits_and_debit():
    m = fold_deltas([50, 30, -20])
    assert m.balance_at_cutoff == 60
    assert m.total_volume == 80
    assert m.max_balance == 80


def test_empty_history_is_all_zero():
    m = fold_deltas([])
    assert m == Measures(balance_at_cutoff=0, total_volume=0, max_balance=0)


def test_zero_encodes_to_empty_blob_and_round_trips():
    assert encode_base_unit(0) == b""
    assert blob_to_int(b"") == 0
    assert blob_to_int(encode_base_unit(0)) == 0


def test_big_int_above_2_64_round_trips_exactly():
    big = 10**27
    m = fold_deltas([big])
    assert m.balance_at_cutoff == big
    assert m.total_volume == big
    assert m.max_balance == big
    assert blob_to_int(encode_base_unit(big)) == big


def test_single_debit_raises_incomplete_history():
    with pytest.raises(IncompleteHistoryError):
        fold_deltas([-10])


def test_credit_then_larger_debit_raises_incomplete_history():
    with pytest.raises(IncompleteHistoryError) as exc:
        fold_deltas([5, -10])
    assert "delta index 1" in str(exc.value)


def test_encode_negative_base_unit_raises_value_error():
    with pytest.raises(ValueError):
        encode_base_unit(-1)


def test_running_balance_series_collapses_same_day_to_closing_balance():
    d1 = datetime.date(2021, 1, 1)
    d2 = datetime.date(2021, 1, 2)
    series = running_balance_series([(d1, 100), (d2, 50), (d2, -30)])
    assert series == [(d1, 100), (d2, 120)]


def test_running_balance_series_non_monotonic_dates_collapse_to_unique_days():
    d1 = datetime.date(2021, 1, 1)
    d2 = datetime.date(2021, 1, 2)
    series = running_balance_series([(d2, 100), (d1, 50), (d2, -30)])
    days = [day for day, _ in series]
    assert days == [d1, d2]
    assert len(days) == len(set(days))
    assert dict(series)[d2] == 120


def test_running_balance_series_empty_history_is_empty():
    assert running_balance_series([]) == []


def test_running_balance_series_negative_prefix_raises_and_cites_day():
    d1 = datetime.date(2021, 1, 1)
    d2 = datetime.date(2021, 1, 2)
    with pytest.raises(IncompleteHistoryError) as exc:
        running_balance_series([(d1, 5), (d2, -10)])
    assert "2021-01-02" in str(exc.value)


def test_running_balance_series_last_point_equals_fold_balance():
    d1 = datetime.date(2021, 1, 1)
    d2 = datetime.date(2021, 1, 2)
    d3 = datetime.date(2021, 1, 3)
    deltas = [50, 30, -20, 100]
    dated = [(d1, 50), (d1, 30), (d2, -20), (d3, 100)]
    series = running_balance_series(dated)
    assert series[-1][1] == fold_deltas(deltas).balance_at_cutoff
    assert [day for day, _ in series] == [d1, d2, d3]


def test_reconcile_equal_values_does_not_raise():
    assert reconcile(123, 123, context="eth ethereum 0xabc @block 1") is None


def test_reconcile_unequal_values_raises_with_context_and_both_numbers():
    context = "eth ethereum 0xdeadbeef @block 18000000"
    with pytest.raises(ReconciliationError) as exc:
        reconcile(folded_balance=100, authoritative_balance=250, context=context)
    msg = str(exc.value)
    assert context in msg
    assert "100" in msg
    assert "250" in msg
