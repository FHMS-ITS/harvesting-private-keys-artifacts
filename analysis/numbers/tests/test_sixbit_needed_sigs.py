from __future__ import annotations

import pytest

from analysis.numbers.macros import _count_for_bias_zero, sixbit_needed_sigs


def _config(bias_loss: float) -> dict:
    cell = {"bias_loss": bias_loss, "min_bias": 6}
    return {"curves": {"SECP256K1": {"algos": {"ECDSA": {"end": {"zero_prefix": cell}}}}}}


def test_sixbit_from_config_raw_zero_prefix() -> None:
    assert sixbit_needed_sigs(_config(1.0)) == 52


def test_sixbit_matches_overhead_law_golden_anchor() -> None:
    assert sixbit_needed_sigs(_config(2.0)) == 64


def test_count_for_bias_zero_floors_at_two_signatures() -> None:
    assert _count_for_bias_zero(bias_loss=0.0, nbits=4, bias_size=6) == 2


def test_sixbit_raises_when_the_cell_is_absent() -> None:
    broken = {"curves": {"SECP256K1": {"algos": {"ECDSA": {"end": {}}}}}}
    with pytest.raises(ValueError, match="zero_prefix"):
        sixbit_needed_sigs(broken)
