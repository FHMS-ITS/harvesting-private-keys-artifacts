from __future__ import annotations

from analysis.latex_format import num


def test_num_thousands_separates() -> None:
    assert num(4303) == "4,303"


def test_num_small_value_has_no_separator() -> None:
    assert num(7) == "7"
