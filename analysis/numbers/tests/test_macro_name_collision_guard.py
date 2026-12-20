from __future__ import annotations

import pytest

from analysis.numbers.macros import _assert_no_macro_name_collisions


def test_no_collision_is_silent() -> None:
    _assert_no_macro_name_collisions(["totalrecovered", "numsources"], ["bitcoinkeypairs"])


def test_a_dynamic_name_colliding_with_a_fixed_name_raises() -> None:
    with pytest.raises(ValueError, match="totalcpuhours"):
        _assert_no_macro_name_collisions(["totalcpuhours"], ["totalcpuhours"])


def test_two_dynamic_names_colliding_with_each_other_raises() -> None:
    with pytest.raises(ValueError, match="bitcoincpuhours"):
        _assert_no_macro_name_collisions([], ["bitcoincpuhours", "bitcoincpuhours"])
