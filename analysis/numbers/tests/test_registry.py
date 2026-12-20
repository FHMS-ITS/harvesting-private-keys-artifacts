from __future__ import annotations

import pytest

from analysis.numbers.macros import Derived, Manual, Unavailable, render


def test_manual_macro_renders_todo_placeholder_never_a_value() -> None:
    macros = (Manual("minbiasfloor"),)

    tex, warnings = render(macros)

    assert tex == "\\newcommand{\\minbiasfloor}{\\todo{?}}\n"
    assert warnings == []


def test_derived_macro_renders_resolved_value_thousands_separated() -> None:
    macros = (Derived("totalrecovered", derive=lambda _gathered: 4303),)

    tex, warnings = render(macros, gathered=None)

    assert tex == "\\newcommand{\\totalrecovered}{4,303}\n"
    assert warnings == []


def test_unavailable_derived_macro_renders_todo_missing_distinct_from_manual() -> None:
    macros = (Derived("totalcpuhours", derive=lambda _gathered: Unavailable("no CH client")),)

    tex, warnings = render(macros, gathered=None)

    assert tex == "\\newcommand{\\totalcpuhours}{\\todo{MISSING}}\n"
    assert "\\todo{?}" not in tex
    assert warnings == ["totalcpuhours: unavailable — no CH client"]


def test_cpuhours_kind_renders_thousands_separated_integer() -> None:
    macros = (Derived("bitcoincpuhours", derive=lambda _g: 3371.1, kind="cpuhours"),)

    tex, _warnings = render(macros, gathered=None)

    assert tex == "\\newcommand{\\bitcoincpuhours}{3,371}\n"


def test_cpuyears_kind_renders_two_decimals() -> None:
    macros = (
        Derived("bitcoincpuyears", derive=lambda _g: 2.854, kind="cpuyears"),
        Derived("cardanocpuyears", derive=lambda _g: 0.00068, kind="cpuyears"),
    )

    tex, _warnings = render(macros, gathered=None)

    assert "\\newcommand{\\bitcoincpuyears}{2.85}\n" in tex
    assert "\\newcommand{\\cardanocpuyears}{0.00}\n" in tex


def test_a_genuine_exception_from_derive_propagates_uncaught() -> None:
    def _boom(_gathered: object) -> int:
        raise ValueError("boom")

    macros = (Derived("totalsigs", derive=_boom),)

    with pytest.raises(ValueError, match="boom"):
        render(macros, gathered=None)
