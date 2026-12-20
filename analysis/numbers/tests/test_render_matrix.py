from __future__ import annotations

import pytest

from analysis.numbers.macros import render_matrix


def test_duplicate_identifiers_raise_before_any_newcommand_is_emitted() -> None:
    entries = (("dupident", 1), ("dupident", 2))

    with pytest.raises(ValueError, match="dupident"):
        render_matrix(entries)


def test_unique_entries_render_one_newcommand_each() -> None:
    entries = (("bitcoinbrokenkeyshnp", 635), ("solanakeypairs", 750))

    tex, warnings = render_matrix(entries)

    assert tex == (
        "\\newcommand{\\bitcoinbrokenkeyshnp}{635}\n\\newcommand{\\solanakeypairs}{750}\n"
    )
    assert warnings == []
