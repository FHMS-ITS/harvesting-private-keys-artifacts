from __future__ import annotations

import pytest

from analysis.bundle import curves
from analysis.numbers.macros import combo_ident, curve_ident, matrix_ident, source_ident

_ALL_CURVES = (
    curves.SECP256K1,
    curves.SECP256R1,
    curves.SECP384R1,
    curves.SECP521R1,
    curves.BRAINPOOL_P256R1,
    curves.BRAINPOOL_P384R1,
    curves.BRAINPOOL_P512R1,
    curves.EDWARDS25519,
    curves.EDWARDS448,
)


def test_every_real_curve_gets_a_distinct_identifier() -> None:
    idents = [curve_ident(c) for c in _ALL_CURVES]
    assert len(set(idents)) == len(idents), f"collision among {idents}"


def test_identifier_is_pure_ascii_letters_only() -> None:
    for c in _ALL_CURVES:
        ident = curve_ident(c)
        assert ident.isalpha(), f"{c!r} -> {ident!r} is not pure letters"


def test_unknown_curve_fails_loud() -> None:
    with pytest.raises(ValueError, match="mystery-curve"):
        curve_ident("mystery-curve")


def test_source_ident_strips_non_alpha() -> None:
    assert source_ident("eth-mainnet") == "ethmainnet"
    assert source_ident("solana") == "solana"


def test_matrix_ident_single_algo_source_is_plain() -> None:
    assert matrix_ident("solana", algo=1, multi_algo_source=False) == "solana"


def test_matrix_ident_multi_algo_source_gets_algo_suffix() -> None:
    assert matrix_ident("bitcoin", algo=1, multi_algo_source=True) == "bitcoinecdsa"
    assert matrix_ident("bitcoin", algo=2, multi_algo_source=True) == "bitcoinschnorr"


def test_combo_ident_concatenates_sorted_source_idents() -> None:
    assert combo_ident(("bitcoin", "eth-mainnet")) == "bitcoinethmainnet"
    assert combo_ident(("eth-mainnet", "bitcoin")) == "bitcoinethmainnet"
