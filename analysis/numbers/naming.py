from __future__ import annotations

import re

from analysis.bundle import curves

_CURVE_IDENT: dict[str, str] = {
    curves.SECP256K1: "secpKOne",
    curves.SECP256R1: "secpRTwoFiveSix",
    curves.SECP384R1: "secpRThreeEightFour",
    curves.SECP521R1: "secpRFiveTwoOne",
    curves.BRAINPOOL_P256R1: "brainpoolTwoFiveSix",
    curves.BRAINPOOL_P384R1: "brainpoolThreeEightFour",
    curves.BRAINPOOL_P512R1: "brainpoolFiveOneTwo",
    curves.EDWARDS25519: "edwardsTwoFiveFive",
    curves.EDWARDS448: "edwardsFourFourEight",
}


def curve_ident(curve_name: str) -> str:
    ident = _CURVE_IDENT.get(curve_name)
    if ident is None:
        raise ValueError(f"no numbers.tex macro identifier mapped for curve {curve_name!r}")
    return ident


def source_ident(source: str) -> str:
    ident = re.sub(r"[^a-z]", "", source.lower())
    if not ident:
        raise ValueError(f"source {source!r} has no alphabetic macro identifier")
    return ident


def combo_ident(sources: tuple[str, ...]) -> str:
    return "".join(source_ident(s) for s in sorted(sources))


_ALGO_SUFFIX: dict[int, str] = {1: "ecdsa", 2: "schnorr", 3: "eddsa"}

_ALGO_LABEL: dict[int, str] = {1: "ECDSA", 2: "Schnorr", 3: "EdDSA"}


def matrix_ident(source: str, *, algo: int, multi_algo_source: bool) -> str:
    base = source_ident(source)
    if not multi_algo_source:
        return base
    suffix = _ALGO_SUFFIX.get(algo)
    if suffix is None:
        raise ValueError(f"no algo suffix mapped for algo code {algo!r}")
    return base + suffix


_CANON_BY_UPPER: dict[str, str] = {name.upper(): name for name in _CURVE_IDENT}
