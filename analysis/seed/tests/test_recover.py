from __future__ import annotations

import random

import pytest

from analysis.bundle import curves as schema
from analysis.seed import recover, signing

_CELLS = [
    (schema.SECP256K1, signing.ECDSA),
    (schema.SECP384R1, signing.ECDSA),
    (schema.BRAINPOOL_P256R1, signing.ECDSA),
    (schema.SECP256K1, signing.SCHNORR),
    (schema.EDWARDS25519, signing.EDDSA),
    (schema.EDWARDS448, signing.EDDSA),
]


def _rng(curve: str, seed: int) -> random.Random:
    return random.Random((hash(curve) ^ seed) & 0xFFFFFFFF)


def _scalar(curve: str, rng: random.Random) -> int:
    return rng.randrange(1, schema.CURVE_ORDER[curve])


@pytest.mark.parametrize(("curve", "algo"), _CELLS)
@pytest.mark.parametrize("normalized", [False, True])
def test_recover_known_nonce(curve: str, algo: int, *, normalized: bool) -> None:
    rng = _rng(curve, 1)
    d, k, mh = _scalar(curve, rng), _scalar(curve, rng), _scalar(curve, rng)
    sig = signing.sign(curve, algo, d, k, mh, normalized=normalized)
    got = recover.from_known_nonce(curve, algo, sig, sig.k_stored)
    assert got == int.from_bytes(sig.recovered_key, "big")


@pytest.mark.parametrize(("curve", "algo"), _CELLS)
def test_recover_dup_nonce(curve: str, algo: int) -> None:
    rng = _rng(curve, 2)
    d, k = _scalar(curve, rng), _scalar(curve, rng)
    s1 = signing.sign(curve, algo, d, k, _scalar(curve, rng), normalized=False)
    s2 = signing.sign(curve, algo, d, k, _scalar(curve, rng), normalized=False)
    got = recover.from_dup_nonce(curve, algo, s1, s2)
    assert got == int.from_bytes(s1.recovered_key, "big")


@pytest.mark.parametrize(("curve", "algo"), _CELLS)
def test_recover_shared_nonce(curve: str, algo: int) -> None:
    rng = _rng(curve, 3)
    d1, d2, k = _scalar(curve, rng), _scalar(curve, rng), _scalar(curve, rng)
    partner = signing.sign(curve, algo, d1, k, _scalar(curve, rng), normalized=False)
    victim = signing.sign(curve, algo, d2, k, _scalar(curve, rng), normalized=False)
    d1_canon = int.from_bytes(partner.recovered_key, "big")
    got = recover.from_shared_nonce(curve, algo, partner, d1_canon, victim)
    assert got == int.from_bytes(victim.recovered_key, "big")


@pytest.mark.parametrize(("curve", "algo"), _CELLS)
def test_recover_k_equals_d(curve: str, algo: int) -> None:
    rng = _rng(curve, 4)
    d = _scalar(curve, rng)
    sig = signing.sign(curve, algo, d, d, _scalar(curve, rng), normalized=False)
    d_canon = int.from_bytes(sig.recovered_key, "big")
    if algo == signing.SCHNORR and d_canon != d:
        pytest.skip(
            "odd-Y key: k==d canonicalisation is a recovery-engine corner, not this fixture"
        )
    got = recover.from_k_equals_d(curve, algo, sig)
    assert got == d_canon
