from __future__ import annotations

import random

import pytest

from analysis.bundle import curves as schema
from analysis.seed import signing

_ECDSA_CURVES = (
    schema.SECP256K1,
    schema.SECP256R1,
    schema.SECP384R1,
    schema.SECP521R1,
    schema.BRAINPOOL_P256R1,
    schema.BRAINPOOL_P384R1,
    schema.BRAINPOOL_P512R1,
)
_ECDSA_CELLS = [(c, signing.ECDSA) for c in _ECDSA_CURVES]
_SCHNORR_CELLS = [(schema.SECP256K1, signing.SCHNORR)]
_EDDSA_CELLS = [(schema.EDWARDS25519, signing.EDDSA), (schema.EDWARDS448, signing.EDDSA)]
_ALL_CELLS = _ECDSA_CELLS + _SCHNORR_CELLS + _EDDSA_CELLS


def _draw(curve: str, seed: int) -> tuple[int, int, int]:
    order = schema.CURVE_ORDER[curve]
    rng = random.Random(seed)
    return rng.randrange(1, order), rng.randrange(1, order), rng.randrange(1, order)


@pytest.mark.parametrize(("curve", "algo"), _ALL_CELLS)
@pytest.mark.parametrize("normalized", [False, True])
def test_signature_self_verifies(curve: str, algo: int, *, normalized: bool) -> None:
    d, k, mh = _draw(curve, seed=0xABC)
    sig = signing.sign(curve, algo, d, k, mh, normalized=normalized)
    assert signing.verify(curve, algo, sig.pubkey, sig.r, sig.s, sig.msg_hash)


@pytest.mark.parametrize(("curve", "algo"), _ALL_CELLS)
@pytest.mark.parametrize("normalized", [False, True])
def test_k_stored_matches_orientation(curve: str, algo: int, *, normalized: bool) -> None:
    order = schema.CURVE_ORDER[curve]
    d, k, mh = _draw(curve, seed=0xDEF)
    sig = signing.sign(curve, algo, d, k, mh, normalized=normalized)

    recomputed = signing.nonce_from_stored(
        curve, algo, sig.recovered_key, sig.pubkey, sig.r, sig.s, sig.msg_hash
    )
    assert recomputed == sig.k_stored
    if sig.orientation == signing.AS_IS:
        assert sig.k_stored == k
    else:
        assert sig.orientation == signing.NEGATED
        assert sig.k_stored == (order - k) % order


@pytest.mark.parametrize("curve", _ECDSA_CURVES)
def test_normalized_ecdsa_is_low_s(curve: str) -> None:
    order = schema.CURVE_ORDER[curve]
    d, k, mh = _draw(curve, seed=0x111)
    sig = signing.sign(curve, signing.ECDSA, d, k, mh, normalized=True)
    s = int.from_bytes(sig.s, "big")
    assert 1 <= s <= order // 2


@pytest.mark.parametrize(("curve", "algo"), _ECDSA_CELLS + _SCHNORR_CELLS)
def test_normalized_flip_is_symmetric(curve: str, algo: int) -> None:
    order = schema.CURVE_ORDER[curve]
    d, k, mh = _draw(curve, seed=0x222)
    a = signing.sign(curve, algo, d, k, mh, normalized=True)
    b = signing.sign(curve, algo, d, (order - k) % order, mh, normalized=True)

    assert (a.r, a.s, a.msg_hash) == (b.r, b.s, b.msg_hash)
    assert a.k_stored == b.k_stored
    assert {a.orientation, b.orientation} == {signing.AS_IS, signing.NEGATED}
