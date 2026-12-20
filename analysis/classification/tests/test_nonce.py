from __future__ import annotations

import pytest

from analysis.bundle import curves as schema
from analysis.classification.nonce import recompute_nonce
from analysis.seed import signing

_CASES = [
    (schema.SECP256K1, signing.ECDSA, False),
    (schema.SECP256K1, signing.ECDSA, True),
    (schema.SECP256R1, signing.ECDSA, False),
    (schema.SECP521R1, signing.ECDSA, True),
    (schema.BRAINPOOL_P256R1, signing.ECDSA, False),
    (schema.SECP256K1, signing.SCHNORR, False),
    (schema.SECP256K1, signing.SCHNORR, True),
    (schema.EDWARDS25519, signing.EDDSA, False),
    (schema.EDWARDS448, signing.EDDSA, False),
]


def _scalar(tag: str, order: int) -> int:
    import hashlib

    return int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big") % (order - 1) + 1


@pytest.mark.parametrize(("curve", "algo", "normalized"), _CASES)
def test_recompute_matches_signer(curve: str, algo: int, normalized: bool) -> None:
    order = schema.CURVE_ORDER[curve]
    d = _scalar(f"{curve}:{algo}:d", order)
    k = _scalar(f"{curve}:{algo}:k", order)
    msg_hash = _scalar(f"{curve}:{algo}:m", order)
    sig = signing.sign(curve, algo, d, k, msg_hash, normalized=normalized)

    got = recompute_nonce(curve, algo, sig.recovered_key, sig.pubkey, sig.r, sig.s, sig.msg_hash)
    assert got == sig.k_stored


def test_unknown_algo_fails_loud() -> None:
    with pytest.raises(ValueError, match="algo"):
        recompute_nonce(
            schema.SECP256K1,
            99,
            b"\x01" * 32,
            b"\x02" * 33,
            b"\x03" * 32,
            b"\x04" * 32,
            b"\x05" * 32,
        )
