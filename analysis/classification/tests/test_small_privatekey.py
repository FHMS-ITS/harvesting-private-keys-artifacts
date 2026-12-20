from __future__ import annotations

import hashlib

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER, SECP256K1
from analysis.classification.classify import (
    AS_IS,
    CLASS_SMALL_PRIVATEKEY,
    SMALL_PRIVATEKEY,
    KeyEvidence,
    SigEvidence,
    classify,
)
from analysis.seed import signing

_N = CURVE_ORDER[SECP256K1]
_FW = CURVE_FIELD_BYTES[SECP256K1]
_D_SMALL = 7


def _normal_nonce(tag: str) -> int:
    return (int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big") | (1 << 255)) % _N or 1


def _small_key_evidence() -> KeyEvidence:
    signed = [
        signing.sign(
            SECP256K1,
            signing.ECDSA,
            _D_SMALL,
            _normal_nonce(f"k:{i}"),
            (i * 7 + 11) % _N or 1,
            normalized=False,
        )
        for i in range(3)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    return KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=False,
        break_class=CLASS_SMALL_PRIVATEKEY,
        sigs=sigs,
        winning_window=(),
        bias_provenance={},
    )


def test_small_privatekey_classifies_as_small_private_key() -> None:
    got = classify(_small_key_evidence())
    assert got.bias_class == SMALL_PRIVATEKEY == "small-private-key"
    assert got.bias_size is None
    assert got.position is None
    assert got.bias_offset is None
    assert not got.needs_review
    assert got.review_reason is None
    assert got.correlation_leads == ()
    assert all(o == AS_IS for o in got.orientations)


def test_small_privatekey_shared_pattern_is_the_small_key_not_a_nonce() -> None:
    got = classify(_small_key_evidence())
    assert int.from_bytes(got.shared_pattern, "big") == _D_SMALL
    assert got.shared_pattern == _D_SMALL.to_bytes(_FW, "big")
