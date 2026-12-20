from __future__ import annotations

import dataclasses
import hashlib

from analysis.bundle.curves import CURVE_ORDER, EDWARDS25519, SECP256K1
from analysis.classification.classify import (
    AS_IS,
    CLASS_HNP,
    CLASS_K_EQUAL_H,
    KeyEvidence,
    SigEvidence,
    WinningWindowSig,
    classify,
)
from analysis.seed import signing

_N = CURVE_ORDER[SECP256K1]
_D = (int.from_bytes(hashlib.sha256(b"review:d").digest(), "big") | (1 << 255)) % _N


def _nonce(prefix: str, tag: str) -> int:
    tail_len = 256 - len(prefix)
    tail = int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big") & ((1 << tail_len) - 1)
    return ((int(prefix, 2) << tail_len) | tail) % _N or 1


def _evidence(prefixes: list[str], *, bias_type: str, bias_size: int) -> KeyEvidence:
    signed = [
        signing.sign(
            SECP256K1,
            signing.ECDSA,
            _D,
            _nonce(p, f"{p}:{i}"),
            (i * 88259 + 3) % _N or 1,
            normalized=False,
        )
        for i, p in enumerate(prefixes)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(WinningWindowSig(r=s.r, msg_hash=s.msg_hash, orientation=AS_IS) for s in signed)
    prov = {
        "bias_type": 1 if bias_type == "zero" else 2,
        "bias_position": 1,
        "bias_size": bias_size,
    }
    return KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=False,
        break_class=CLASS_HNP,
        sigs=sigs,
        winning_window=window,
        bias_provenance=prov,
    )


def test_refinement_does_not_trip_review() -> None:
    got = classify(
        _evidence(
            ["000011110", "000011111", "000011110", "000011111"],
            bias_type="zero",
            bias_size=4,
        )
    )
    assert got.bias_class == "common-prefix"
    assert got.bias_size == 8
    assert not got.needs_review


def _hnp_evidence(ks: list[int], *, normalized: bool = False) -> KeyEvidence:
    signed = [
        signing.sign(SECP256K1, signing.ECDSA, _D, k, (i * 13 + 7) % _N or 1, normalized=False)
        for i, k in enumerate(ks)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(WinningWindowSig(r=s.r, msg_hash=s.msg_hash, orientation=AS_IS) for s in signed)
    return KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=normalized,
        break_class=CLASS_HNP,
        sigs=sigs,
        winning_window=window,
    )


def _det_tail(tag: str, bits: int) -> int:
    return int.from_bytes(hashlib.sha256(tag.encode()).digest() * 2, "big") % (1 << bits)


def test_split_prefix_suffix_biases_trip_review() -> None:
    ks = [
        _det_tail("p0", 216) or 1,
        _det_tail("p1", 216) or 1,
        (_det_tail("s0", 216) << 40) or (1 << 40),
        (_det_tail("s1", 216) << 40) or (1 << 40),
    ]
    got = classify(_hnp_evidence(ks))
    assert got.needs_review


def test_inconsistent_zero_prefix_strength_trips_review() -> None:
    ks = [(_det_tail(f"weak{i}", 208) or 1) for i in range(3)] + [
        (_det_tail(f"strong{i}", 136) or 1) for i in range(2)
    ]
    got = classify(_hnp_evidence(ks))
    assert got.needs_review


def test_coincidental_trailing_zeros_do_not_split_review() -> None:
    ks = [(_det_tail(f"zp{i}", 192) | 1) for i in range(8)]
    ks.append(_det_tail("zt", 176) << 16 or (1 << 16))
    assert not classify(_hnp_evidence(ks)).needs_review


def test_homogeneous_strong_bias_does_not_trip_review() -> None:
    ks = [(_det_tail(f"h{i}", 176) or 1) for i in range(6)]
    got = classify(_hnp_evidence(ks))
    assert got.bias_class == "zero-prefix"
    assert not got.needs_review


def test_normalized_common_bias_in_flipped_orientation_not_reviewed() -> None:
    ks = [
        int.from_bytes(hashlib.sha256(f"flip:{i}".encode()).digest(), "big") % (1 << 236) or 1
        for i in range(4)
    ]
    signed = [
        signing.sign(SECP256K1, signing.ECDSA, _D, k, (i * 97 + 5) % _N or 1, normalized=False)
        for i, k in enumerate(ks)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(WinningWindowSig(r=s.r, msg_hash=s.msg_hash, orientation=AS_IS) for s in signed)
    ev = KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=True,
        break_class=CLASS_HNP,
        sigs=sigs,
        winning_window=window,
        bias_provenance={"bias_type": 2, "bias_position": 1, "bias_size": 8},
    )
    assert not classify(ev).needs_review


def test_eddsa_k_equals_h_is_trusted_not_reviewed() -> None:
    order = CURVE_ORDER[EDWARDS25519]
    a = (int.from_bytes(hashlib.sha256(b"eddsa:a").digest(), "big") % (order - 1)) + 1
    nonce = (int.from_bytes(hashlib.sha512(b"message M").digest(), "big") % (order - 1)) + 1
    e = (int.from_bytes(hashlib.sha256(b"challenge").digest(), "big") % (order - 1)) + 1
    signed = signing.sign(EDWARDS25519, signing.EDDSA, a, nonce, e, normalized=False)
    ev = KeyEvidence(
        curve=EDWARDS25519,
        algo=signing.EDDSA,
        recovered_key=signed.recovered_key,
        pubkey=signed.pubkey,
        normalized=False,
        break_class=CLASS_K_EQUAL_H,
        sigs=(SigEvidence(r=signed.r, s=signed.s, msg_hash=signed.msg_hash),),
    )
    got = classify(ev)
    assert got.bias_class == "nonce-is-hash"
    assert not got.needs_review


def _ecdsa_k_equals_h_evidence(*, nonce: int, h: int) -> KeyEvidence:
    signed = signing.sign(SECP256K1, signing.ECDSA, _D, nonce, h, normalized=False)
    return KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed.recovered_key,
        pubkey=signed.pubkey,
        normalized=False,
        break_class=CLASS_K_EQUAL_H,
        sigs=(SigEvidence(r=signed.r, s=signed.s, msg_hash=signed.msg_hash),),
    )


def test_weierstrass_k_equals_h_identity_holds_is_trusted() -> None:
    h = int.from_bytes(hashlib.sha256(b"kh:holds").digest(), "big") % _N or 1
    got = classify(_ecdsa_k_equals_h_evidence(nonce=h, h=h))
    assert got.bias_class == "nonce-is-hash"
    assert not got.needs_review


def test_weierstrass_k_equals_h_identity_fails_trips_review() -> None:
    h = int.from_bytes(hashlib.sha256(b"kh:fails:h").digest(), "big") % _N or 1
    nonce = int.from_bytes(hashlib.sha256(b"kh:fails:k").digest(), "big") % _N or 1
    got = classify(_ecdsa_k_equals_h_evidence(nonce=nonce, h=h))
    assert got.bias_class == "nonce-is-hash"
    assert got.needs_review


def test_discovery_fallback_without_replay_blob() -> None:
    ev = _evidence(
        ["000000000", "000000001", "000000000", "000000001"], bias_type="zero", bias_size=8
    )
    ev = dataclasses.replace(ev, winning_window=(), bias_provenance=None)
    got = classify(ev)
    assert got.bias_class == "zero-prefix"
    assert got.bias_size == 8
    assert not got.needs_review
