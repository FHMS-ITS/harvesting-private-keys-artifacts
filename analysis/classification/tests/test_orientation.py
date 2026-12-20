from __future__ import annotations

import dataclasses
import hashlib

from analysis.bundle.curves import CURVE_ORDER, SECP256K1
from analysis.classification.classify import (
    AMBIGUOUS,
    AS_IS,
    CLASS_HNP,
    NEGATED,
    PREFIX,
    KeyEvidence,
    SigEvidence,
    WinningWindowSig,
    _best_edge,
    _leads_for,
    _reconciles,
    classify,
)
from analysis.correlations.targets import CROSS_FIELD
from analysis.seed import signing

_N = CURVE_ORDER[SECP256K1]
_D = (int.from_bytes(hashlib.sha256(b"orient:d").digest(), "big") | (1 << 255)) % _N


def _zero8(tag: str) -> int:
    tail = int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big") & ((1 << 248) - 1)
    return tail % _N or 1


def _sign(k: int, i: int) -> signing.SignedSig:
    return signing.sign(
        SECP256K1, signing.ECDSA, _D, k, (i * 90001 + 11) % _N or 1, normalized=True
    )


def _evidence(core_k: list[int], leftover_k: int) -> KeyEvidence:
    signed = [_sign(k, i) for i, k in enumerate([*core_k, leftover_k])]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(
        WinningWindowSig(r=s.r, msg_hash=s.msg_hash, orientation=s.orientation)
        for s in signed[: len(core_k)]
    )
    return KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=True,
        break_class=CLASS_HNP,
        sigs=sigs,
        winning_window=window,
        bias_provenance={"bias_type": 1, "bias_position": 1, "bias_size": 8},
    )


def test_leftover_oriented_by_largest_lead_all_leads_kept() -> None:
    core = [_zero8("c0"), _zero8("c1"), _zero8("c2")]
    ev = _evidence(core, leftover_k=_D)
    got = classify(ev)
    leftover = len(core)

    assert got.biased_set == (0, 1, 2)
    leftover_leads = [lead for lead in got.correlation_leads if lead.sig_index == leftover]
    full = [
        lead for lead in leftover_leads if lead.target == CROSS_FIELD and lead.input_name == "d"
    ]
    assert full and max(lead.length_bits for lead in full) == _N.bit_length()
    strongest = max(leftover_leads, key=lambda lead: lead.length_bits)
    assert got.orientations[leftover] == strongest.orientation
    both = _leads_for(ev, leftover, _D % _N, AS_IS) + _leads_for(
        ev, leftover, (_N - _D) % _N, NEGATED
    )
    assert len(leftover_leads) == len(both)


def test_best_edge_prefers_zero_value_on_equal_run() -> None:
    cand = [
        [(AS_IS, "11110000"), (NEGATED, "00001111")],
        [(AS_IS, "11111111"), (NEGATED, "00000000")],
    ]
    got = _best_edge(cand, from_end=False)
    assert got.length == 4
    assert got.value == "0000"
    assert got.position == PREFIX


def test_reconciles_negated_window_sign_overrides_normalized_false() -> None:
    raw = SigEvidence(r=b"\x01", s=b"\x02", msg_hash=b"\x03")
    ev = KeyEvidence(
        curve=SECP256K1,
        algo=1,
        recovered_key=b"\x01",
        pubkey=b"\x01",
        normalized=False,
        break_class=CLASS_HNP,
        sigs=(raw,),
        winning_window=(WinningWindowSig(r=b"\x01", msg_hash=b"\x03", orientation=NEGATED),),
    )
    assert _reconciles(ev) is True
    ev_raw = dataclasses.replace(
        ev, winning_window=(WinningWindowSig(r=b"\x01", msg_hash=b"\x03", orientation=AS_IS),)
    )
    assert _reconciles(ev_raw) is False


def test_normalized_large_nonce_labeled_zero_prefix() -> None:
    smalls = [
        int.from_bytes(hashlib.sha256(f"large:{i}".encode()).digest(), "big") % (1 << 150) or 1
        for i in range(4)
    ]
    ks = [(_N - s) % _N for s in smalls]
    signed = [
        signing.sign(SECP256K1, signing.ECDSA, _D, k, (i * 131 + 7) % _N or 1, normalized=False)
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
    got = classify(ev)
    assert got.bias_class == "zero-prefix"
    assert not got.needs_review


def test_leftover_ambiguous_when_nothing_clears_the_floor() -> None:
    core = [_zero8("a0"), _zero8("a1"), _zero8("a2")]
    leftover_k = None
    for j in range(2048):
        digest = int.from_bytes(hashlib.sha256(f"orient:left{j}".encode()).digest(), "big")
        cand = (digest | (1 << 255)) % _N
        signed = _sign(cand, 3)
        ev = _evidence(core, cand)
        both = _leads_for(ev, 3, signed.k_stored, AS_IS) + _leads_for(
            ev, 3, (_N - signed.k_stored) % _N, NEGATED
        )
        if not both:
            leftover_k = cand
            break
    assert leftover_k is not None, "no correlation-clean leftover found"
    got = classify(_evidence(core, leftover_k))
    assert got.orientations[3] == AMBIGUOUS
    assert 3 not in got.biased_set
