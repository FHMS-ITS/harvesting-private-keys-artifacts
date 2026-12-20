from __future__ import annotations

import hashlib

from analysis.bundle.curves import CURVE_ORDER, SECP256K1
from analysis.classification.classify import (
    AS_IS,
    CLASS_HNP,
    NEGATED,
    KeyEvidence,
    SigEvidence,
    WinningWindowSig,
    classify,
)
from analysis.nspace import igo_constant
from analysis.seed import signing

_N = CURVE_ORDER[SECP256K1]
_D = (int.from_bytes(hashlib.sha256(b"corro:d").digest(), "big") | (1 << 255)) % _N


def _nonce(prefix: str, tag: str) -> int:
    tail_len = 256 - len(prefix)
    tail = int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big") & ((1 << tail_len) - 1)
    return ((int(prefix, 2) << tail_len) | tail) % _N or 1


def _evidence(
    prefixes: list[str],
    *,
    bias_type: str,
    bias_size: int,
    window_idx: tuple[int, ...] | None = None,
) -> KeyEvidence:
    signed = [
        signing.sign(
            SECP256K1,
            signing.ECDSA,
            _D,
            _nonce(p, f"{p}:{i}"),
            (i * 99991 + 7) % _N or 1,
            normalized=False,
        )
        for i, p in enumerate(prefixes)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    idxs = range(len(signed)) if window_idx is None else window_idx
    window = tuple(
        WinningWindowSig(r=signed[i].r, msg_hash=signed[i].msg_hash, orientation=AS_IS)
        for i in idxs
    )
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


def test_marginal_nonce_that_shrinks_the_run_is_excluded() -> None:
    ev = _evidence(
        ["000000000", "000000001", "000000000", "000000001", "001000000"],
        bias_type="zero",
        bias_size=8,
        window_idx=(0, 1, 2, 3),
    )
    got = classify(ev)
    assert got.bias_class == "zero-prefix"
    assert got.bias_size == 8
    assert got.biased_set == (0, 1, 2, 3)


def test_type_flips_common_to_zero_when_the_larger_group_is_all_zero() -> None:
    prefixes = ["00000", "00001", "00000", "00001", "00000", "00001", "00000", "00001"]
    prefixes += ["00001111", "00001111"]
    got = classify(_evidence(prefixes, bias_type="zero", bias_size=4))
    assert got.bias_class == "zero-prefix"
    assert got.bias_size == 4
    assert set(got.biased_set) == set(range(10))
    assert not got.needs_review


def _offset_nonce(offset: int, size: int, run_val: int, differ: int, tag: str) -> int:
    lo = int.from_bytes(hashlib.sha256((tag + ":lo").encode()).digest(), "big") & (
        (1 << (offset - 1)) - 1
    )
    fixed = (differ << (offset + size)) | (run_val << offset) | (differ << (offset - 1)) | lo
    shift = offset + size + 1
    hi = int.from_bytes(hashlib.sha256((tag + ":hi").encode()).digest(), "big")
    high_cap = ((_N - 1 - fixed) >> shift) + 1
    return (((hi % high_cap) << shift) | fixed) % _N or 1


def test_interior_offset_survives_a_non_window_leftover() -> None:
    offset, size, run_val = 40, 6, 0b101010
    biased_k = [_offset_nonce(offset, size, run_val, i % 2, f"off{i}") for i in range(4)]
    leftover_k = _nonce("11", "off-leftover")
    signed = [
        signing.sign(SECP256K1, signing.ECDSA, _D, k, (i * 7717 + 5) % _N or 1, normalized=False)
        for i, k in enumerate([*biased_k, leftover_k])
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(
        WinningWindowSig(r=s.r, msg_hash=s.msg_hash, orientation=AS_IS) for s in signed[:4]
    )
    ev = KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=False,
        break_class=CLASS_HNP,
        sigs=sigs,
        winning_window=window,
        bias_provenance={"bias_type": 2, "bias_position": 1000 + offset, "bias_size": size},
    )
    got = classify(ev)
    assert got.bias_class == "common-offset"
    assert got.position == "offset"
    assert got.bias_size == size
    assert got.bias_offset == offset
    assert got.biased_set == (0, 1, 2, 3)
    assert not got.needs_review


_MIRROR_OFFSET = 130
_MIRROR_SIZE = 75


def _interior_zero_nonce(tag: str, *, edge: int) -> int:
    rand = int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big")
    top = _MIRROR_OFFSET + _MIRROR_SIZE
    high = (rand >> (top + 1)) << (top + 1)
    low = rand % (_N % (1 << 128))
    k = high | (edge << top) | (edge << (_MIRROR_OFFSET - 1)) | low
    assert 0 < k < _N
    return k


def _sign_low_s_storing(d: int, k_stored: int, tag: str) -> signing.SignedSig:
    for attempt in range(64):
        h = int.from_bytes(hashlib.sha256(f"{tag}:{attempt}".encode()).digest(), "big") % _N
        sig = signing.sign(SECP256K1, signing.ECDSA, d, k_stored, h, normalized=True)
        if sig.k_stored == k_stored:
            return sig
    raise AssertionError(f"no low-s message storing the wanted nonce for {tag!r} in 64 tries")


def test_interior_offset_reconciles_across_pm_k_on_a_normalized_source() -> None:
    d = (int.from_bytes(hashlib.sha256(b"mirror:d").digest(), "big") % (_N - 1)) + 1
    stored = (
        _interior_zero_nonce("mirror:k0", edge=1),
        _N - _interior_zero_nonce("mirror:k1", edge=0),
    )
    signed = [_sign_low_s_storing(d, k, f"mirror:h{i}") for i, k in enumerate(stored)]
    ev = KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=True,
        break_class=CLASS_HNP,
        sigs=tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed),
        winning_window=(),
        bias_provenance=None,
    )
    got = classify(ev)

    assert got.bias_class == "zero-offset"
    assert got.position == "offset"
    assert got.bias_size == _MIRROR_SIZE
    assert got.bias_offset == _MIRROR_OFFSET
    assert got.biased_set == (0, 1)
    assert got.orientations == (AS_IS, NEGATED)
    assert not got.needs_review


_IGO_BAND = 64
_IGO_CONST_BITS = 136


def _igo_nonce(m: int, tag: str) -> int:
    shift = _IGO_CONST_BITS + _IGO_BAND
    high = int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big") % (1 << (256 - shift)) or 1
    return ((high << shift) | igo_constant(SECP256K1, m)) % _N or 1


def _igo_evidence(ms: list[int], *, window_idx: tuple[int, ...], normalized: bool) -> KeyEvidence:
    signed = [
        signing.sign(
            SECP256K1,
            signing.ECDSA,
            _D,
            _igo_nonce(m, f"igo{i}:{m}"),
            (i * 99991 + 7) % _N or 1,
            normalized=normalized,
        )
        for i, m in enumerate(ms)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(
        WinningWindowSig(
            r=signed[i].r, msg_hash=signed[i].msg_hash, orientation=signed[i].orientation
        )
        for i in window_idx
    )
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


def test_varying_m_igo_all_m1_window_reads_as_zero_offset() -> None:
    ms = [1] * 8 + [2] * 4
    ev = _igo_evidence(ms, window_idx=(0, 1, 2, 3), normalized=False)
    got = classify(ev)
    assert got.bias_class == "zero-offset"
    assert got.position == "offset"
    assert got.bias_size == 70
    assert got.bias_offset == 130
    assert set(got.biased_set) == set(range(12))
    assert not got.needs_review


def test_varying_m_igo_mixed_window_reads_as_zero_offset() -> None:
    ms = [1, 2, 1, 2] + [1] * 6 + [2] * 2
    ev = _igo_evidence(ms, window_idx=(0, 1, 2, 3), normalized=False)
    got = classify(ev)
    assert got.bias_class == "zero-offset"
    assert got.bias_size == 70
    assert got.bias_offset == 130
    assert set(got.biased_set) == set(range(12))
    assert not got.needs_review


def test_shared_m_igo_stays_common_suffix() -> None:
    ev = _igo_evidence([1] * 10, window_idx=(0, 1, 2, 3), normalized=False)
    got = classify(ev)
    assert got.bias_class == "common-suffix"
    assert got.position == "suffix"
    assert set(got.biased_set) == set(range(10))
    assert not got.needs_review


def _raw_evidence(ks: list[int], *, window_idx: tuple[int, ...]) -> KeyEvidence:
    signed = [
        signing.sign(SECP256K1, signing.ECDSA, _D, k, (i * 7717 + 5) % _N or 1, normalized=False)
        for i, k in enumerate(ks)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(
        WinningWindowSig(r=signed[i].r, msg_hash=signed[i].msg_hash, orientation=AS_IS)
        for i in window_idx
    )
    return KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=False,
        break_class=CLASS_HNP,
        sigs=sigs,
        winning_window=window,
    )


def test_zero_suffix_beats_common_prefix_on_a_score_tie() -> None:
    def _pfx_sfx(i: int) -> int:
        mid = int.from_bytes(hashlib.sha256(f"tie{i}".encode()).digest(), "big") % (1 << 240)
        mid = (mid & ~1) | (i % 2)
        return (int("10101010", 2) << 248) | (mid << 8)

    ev = _raw_evidence([_pfx_sfx(i) for i in range(4)], window_idx=(0, 1, 2, 3))
    got = classify(ev)
    assert got.bias_class == "zero-suffix"
    assert got.bias_size == 8


def test_shallow_zero_suffix_is_not_collapsed_or_broadened() -> None:
    biased = [
        (int.from_bytes(hashlib.sha256(f"zs{i}".encode()).digest(), "big") % _N) & ~0xFF
        for i in range(6)
    ]
    background = [
        int.from_bytes(hashlib.sha256(f"bg{i}".encode()).digest(), "big") % _N | 1 for i in range(4)
    ]
    ev = _raw_evidence(biased + background, window_idx=(0, 1, 2, 3, 4, 5))
    got = classify(ev)
    assert got.bias_class == "zero-suffix"
    assert got.bias_size == 8
    assert set(got.biased_set) == {0, 1, 2, 3, 4, 5}


def test_small_biased_window_in_large_population_reads_at_full_depth() -> None:
    def _biased(i: int) -> int:
        high = int.from_bytes(hashlib.sha256(f"sw-bias{i}".encode()).digest(), "big") % (1 << 248)
        return ((high << 1) | (i % 2)) << 6

    biased = [_biased(i) for i in range(4)]
    background = [
        int.from_bytes(hashlib.sha256(f"sw-bg{i}".encode()).digest(), "big") % _N or 1
        for i in range(60)
    ]
    ev = _raw_evidence(biased + background, window_idx=(0, 1, 2, 3))
    got = classify(ev)
    assert got.bias_class == "zero-suffix"
    assert got.bias_size == 6
    assert {0, 1, 2, 3} <= set(got.biased_set)


def test_winning_sample_gate_keeps_the_recovered_bias_over_a_stronger_group() -> None:
    window_k = [
        _offset_nonce(60, 40, int("1" + "0" * 38 + "1", 2), i % 2, f"win{i}") for i in range(2)
    ]
    strong_k = [_nonce("10" * 30, f"strong{i}") for i in range(3)]
    ev = _raw_evidence(window_k + strong_k, window_idx=(0, 1))
    got = classify(ev)
    assert got.bias_class == "common-offset"
    assert got.bias_offset == 60
    assert {0, 1} <= set(got.biased_set)
    assert not got.needs_review


_IGO_BOUNDARY_CONST_BITS = 129
_IGO_BOUNDARY_BAND = 64


def _boundary_igo_evidence(ms: list[int], *, window_idx: tuple[int, ...]) -> KeyEvidence:
    shift = _IGO_BOUNDARY_CONST_BITS + _IGO_BOUNDARY_BAND

    def nonce(i: int, m: int) -> int:
        high = int.from_bytes(hashlib.sha256(f"bigo{i}:{m}".encode()).digest(), "big")
        return (((high % (1 << (256 - shift))) << shift) | igo_constant(SECP256K1, m)) % _N or 1

    signed = [
        signing.sign(
            SECP256K1, signing.ECDSA, _D, nonce(i, m), (i * 99991 + 7) % _N or 1, normalized=True
        )
        for i, m in enumerate(ms)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(
        WinningWindowSig(
            r=signed[i].r, msg_hash=signed[i].msg_hash, orientation=signed[i].orientation
        )
        for i in window_idx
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
    )


def test_boundary_artifact_small_window_reads_as_zero_offset() -> None:
    ev = _boundary_igo_evidence([1, 1, 1, 2, 2], window_idx=(0, 1, 2, 3, 4))
    got = classify(ev)
    assert got.bias_class == "zero-offset"
    assert got.position == "offset"
    assert got.bias_size == 63
    assert got.bias_offset == 130
    assert set(got.biased_set) == set(range(5))
    assert not got.needs_review


def test_best_offset_surfaces_the_zero_subrun_shared_by_all() -> None:
    from analysis.classification.classify import _best_offset

    def sig(bits: str) -> list[tuple[str, str]]:
        return [(AS_IS, bits)]

    cand = [
        sig("0101110000001001"),
        sig("0110110000000101"),
        sig("1001100000001100"),
        sig("1100010000001110"),
        sig("0011100000001011"),
    ]
    got = _best_offset(cand, [0, 1], reconciles=False, zero_floor=6)
    assert got.position == "offset"
    assert "1" not in got.value
    assert got.length == 6
    assert set(got.members) == {0, 1, 2, 3, 4}


def test_best_offset_zero_subrun_below_floor_keeps_the_common_run() -> None:
    from analysis.classification.classify import _best_offset

    def sig(bits: str) -> list[tuple[str, str]]:
        return [(AS_IS, bits)]

    cand = [
        sig("0101110000001001"),
        sig("0110110000000101"),
        sig("1001100000001100"),
        sig("1100010000001110"),
        sig("0011100000001011"),
    ]
    got = _best_offset(cand, [0, 1], reconciles=False, zero_floor=7)
    assert "1" in got.value
    assert set(got.members) == {0, 1}


def test_longest_zero_run_bounds_the_interior_band() -> None:
    from analysis.classification.classify import _longest_zero_run

    assert _longest_zero_run("11000000011", 0, 10) == (2, 8)
    assert _longest_zero_run("11000000011", 4, 6) == (4, 6)
    assert _longest_zero_run("1111", 0, 3) == (None, None)


def test_large_window_igo_key_classifies_zero_offset() -> None:
    ev = _boundary_igo_evidence([1] * 17 + [2] * 4, window_idx=tuple(range(17)))
    got = classify(ev)
    assert got.bias_class == "zero-offset"
    assert got.bias_size == 63
    assert got.bias_offset == 130
    assert set(got.biased_set) == set(range(21))
    assert not got.needs_review


def test_genuine_common_offset_on_a_folding_source_is_not_zero_canonicalized() -> None:
    run_val = int("10011111100010100011", 2)
    ks = [_offset_nonce(132, 20, run_val, i % 2, f"gen{i}") for i in range(2)]
    signed = [
        signing.sign(SECP256K1, signing.ECDSA, _D, k, (i * 7717 + 5) % _N or 1, normalized=True)
        for i, k in enumerate(ks)
    ]
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in signed)
    window = tuple(
        WinningWindowSig(r=s.r, msg_hash=s.msg_hash, orientation=s.orientation) for s in signed
    )
    ev = KeyEvidence(
        curve=SECP256K1,
        algo=signing.ECDSA,
        recovered_key=signed[0].recovered_key,
        pubkey=signed[0].pubkey,
        normalized=True,
        break_class=CLASS_HNP,
        sigs=sigs,
        winning_window=window,
    )
    got = classify(ev)
    assert got.bias_class == "common-offset"
    assert got.bias_size >= 20
    assert not got.needs_review


def test_incoherent_winning_window_falls_back_to_the_real_bias_and_flags_review() -> None:
    zsuf = [
        (int.from_bytes(hashlib.sha256(f"zs{i}".encode()).digest(), "big") % _N) & ~0xFF
        for i in range(7)
    ]
    contaminant = int.from_bytes(hashlib.sha256(b"contam").digest(), "big") % (1 << 200) | 0x5A
    ks = zsuf[:4] + [contaminant] + zsuf[4:]
    ev = _raw_evidence(ks, window_idx=(0, 1, 2, 3, 4))
    got = classify(ev)
    assert got.bias_class == "zero-suffix"
    assert got.bias_size == 8
    assert got.needs_review
    assert set(got.biased_set) == {
        0,
        1,
        2,
        3,
        5,
        6,
        7,
    }


def test_no_bias_above_the_floor_abstains_to_unknown() -> None:
    rnd = [
        int.from_bytes(hashlib.sha256(f"rnd{i}".encode()).digest(), "big") % _N | 1
        for i in range(4)
    ]
    ev = _raw_evidence(rnd, window_idx=(0, 1, 2, 3))
    got = classify(ev)
    assert got.bias_class == "unknown"
    assert got.bias_size is None
    assert got.needs_review
