from __future__ import annotations

import itertools
import math
from dataclasses import dataclass, field

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.classification.nonce import ECDSA, EDDSA, SCHNORR, recompute_nonce
from analysis.correlations.matcher import longest_match, prepare_nonce
from analysis.correlations.targets import per_key_targets, per_sig_targets
from analysis.nspace import nonce_bits_nspace, nonce_value_nspace

CLASS_HNP = 1
CLASS_INTRA_KEY_REUSE = 2
CLASS_K_EQUAL_D = 3
CLASS_CROSS_KEY_REUSE = 4
CLASS_SMALL_NONCE = 5
CLASS_K_EQUAL_H = 6
CLASS_K_EQUAL_QX = 7
CLASS_K_EQUAL_QY = 8
CLASS_SMALL_PRIVATEKEY = 9

ZERO = "zero"
COMMON = "common"
PREFIX = "prefix"
SUFFIX = "suffix"
OFFSET = "offset"
DUPLICATE_NONCE = "duplicate-nonce"
K_EQUAL_D = "k-equal-d"
SHARED_NONCE = "shared-nonce"
SMALL_NONCE = "small-nonce"
NONCE_IS_HASH = "nonce-is-hash"
K_EQUAL_QX = "k-equal-qx"
K_EQUAL_QY = "k-equal-qy"
SMALL_PRIVATEKEY = "small-private-key"
UNKNOWN = "unknown"

AS_IS = "as_is"
NEGATED = "negated"
AMBIGUOUS = "ambiguous"

_DEGENERATE_CLASS: dict[int, str] = {
    CLASS_INTRA_KEY_REUSE: DUPLICATE_NONCE,
    CLASS_CROSS_KEY_REUSE: SHARED_NONCE,
    CLASS_K_EQUAL_D: K_EQUAL_D,
    CLASS_K_EQUAL_H: NONCE_IS_HASH,
    CLASS_SMALL_NONCE: SMALL_NONCE,
    CLASS_K_EQUAL_QX: K_EQUAL_QX,
    CLASS_K_EQUAL_QY: K_EQUAL_QY,
    CLASS_SMALL_PRIVATEKEY: SMALL_PRIVATEKEY,
}

DEFAULT_FLOOR_BITS = 32

_MIN_GROUP = 2

MIN_BIAS_BITS = 4


_MAX_OFFSET_ANCHORS = 10


@dataclass(frozen=True)
class SigEvidence:
    r: bytes
    s: bytes
    msg_hash: bytes


@dataclass(frozen=True)
class WinningWindowSig:
    r: bytes
    msg_hash: bytes
    orientation: str


@dataclass(frozen=True)
class KeyEvidence:
    curve: str
    algo: int
    recovered_key: bytes
    pubkey: bytes
    normalized: bool
    break_class: int
    sigs: tuple[SigEvidence, ...]
    winning_window: tuple[WinningWindowSig, ...] = ()
    bias_provenance: dict | None = None
    floor_bits: int = DEFAULT_FLOOR_BITS


@dataclass(frozen=True)
class CorrelationLead:
    sig_index: int
    orientation: str
    target: str
    input_name: str | None
    nonce_offset_bits: int
    target_offset_bits: int
    length_bits: int


@dataclass(frozen=True)
class Classification:
    bias_class: str
    bias_size: int | None
    position: str | None
    bias_offset: int | None
    biased_set: tuple[int, ...]
    orientations: tuple[str, ...]
    shared_pattern: bytes | None = None
    correlation_leads: tuple[CorrelationLead, ...] = field(default=())
    needs_review: bool = False
    review_reason: str | None = None


def classify(ev: KeyEvidence) -> Classification:
    if not ev.sigs:
        raise ValueError("classify requires a non-empty recovery set")
    n = CURVE_ORDER[ev.curve]
    nonces = [
        recompute_nonce(ev.curve, ev.algo, ev.recovered_key, ev.pubkey, s.r, s.s, s.msg_hash) % n
        for s in ev.sigs
    ]
    if ev.break_class in _DEGENERATE_CLASS:
        return _classify_degenerate(ev, nonces)
    if ev.break_class == CLASS_HNP:
        return _classify_hnp(ev, nonces)
    raise ValueError(f"unknown break_class {ev.break_class!r}")


_IDENTITY_MISMATCH: dict[str, str] = {
    K_EQUAL_D: "k==d identity does not hold in either orientation",
    NONCE_IS_HASH: "k==h identity does not hold in either orientation",
    K_EQUAL_QX: "k==qx identity does not hold in either orientation",
    K_EQUAL_QY: "k==qy identity does not hold in either orientation",
}


def _degenerate_candidate(ev: KeyEvidence, cls: str, n: int, fw: int) -> int | None:
    if cls == K_EQUAL_D:
        return int.from_bytes(ev.recovered_key, "big") % n
    if cls == NONCE_IS_HASH and ev.algo in {ECDSA, SCHNORR}:
        return int.from_bytes(ev.sigs[0].msg_hash, "big") % n
    if cls == K_EQUAL_QX and ev.algo in {ECDSA, SCHNORR}:
        return int.from_bytes(ev.pubkey[-fw:], "big") % n
    if cls == K_EQUAL_QY and ev.algo == EDDSA:
        return _masked_edwards_y(ev.pubkey) % n
    return None


def _classify_degenerate(ev: KeyEvidence, nonces: list[int]) -> Classification:
    n = CURVE_ORDER[ev.curve]
    fw = CURVE_FIELD_BYTES[ev.curve]
    cls = _DEGENERATE_CLASS[ev.break_class]
    biased_set = tuple(range(len(ev.sigs)))
    orientations = tuple(AS_IS for _ in ev.sigs)
    if cls == SMALL_PRIVATEKEY:
        shared_pattern = _blob(int.from_bytes(ev.recovered_key, "big") % n, fw)
    else:
        shared_pattern = _blob(nonces[0], fw)
    leads: tuple[CorrelationLead, ...] = ()
    needs_review = False
    reason: str | None = None

    cand = _degenerate_candidate(ev, cls, n, fw)
    if cand is not None and nonces[0] not in {cand, (n - cand) % n}:
        needs_review, reason = True, _IDENTITY_MISMATCH[cls]
    elif cls == NONCE_IS_HASH and cand is not None and nonces[0] == cand:
        leads = tuple(_leads_for(ev, 0, nonces[0], AS_IS))

    return Classification(
        bias_class=cls,
        bias_size=None,
        position=None,
        bias_offset=None,
        biased_set=biased_set,
        orientations=orientations,
        shared_pattern=shared_pattern,
        correlation_leads=leads,
        needs_review=needs_review,
        review_reason=reason,
    )


def _reconciles(ev: KeyEvidence) -> bool:
    return ev.normalized or any(w.orientation == NEGATED for w in ev.winning_window)


def _oriented(kv: int, o: str, n: int) -> int:
    return kv if o == AS_IS else (n - kv) % n


def _classify_hnp(ev: KeyEvidence, nonces: list[int]) -> Classification:
    n = CURVE_ORDER[ev.curve]
    fw = CURVE_FIELD_BYTES[ev.curve]
    reconciles = _reconciles(ev)

    def oriented(kv: int, o: str) -> int:
        return _oriented(kv, o, n)

    window_orient = {(bytes(w.r), bytes(w.msg_hash)): w.orientation for w in ev.winning_window}
    cand: list[list[tuple[str, str]]] = []
    for i, sig in enumerate(ev.sigs):
        blob_o = window_orient.get((bytes(sig.r), bytes(sig.msg_hash)))
        if blob_o is not None:
            flip = NEGATED if blob_o == AS_IS else AS_IS
            orients = [blob_o, flip] if reconciles else [blob_o]
        else:
            orients = [AS_IS, NEGATED] if reconciles else [AS_IS]
        cand.append([
            (o, nonce_bits_nspace(_blob(oriented(nonces[i], o), fw), ev.curve)) for o in orients
        ])

    window_idx = [
        i for i, sig in enumerate(ev.sigs) if (bytes(sig.r), bytes(sig.msg_hash)) in window_orient
    ]
    gate = frozenset(window_idx) if window_idx else None
    anchor_idx = window_idx or list(range(len(ev.sigs)))
    zero_floor = _broaden_floor(len(ev.sigs), ev.floor_bits)
    core = _corroborate(cand, anchor_idx, gate, reconciles=reconciles, zero_floor=zero_floor)
    gate_incoherent = False
    if gate is not None and core.length < MIN_BIAS_BITS:
        gate_incoherent = True
        core = _corroborate(
            cand, list(range(len(ev.sigs))), None, reconciles=reconciles, zero_floor=zero_floor
        )

    if core.length < MIN_BIAS_BITS:
        return Classification(
            bias_class=UNKNOWN,
            bias_size=None,
            position=None,
            bias_offset=None,
            biased_set=tuple(range(len(ev.sigs))),
            orientations=tuple(AS_IS for _ in ev.sigs),
            needs_review=True,
            review_reason=f"no bias clears the {MIN_BIAS_BITS}-bit feasibility floor",
        )

    best = _broaden(cand, core, ev) or core
    best = _zero_canonicalize(cand, best, ev)

    value_int = int(best.value, 2) if best.value else 0
    bias_type = COMMON if value_int != 0 else ZERO
    bias_class = f"{bias_type}-{best.position}"
    bias_size = best.length

    orientations, leftover_leads = _resolve_orientations(ev, nonces, best)
    review, reason = _heterogeneity(ev, nonces)
    if gate_incoherent:
        review, reason = True, "winning-window signatures share no bias above the feasibility floor"

    return Classification(
        bias_class=bias_class,
        bias_size=bias_size,
        position=best.position,
        bias_offset=best.offset,
        biased_set=tuple(sorted(best.members)),
        orientations=orientations,
        shared_pattern=_blob(value_int, fw),
        correlation_leads=tuple(leftover_leads),
        needs_review=review,
        review_reason=reason,
    )


@dataclass(frozen=True)
class _EdgeResult:
    score: int
    length: int
    value: str
    position: str
    offset: int | None
    members: frozenset[int]
    chosen: dict[int, str]


_EMPTY_EDGE = _EdgeResult(0, 0, "", PREFIX, None, frozenset(), {})


def _best_edge(
    cand: list[list[tuple[str, str]]],
    *,
    from_end: bool,
    window_idx: frozenset[int] | None = None,
) -> _EdgeResult:
    if not cand:
        return _EMPTY_EDGE
    bitlen = len(cand[0][0][1])
    best = _EMPTY_EDGE
    for length in range(1, bitlen + 1):
        tally: dict[str, dict[int, str]] = {}
        for i, orients in enumerate(cand):
            seen: set[str] = set()
            for o, bits in orients:
                edge = bits[-length:] if from_end else bits[:length]
                if edge in seen:
                    continue
                seen.add(edge)
                tally.setdefault(edge, {}).setdefault(i, o)
        if window_idx is not None:
            tally = {e: m for e, m in tally.items() if window_idx <= m.keys()}
            if not tally:
                break
        value, members = max(tally.items(), key=lambda kv: (len(kv[1]), "1" not in kv[0]))
        count = len(members)
        edge = _EdgeResult(
            score=length * (count - 1),
            length=length,
            value=value,
            position=SUFFIX if from_end else PREFIX,
            offset=None,
            members=frozenset(members),
            chosen=dict(members),
        )
        if window_idx is not None:
            best = edge
            continue
        if edge.score > best.score:
            best = edge
        if count <= 1:
            break
    return best


def _best_offset(
    cand: list[list[tuple[str, str]]],
    anchor_indices: list[int],
    *,
    reconciles: bool,
    zero_floor: int,
) -> _EdgeResult:
    if len(anchor_indices) < _MIN_GROUP:
        return _EMPTY_EDGE
    bitlen = len(cand[0][0][1])

    if reconciles and len(anchor_indices) <= _MAX_OFFSET_ANCHORS:
        combos = itertools.product(*(range(len(cand[i])) for i in anchor_indices))
    else:
        combos = (tuple(0 for _ in anchor_indices),)

    best = _EMPTY_EDGE

    def consider(lo: int, hi: int, ref: str) -> None:
        nonlocal best
        if lo == 0 or hi == bitlen - 1:
            return
        run = ref[lo : hi + 1]
        members: dict[int, str] = {}
        for i, orients in enumerate(cand):
            for o, bits in orients:
                if bits[lo : hi + 1] == run:
                    members.setdefault(i, o)
                    break
        score = (hi - lo + 1) * (len(members) - 1)
        if score <= 0:
            return
        is_zero = "1" not in run
        if (score, is_zero) > (best.score, "1" not in best.value if best.value else False):
            best = _EdgeResult(
                score=score,
                length=hi - lo + 1,
                value=run,
                position=OFFSET,
                offset=bitlen - 1 - hi,
                members=frozenset(members),
                chosen=dict(members),
            )

    for combo in combos:
        anchor = [cand[anchor_indices[k]][combo[k]][1] for k in range(len(anchor_indices))]
        ref = anchor[0]
        agree = [all(a[j] == ref[j] for a in anchor) for j in range(bitlen)]
        lo, hi = _longest_true_run(agree)
        if lo is None:
            continue
        consider(lo, hi, ref)
        zlo, zhi = _longest_zero_run(ref, lo, hi)
        if zlo is not None and zhi - zlo + 1 >= zero_floor:
            consider(zlo, zhi, ref)
    return best


def _longest_zero_run(bits: str, lo: int, hi: int) -> tuple[int | None, int | None]:
    best_lo = best_hi = None
    best_len = 0
    j = lo
    while j <= hi:
        if bits[j] != "0":
            j += 1
            continue
        start = j
        while j <= hi and bits[j] == "0":
            j += 1
        if j - start > best_len:
            best_len, best_lo, best_hi = j - start, start, j - 1
    return best_lo, best_hi


def _longest_true_run(mask: list[bool]) -> tuple[int | None, int | None]:
    best_lo = best_hi = None
    best_len = 0
    j = 0
    n = len(mask)
    while j < n:
        if not mask[j]:
            j += 1
            continue
        start = j
        while j < n and mask[j]:
            j += 1
        if j - start > best_len:
            best_len, best_lo, best_hi = j - start, start, j - 1
    return best_lo, best_hi


_POS_RANK: dict[str, int] = {PREFIX: 2, SUFFIX: 1, OFFSET: 0}


def _edge_key(e: _EdgeResult) -> tuple[int, bool, int]:
    return (e.score, "1" not in e.value, _POS_RANK[e.position])


def _depth_key(e: _EdgeResult) -> tuple[int, bool, int]:
    return (e.length, "1" not in e.value, _POS_RANK[e.position])


def _corroborate(
    cand: list[list[tuple[str, str]]],
    anchor_idx: list[int],
    gate: frozenset[int] | None,
    *,
    reconciles: bool,
    zero_floor: int,
) -> _EdgeResult:
    prefix = _best_edge(cand, from_end=False, window_idx=gate)
    suffix = _best_edge(cand, from_end=True, window_idx=gate)
    offset = _best_offset(cand, anchor_idx, reconciles=reconciles, zero_floor=zero_floor)
    key = _depth_key if gate is not None else _edge_key
    return max((prefix, suffix, offset), key=key)


def _broaden_floor(n: int, floor_bits: int) -> int:
    return floor_bits + math.ceil(math.log2(max(n, 2)))


def _run_interval(core: _EdgeResult, bitlen: int) -> tuple[int, int]:
    if core.position == PREFIX:
        return 0, core.length - 1
    if core.position == SUFFIX:
        return bitlen - core.length, bitlen - 1
    assert core.offset is not None, "an OFFSET edge always carries a concrete LSB offset"
    hi = bitlen - 1 - core.offset
    return hi - core.length + 1, hi


def _band_position(lo: int, hi: int, bitlen: int) -> tuple[str, int | None]:
    if lo == 0:
        return PREFIX, None
    if hi == bitlen - 1:
        return SUFFIX, None
    return OFFSET, bitlen - 1 - hi


def _band_value_members(
    cand: list[list[tuple[str, str]]], core_members: frozenset[int], lo: int, hi: int
) -> tuple[str, dict[int, str]] | None:
    tally: dict[str, dict[int, str]] = {}
    for i, orients in enumerate(cand):
        seen: set[str] = set()
        for o, bits in orients:
            seg = bits[lo : hi + 1]
            if seg in seen:
                continue
            seen.add(seg)
            tally.setdefault(seg, {}).setdefault(i, o)
    shared = {v: m for v, m in tally.items() if core_members <= m.keys()}
    if not shared:
        return None
    return max(shared.items(), key=lambda kv: (len(kv[1]), "1" not in kv[0]))


def _broaden(
    cand: list[list[tuple[str, str]]], core: _EdgeResult, ev: KeyEvidence
) -> _EdgeResult | None:
    if not core.members:
        return None
    bitlen = len(cand[0][0][1])
    lo0, hi0 = _run_interval(core, bitlen)
    run_len = hi0 - lo0 + 1
    floor = _broaden_floor(len(ev.sigs), ev.floor_bits)
    if run_len < floor:
        return None

    core_members = core.members
    core_cov = len(core_members)
    best: tuple[int, bool, int] | None = None
    for a in range(lo0, hi0 - floor + 2):
        vm = _band_value_members(cand, core_members, a, a + floor - 1)
        if vm is None:
            continue
        cov, is_zero = len(vm[1]), "1" not in vm[0]
        if cov > core_cov and (best is None or (cov, is_zero) > best[:2]):
            best = (cov, is_zero, a)
    if best is None:
        return None
    best_cov, best_zero, best_start = best

    lo, hi = best_start, best_start + floor - 1
    while hi < hi0:
        vm = _band_value_members(cand, core_members, lo, hi + 1)
        if vm is None or len(vm[1]) != best_cov or ("1" not in vm[0]) != best_zero:
            break
        hi += 1
    while lo > lo0:
        vm = _band_value_members(cand, core_members, lo - 1, hi)
        if vm is None or len(vm[1]) != best_cov or ("1" not in vm[0]) != best_zero:
            break
        lo -= 1

    final = _band_value_members(cand, core_members, lo, hi)
    assert final is not None and len(final[1]) > core_cov, "broadened band lost its coverage"
    value, members = final
    position, offset = _band_position(lo, hi, bitlen)
    return _EdgeResult(
        score=(hi - lo + 1) * (len(members) - 1),
        length=hi - lo + 1,
        value=value,
        position=position,
        offset=offset,
        members=frozenset(members),
        chosen=dict(members),
    )


def _zero_canonicalize(
    cand: list[list[tuple[str, str]]], best: _EdgeResult, ev: KeyEvidence
) -> _EdgeResult:
    if best.position != OFFSET or "1" not in best.value:
        return best
    if not _reconciles(ev):
        return best
    bitlen = len(cand[0][0][1])
    lo0, hi0 = _run_interval(best, bitlen)
    opposite: dict[int, tuple[str, str]] = {}
    for i in best.members:
        flip = [(o, bits) for o, bits in cand[i] if o != best.chosen[i]]
        assert flip, "a reconciling member always carries its ±k flip orientation"
        opposite[i] = flip[0]
    zero_mask = [all(bits[j] == "0" for _, bits in opposite.values()) for j in range(lo0, hi0 + 1)]
    rlo, rhi = _longest_true_run(zero_mask)
    if rlo is None:
        return best
    lo, hi = lo0 + rlo, lo0 + rhi
    zero_len = hi - lo + 1
    delta = best.length - zero_len
    if delta >= MIN_BIAS_BITS or zero_len < MIN_BIAS_BITS:
        return best
    position, offset = _band_position(lo, hi, bitlen)
    return _EdgeResult(
        score=zero_len * (len(best.members) - 1),
        length=zero_len,
        value="0" * zero_len,
        position=position,
        offset=offset,
        members=best.members,
        chosen={i: o for i, (o, _) in opposite.items()},
    )


def _resolve_orientations(
    ev: KeyEvidence, nonces: list[int], best: _EdgeResult
) -> tuple[tuple[str, ...], list[CorrelationLead]]:
    n = CURVE_ORDER[ev.curve]
    orientations: list[str] = []
    leads: list[CorrelationLead] = []
    for i in range(len(ev.sigs)):
        if i in best.members:
            orientations.append(best.chosen[i])
            continue
        both = _leads_for(ev, i, nonces[i], AS_IS) + _leads_for(ev, i, (n - nonces[i]) % n, NEGATED)
        leads.extend(both)
        orientations.append(_leftover_orientation(both))
    return tuple(orientations), leads


def _leftover_orientation(leads: list[CorrelationLead]) -> str:
    if not leads:
        return AMBIGUOUS
    top = max(lead.length_bits for lead in leads)
    winners = {lead.orientation for lead in leads if lead.length_bits == top}
    return next(iter(winners)) if len(winners) == 1 else AMBIGUOUS


def _leads_for(
    ev: KeyEvidence, sig_index: int, nonce_value: int, orientation: str
) -> list[CorrelationLead]:
    fw = CURVE_FIELD_BYTES[ev.curve]
    nonce_bytes, nonce_width = nonce_value_nspace(_blob(nonce_value, fw), ev.curve)
    probe = prepare_nonce(nonce_bytes, nonce_width, ev.floor_bits)
    sig = ev.sigs[sig_index]
    targets = per_key_targets(pubkey=ev.pubkey, d=ev.recovered_key) + per_sig_targets(
        msg_hash=sig.msg_hash,
        r=sig.r,
        s=sig.s,
        d=ev.recovered_key,
        pubkey=ev.pubkey,
        curve=ev.curve,
    )
    out: list[CorrelationLead] = []
    for t in targets:
        m = longest_match(probe, t.value, t.width_bits)
        if m is not None:
            out.append(
                CorrelationLead(
                    sig_index=sig_index,
                    orientation=orientation,
                    target=t.name,
                    input_name=t.input_name,
                    nonce_offset_bits=m.nonce_offset_bits,
                    target_offset_bits=m.target_offset_bits,
                    length_bits=m.length_bits,
                )
            )
    return out


def _heterogeneity(ev: KeyEvidence, nonces: list[int]) -> tuple[bool, str | None]:
    floor = ev.floor_bits
    fw = CURVE_FIELD_BYTES[ev.curve]
    n = CURVE_ORDER[ev.curve]
    bitlen = len(nonce_bits_nspace(_blob(0, fw), ev.curve))
    reconciles = _reconciles(ev)

    def lead_zeros(v: int) -> int:
        return bitlen - v.bit_length() if v else bitlen

    def trail_zeros(v: int) -> int:
        return (v & -v).bit_length() - 1 if v else bitlen

    prefix_lens: list[int] = []
    suffix_lens: list[int] = []
    for k in nonces:
        signs = (k, (n - k) % n) if reconciles else (k,)
        lp = max(lead_zeros(v) for v in signs)
        ls = max(trail_zeros(v) for v in signs)
        if max(lp, ls) < floor:
            continue
        (prefix_lens if lp >= ls else suffix_lens).append(max(lp, ls))

    if len(prefix_lens) >= _MIN_GROUP and len(suffix_lens) >= _MIN_GROUP:
        return (
            True,
            "recovered nonces split across zero-prefix and zero-suffix biases (no single pattern)",
        )
    for lens in (prefix_lens, suffix_lens):
        if len(lens) >= _MIN_GROUP and max(lens) - min(lens) > math.log2(len(lens)) + floor:
            return (
                True,
                "recovered nonces are inconsistently biased — a subset far stronger than the rest",
            )
    return False, None


def _blob(value: int, field_bytes: int) -> bytes:
    return value.to_bytes(field_bytes, "big")


def _masked_edwards_y(enc: bytes) -> int:
    masked = bytearray(enc)
    masked[-1] &= 0x7F
    return int.from_bytes(masked, "little")
