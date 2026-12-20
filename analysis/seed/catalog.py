from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from analysis.bundle import curves as schema
from analysis.correlations.matcher import longest_match, prepare_nonce
from analysis.correlations.targets import per_key_targets, per_sig_targets
from analysis.nspace import nonce_value_nspace
from analysis.seed import recover, replay, signing

_FLOOR_BITS = 16

ZERO_PREFIX = "zero-prefix"
ZERO_SUFFIX = "zero-suffix"
COMMON_PREFIX = "common-prefix"
COMMON_SUFFIX = "common-suffix"
ZERO_OFFSET = "zero-offset"
COMMON_OFFSET = "common-offset"
DUPLICATE_NONCE = "duplicate-nonce"
K_EQUAL_D = "k-equal-d"
SHARED_NONCE = "shared-nonce"
SMALL_NONCE = "small-nonce"
NONCE_IS_HASH = "nonce-is-hash"
K_EQUAL_QX = "k-equal-qx"
K_EQUAL_QY = "k-equal-qy"

PREFIX = "prefix"
SUFFIX = "suffix"
OFFSET = "offset"

AS_IS = signing.AS_IS
NEGATED = signing.NEGATED
AMBIGUOUS = "ambiguous"

POOLED = "@pooled"


@dataclass(frozen=True)
class SigSpec:
    d: int
    k: int
    msg_hash: int


@dataclass(frozen=True)
class ExpectedClassification:
    bias_class: str
    bias_size: int | None
    position: str | None
    bias_offset: int | None
    biased_set: tuple[int, ...]
    orientations: tuple[str, ...]


@dataclass(frozen=True)
class Scenario:
    name: str
    curve: str
    algo: int
    sources: tuple[str, ...]
    normalized: bool
    sigs: tuple[SigSpec, ...]
    seed_class: str
    seed_bias_size: int | None
    recovery_cause: int
    expected: ExpectedClassification
    partner: SigSpec | None = field(default=None)


_STATUS_BROKEN = 2

_RECOVERING_CAUSES = frozenset({
    replay.CLASS_HNP,
    replay.CLASS_INTRA_KEY_REUSE,
    replay.CLASS_K_EQUAL_D,
    replay.CLASS_CROSS_KEY_REUSE,
    replay.CLASS_SMALL_NONCE,
    replay.CLASS_K_EQUAL_H,
    replay.CLASS_K_EQUAL_QX,
    replay.CLASS_K_EQUAL_QY,
})


def status_for(cause: int) -> int:
    if cause not in _RECOVERING_CAUSES:
        raise ValueError(f"no key status mapping for recovery cause {cause}")
    return _STATUS_BROKEN


def _det(tag: str, order: int) -> int:
    raw = int.from_bytes(hashlib.sha256(tag.encode()).digest(), "big")
    return raw % (order - 1) + 1


def _wide_int(tag: str, nbits: int) -> int:
    out, produced, counter = 0, 0, 0
    while produced < nbits:
        block = hashlib.sha256(f"{tag}:{counter}".encode()).digest()
        out = (out << 256) | int.from_bytes(block, "big")
        produced += 256
        counter += 1
    return out & ((1 << nbits) - 1)


def _nbits(curve: str) -> int:
    return schema.CURVE_ORDER[curve].bit_length()


def _prefix_nonce(curve: str, high: int, size: int, differ: int, tag: str) -> int:
    order = schema.CURVE_ORDER[curve]
    nbits = _nbits(curve)
    tail_len = nbits - size - 1
    tail = _wide_int(tag, tail_len)
    k = (high << (tail_len + 1)) | (differ << tail_len) | (tail & ((1 << tail_len) - 1))
    reduced = k % order
    if reduced == 0:
        raise ValueError(f"prefix nonce for tag {tag!r} reduced to 0 (choose a different pattern)")
    return reduced


def _compose(order: int, fixed_low: int, shift: int, tag: str) -> int:
    high_cap = ((order - 1 - fixed_low) >> shift) + 1
    high = _wide_int(tag, max(high_cap.bit_length(), 1)) % high_cap
    k = (high << shift) | fixed_low
    if k == 0:
        raise ValueError(f"composed nonce for tag {tag!r} is 0 (choose a different pattern)")
    return k


def _suffix_nonce(curve: str, low: int, size: int, differ: int, tag: str) -> int:
    fixed_low = (differ << size) | (low & ((1 << size) - 1))
    return _compose(schema.CURVE_ORDER[curve], fixed_low, size + 1, tag)


def _offset_nonce(curve: str, run: int, size: int, offset: int, tag: str, differ: int) -> int:
    low = _wide_int(tag + ":lo", offset)
    low = (low & ~(1 << (offset - 1))) | (differ << (offset - 1))
    fixed_low = (differ << (offset + size)) | (run << offset) | (low & ((1 << offset) - 1))
    return _compose(schema.CURVE_ORDER[curve], fixed_low, offset + size + 1, tag + ":hi")


_SOURCE = "seed"


def _orientations(
    curve: str, algo: int, sigs: tuple[SigSpec, ...], *, normalized: bool
) -> tuple[str, ...]:
    if not normalized:
        return tuple(AS_IS for _ in sigs)
    out = []
    for spec in sigs:
        signed = signing.sign(curve, algo, spec.d, spec.k, spec.msg_hash, normalized=normalized)
        out.append(signed.orientation)
    return tuple(out)


def _bias(
    name: str,
    curve: str,
    algo: int,
    *,
    normalized: bool,
    bias_class: str,
    pattern: int,
    size: int,
    position: str,
    count: int,
    seed_class: str | None = None,
    seed_size: int | None = None,
) -> Scenario:
    order = schema.CURVE_ORDER[curve]
    d = _det(f"{name}:d", order)
    sigs = tuple(
        SigSpec(
            d=d,
            k=(
                _prefix_nonce(curve, pattern, size, i % 2, f"{name}:k{i}")
                if position == PREFIX
                else _suffix_nonce(curve, pattern, size, i % 2, f"{name}:k{i}")
            ),
            msg_hash=_det(f"{name}:m{i}", order),
        )
        for i in range(count)
    )
    return Scenario(
        name=name,
        curve=curve,
        algo=algo,
        sources=(_SOURCE,),
        normalized=normalized,
        sigs=sigs,
        seed_class=seed_class if seed_class is not None else bias_class,
        seed_bias_size=seed_size if seed_size is not None else size,
        recovery_cause=replay.CLASS_HNP,
        expected=ExpectedClassification(
            bias_class=bias_class,
            bias_size=size,
            position=position,
            bias_offset=None,
            biased_set=tuple(range(count)),
            orientations=_orientations(curve, algo, sigs, normalized=normalized),
        ),
    )


def _degenerate(
    name: str,
    curve: str,
    algo: int,
    *,
    normalized: bool,
    bias_class: str,
    recovery_cause: int,
    sigs: tuple[SigSpec, ...],
    seed_class: str,
    partner: SigSpec | None = None,
) -> Scenario:
    return Scenario(
        name=name,
        curve=curve,
        algo=algo,
        sources=(_SOURCE,),
        normalized=normalized,
        sigs=sigs,
        seed_class=seed_class,
        seed_bias_size=None,
        recovery_cause=recovery_cause,
        expected=ExpectedClassification(
            bias_class=bias_class,
            bias_size=None,
            position=None,
            bias_offset=None,
            biased_set=tuple(range(len(sigs))),
            orientations=tuple(AS_IS for _ in sigs),
        ),
        partner=partner,
    )


_WEIERSTRASS = (
    schema.SECP256K1,
    schema.SECP256R1,
    schema.SECP384R1,
    schema.SECP521R1,
)
_EDWARDS = (schema.EDWARDS25519, schema.EDWARDS448)


def _offset_scenario(
    name: str, curve: str, algo: int, *, bias_class: str, run: int, size: int, offset: int
) -> Scenario:
    order = schema.CURVE_ORDER[curve]
    d = _det(f"{name}:d", order)
    count = 4
    sigs = tuple(
        SigSpec(
            d=d,
            k=_offset_nonce(curve, run, size, offset, f"{name}:k{i}", i % 2),
            msg_hash=_det(f"{name}:m{i}", order),
        )
        for i in range(count)
    )
    return Scenario(
        name=name,
        curve=curve,
        algo=algo,
        sources=(_SOURCE,),
        normalized=False,
        sigs=sigs,
        seed_class=bias_class,
        seed_bias_size=size,
        recovery_cause=replay.CLASS_HNP,
        expected=ExpectedClassification(
            bias_class=bias_class,
            bias_size=size,
            position=OFFSET,
            bias_offset=offset,
            biased_set=tuple(range(count)),
            orientations=tuple(AS_IS for _ in sigs),
        ),
    )


def _massive_scenario() -> Scenario:
    curve, algo = schema.SECP256K1, signing.ECDSA
    order = schema.CURVE_ORDER[curve]
    d = _det("massive:d", order)
    count = 600
    sigs = tuple(
        SigSpec(
            d=d,
            k=_prefix_nonce(curve, 0, 8, i % 2, f"massive:k{i}"),
            msg_hash=_det(f"massive:m{i}", order),
        )
        for i in range(count)
    )
    return Scenario(
        name="massive/secp256k1/ecdsa/raw",
        curve=curve,
        algo=algo,
        sources=(_SOURCE,),
        normalized=False,
        sigs=sigs,
        seed_class=ZERO_PREFIX,
        seed_bias_size=8,
        recovery_cause=replay.CLASS_HNP,
        expected=ExpectedClassification(
            bias_class=ZERO_PREFIX,
            bias_size=8,
            position=PREFIX,
            bias_offset=None,
            biased_set=tuple(range(count)),
            orientations=tuple(AS_IS for _ in sigs),
        ),
    )


def _pooled_scenario() -> Scenario:
    curve, algo = schema.SECP256K1, signing.ECDSA
    order = schema.CURVE_ORDER[curve]
    d = _det("pooled:d", order)
    sigs = tuple(
        SigSpec(
            d=d,
            k=_prefix_nonce(curve, 0, 8, i % 2, f"pooled:k{i}"),
            msg_hash=_det(f"pooled:m{i}", order),
        )
        for i in range(4)
    )
    return Scenario(
        name="multi-source-pooled/secp256k1/ecdsa/raw",
        curve=curve,
        algo=algo,
        sources=("bitcoin", "ethereum", POOLED),
        normalized=False,
        sigs=sigs,
        seed_class=ZERO_PREFIX,
        seed_bias_size=8,
        recovery_cause=replay.CLASS_HNP,
        expected=ExpectedClassification(
            bias_class=ZERO_PREFIX,
            bias_size=8,
            position=PREFIX,
            bias_offset=None,
            biased_set=(0, 1, 2, 3),
            orientations=(AS_IS, AS_IS, AS_IS, AS_IS),
        ),
    )


def _seven_bit_zero_scenario() -> Scenario:
    curve, algo = schema.SECP256K1, signing.ECDSA
    order = schema.CURVE_ORDER[curve]
    d = _det("sevenbit:d", order)
    deep_zero_count = 4
    sigs = tuple(
        SigSpec(
            d=d,
            k=_prefix_nonce(curve, 0, 7, 0 if i < deep_zero_count else 1, f"sevenbit:k{i}"),
            msg_hash=_det(f"sevenbit:m{i}", order),
        )
        for i in range(deep_zero_count + 1)
    )
    return Scenario(
        name="seven-bit-zero-correlation/secp256k1/ecdsa/raw",
        curve=curve,
        algo=algo,
        sources=(_SOURCE,),
        normalized=False,
        sigs=sigs,
        seed_class=ZERO_PREFIX,
        seed_bias_size=7,
        recovery_cause=replay.CLASS_HNP,
        expected=ExpectedClassification(
            bias_class=ZERO_PREFIX,
            bias_size=7,
            position=PREFIX,
            bias_offset=None,
            biased_set=(0, 1, 2, 3, 4),
            orientations=tuple(AS_IS for _ in range(5)),
        ),
    )


def _promotion_scenario() -> Scenario:
    curve, algo = schema.SECP256K1, signing.ECDSA
    order = schema.CURVE_ORDER[curve]
    d = _det("promo:d", order)
    sigs = tuple(
        SigSpec(
            d=d,
            k=_prefix_nonce(curve, 0x0F, 8, i % 2, f"promo:k{i}"),
            msg_hash=_det(f"promo:m{i}", order),
        )
        for i in range(4)
    )
    return Scenario(
        name="zero-to-common-promotion/secp256k1/ecdsa/raw",
        curve=curve,
        algo=algo,
        sources=(_SOURCE,),
        normalized=False,
        sigs=sigs,
        seed_class=ZERO_PREFIX,
        seed_bias_size=4,
        recovery_cause=replay.CLASS_HNP,
        expected=ExpectedClassification(
            bias_class=COMMON_PREFIX,
            bias_size=8,
            position=PREFIX,
            bias_offset=None,
            biased_set=(0, 1, 2, 3),
            orientations=(AS_IS, AS_IS, AS_IS, AS_IS),
        ),
    )


def _has_floor_clearing_lead(
    curve: str, pubkey: bytes, d_blob: bytes, leftover: signing.SignedSig
) -> bool:
    fw = schema.CURVE_FIELD_BYTES[curve]
    order = schema.CURVE_ORDER[curve]
    targets = per_key_targets(pubkey=pubkey, d=d_blob) + per_sig_targets(
        msg_hash=leftover.msg_hash, r=leftover.r, s=leftover.s, d=d_blob, pubkey=pubkey, curve=curve
    )
    for value in (leftover.k_stored, (order - leftover.k_stored) % order):
        nonce_bytes, nonce_width = nonce_value_nspace(value.to_bytes(fw, "big"), curve)
        probe = prepare_nonce(nonce_bytes, nonce_width, _FLOOR_BITS)
        if any(longest_match(probe, t.value, t.width_bits) is not None for t in targets):
            return True
    return False


def _clean_leftover(curve: str, algo: int, d: int, biased_signed: signing.SignedSig) -> SigSpec:
    order = schema.CURVE_ORDER[curve]
    for j in range(1024):
        cand = SigSpec(
            d=d, k=_det(f"ambig:leftover{j}", order), msg_hash=_det(f"ambig:mleft{j}", order)
        )
        signed = signing.sign(curve, algo, cand.d, cand.k, cand.msg_hash, normalized=True)
        if not _has_floor_clearing_lead(
            curve, biased_signed.pubkey, biased_signed.recovered_key, signed
        ):
            return cand
    raise RuntimeError("no correlation-clean leftover found for the ambiguity scenario")


def _ambiguity_scenario() -> Scenario:
    curve, algo = schema.SECP256K1, signing.ECDSA
    order = schema.CURVE_ORDER[curve]
    d = _det("ambig:d", order)
    biased = [
        SigSpec(
            d=d,
            k=_prefix_nonce(curve, 0, 8, i % 2, f"ambig:k{i}"),
            msg_hash=_det(f"ambig:m{i}", order),
        )
        for i in range(4)
    ]
    biased_signed = [
        signing.sign(curve, algo, s.d, s.k, s.msg_hash, normalized=True) for s in biased
    ]
    leftover = _clean_leftover(curve, algo, d, biased_signed[0])
    sigs = (*biased, leftover)
    signed_orientations = _orientations(curve, algo, sigs, normalized=True)
    return Scenario(
        name="orientation-ambiguity/secp256k1/ecdsa/norm",
        curve=curve,
        algo=algo,
        sources=(_SOURCE,),
        normalized=True,
        sigs=sigs,
        seed_class=ZERO_PREFIX,
        seed_bias_size=8,
        recovery_cause=replay.CLASS_HNP,
        expected=ExpectedClassification(
            bias_class=ZERO_PREFIX,
            bias_size=8,
            position=PREFIX,
            bias_offset=None,
            biased_set=(0, 1, 2, 3),
            orientations=(*signed_orientations[:4], AMBIGUOUS),
        ),
    )


def _cells() -> list[tuple[str, int]]:
    cells = [(c, signing.ECDSA) for c in _WEIERSTRASS]
    cells.append((schema.SECP256K1, signing.SCHNORR))
    cells.extend((c, signing.EDDSA) for c in _EDWARDS)
    return cells


def _tag(element: str, curve: str, algo: int, *, normalized: bool) -> str:
    algo_name = {signing.ECDSA: "ecdsa", signing.SCHNORR: "schnorr", signing.EDDSA: "eddsa"}[algo]
    return f"{element}/{curve}/{algo_name}/{'norm' if normalized else 'raw'}"


def _normalized_axis(algo: int) -> tuple[bool, ...]:
    return (False,) if algo == signing.EDDSA else (False, True)


def _expand() -> tuple[Scenario, ...]:
    out: list[Scenario] = []
    for curve, algo in _cells():
        order = schema.CURVE_ORDER[curve]
        for normalized in _normalized_axis(algo):
            out.append(
                _bias(
                    _tag("zero-prefix", curve, algo, normalized=normalized),
                    curve,
                    algo,
                    normalized=normalized,
                    bias_class=ZERO_PREFIX,
                    pattern=0,
                    size=8,
                    position=PREFIX,
                    count=4,
                )
            )
            out.append(
                _bias(
                    _tag("common-prefix", curve, algo, normalized=normalized),
                    curve,
                    algo,
                    normalized=normalized,
                    bias_class=COMMON_PREFIX,
                    pattern=0x0F,
                    size=8,
                    position=PREFIX,
                    count=4,
                )
            )
            out.append(
                _bias(
                    _tag("zero-suffix", curve, algo, normalized=normalized),
                    curve,
                    algo,
                    normalized=normalized,
                    bias_class=ZERO_SUFFIX,
                    pattern=0,
                    size=8,
                    position=SUFFIX,
                    count=4,
                )
            )
            out.append(
                _bias(
                    _tag("common-suffix", curve, algo, normalized=normalized),
                    curve,
                    algo,
                    normalized=normalized,
                    bias_class=COMMON_SUFFIX,
                    pattern=0x0F,
                    size=8,
                    position=SUFFIX,
                    count=4,
                )
            )
            d = _det(_tag("dup", curve, algo, normalized=normalized) + ":d", order)
            k = _det(_tag("dup", curve, algo, normalized=normalized) + ":k", order)
            out.append(
                _degenerate(
                    _tag("dup-nonce", curve, algo, normalized=normalized),
                    curve,
                    algo,
                    normalized=normalized,
                    bias_class=DUPLICATE_NONCE,
                    recovery_cause=replay.CLASS_INTRA_KEY_REUSE,
                    seed_class=DUPLICATE_NONCE,
                    sigs=(
                        SigSpec(
                            d=d, k=k, msg_hash=_det(f"dup:{curve}:{algo}:{normalized}:m1", order)
                        ),
                        SigSpec(
                            d=d, k=k, msg_hash=_det(f"dup:{curve}:{algo}:{normalized}:m2", order)
                        ),
                    ),
                )
            )
            dv = _det(_tag("shared", curve, algo, normalized=normalized) + ":dv", order)
            dp = _det(_tag("shared", curve, algo, normalized=normalized) + ":dp", order)
            ks = _det(_tag("shared", curve, algo, normalized=normalized) + ":k", order)
            out.append(
                _degenerate(
                    _tag("shared-nonce", curve, algo, normalized=normalized),
                    curve,
                    algo,
                    normalized=normalized,
                    bias_class=SHARED_NONCE,
                    recovery_cause=replay.CLASS_CROSS_KEY_REUSE,
                    seed_class=SHARED_NONCE,
                    sigs=(
                        SigSpec(
                            d=dv,
                            k=ks,
                            msg_hash=_det(f"shared:{curve}:{algo}:{normalized}:mv", order),
                        ),
                    ),
                    partner=SigSpec(
                        d=dp, k=ks, msg_hash=_det(f"shared:{curve}:{algo}:{normalized}:mp", order)
                    ),
                )
            )
            out.append(
                _degenerate(
                    _tag("small-nonce", curve, algo, normalized=normalized),
                    curve,
                    algo,
                    normalized=normalized,
                    bias_class=SMALL_NONCE,
                    recovery_cause=replay.CLASS_SMALL_NONCE,
                    seed_class=SMALL_NONCE,
                    sigs=(
                        SigSpec(
                            d=_det(f"small:{curve}:{algo}:{normalized}:d", order),
                            k=_det(f"small:{curve}:{algo}:{normalized}:k", 1 << 64),
                            msg_hash=_det(f"small:{curve}:{algo}:{normalized}:m", order),
                        ),
                    ),
                )
            )
            if algo != signing.SCHNORR:
                dd = _det(f"keqd:{curve}:{algo}:{normalized}:d", order)
                out.append(
                    _degenerate(
                        _tag("k-equal-d", curve, algo, normalized=normalized),
                        curve,
                        algo,
                        normalized=normalized,
                        bias_class=K_EQUAL_D,
                        recovery_cause=replay.CLASS_K_EQUAL_D,
                        seed_class=K_EQUAL_D,
                        sigs=(
                            SigSpec(
                                d=dd,
                                k=dd,
                                msg_hash=_det(f"keqd:{curve}:{algo}:{normalized}:m", order),
                            ),
                        ),
                    )
                )
            if algo == signing.ECDSA:
                hh = _det(f"keqh:{curve}:{algo}:{normalized}:h", order)
                out.append(
                    _degenerate(
                        _tag("nonce-is-hash", curve, algo, normalized=normalized),
                        curve,
                        algo,
                        normalized=normalized,
                        bias_class=NONCE_IS_HASH,
                        recovery_cause=replay.CLASS_K_EQUAL_H,
                        seed_class=NONCE_IS_HASH,
                        sigs=(
                            SigSpec(
                                d=_det(f"keqh:{curve}:{algo}:{normalized}:d", order),
                                k=hh,
                                msg_hash=hh,
                            ),
                        ),
                    )
                )
            if algo in {signing.ECDSA, signing.EDDSA}:
                coords = (
                    signing.weierstrass_pubkey_coords
                    if algo == signing.ECDSA
                    else signing.eddsa_pubkey_coords
                )
                qxd = _det(f"keqqx:{curve}:{algo}:{normalized}:d", order)
                qx = coords(curve, qxd)[0]
                out.append(
                    _degenerate(
                        _tag("k-equal-qx", curve, algo, normalized=normalized),
                        curve,
                        algo,
                        normalized=normalized,
                        bias_class=K_EQUAL_QX,
                        recovery_cause=replay.CLASS_K_EQUAL_QX,
                        seed_class=K_EQUAL_QX,
                        sigs=(
                            SigSpec(
                                d=qxd,
                                k=qx % order,
                                msg_hash=_det(f"keqqx:{curve}:{algo}:{normalized}:m", order),
                            ),
                        ),
                    )
                )
                qyd = _det(f"keqqy:{curve}:{algo}:{normalized}:d", order)
                qy = coords(curve, qyd)[1]
                out.append(
                    _degenerate(
                        _tag("k-equal-qy", curve, algo, normalized=normalized),
                        curve,
                        algo,
                        normalized=normalized,
                        bias_class=K_EQUAL_QY,
                        recovery_cause=replay.CLASS_K_EQUAL_QY,
                        seed_class=K_EQUAL_QY,
                        sigs=(
                            SigSpec(
                                d=qyd,
                                k=qy % order,
                                msg_hash=_det(f"keqqy:{curve}:{algo}:{normalized}:m", order),
                            ),
                        ),
                    )
                )
            if not normalized:
                out.append(
                    _offset_scenario(
                        _tag("zero-offset", curve, algo, normalized=normalized),
                        curve,
                        algo,
                        bias_class=ZERO_OFFSET,
                        run=0,
                        size=6,
                        offset=32,
                    )
                )
                out.append(
                    _offset_scenario(
                        _tag("common-offset", curve, algo, normalized=normalized),
                        curve,
                        algo,
                        bias_class=COMMON_OFFSET,
                        run=0b101011,
                        size=6,
                        offset=32,
                    )
                )
    out.append(_massive_scenario())
    out.append(_pooled_scenario())
    out.append(_seven_bit_zero_scenario())
    out.append(_promotion_scenario())
    out.append(_ambiguity_scenario())
    return tuple(out)


CATALOG: tuple[Scenario, ...] = _expand()


def sign_scenario(
    scenario: Scenario,
) -> tuple[list[signing.SignedSig], signing.SignedSig | None]:
    primary = [
        signing.sign(
            scenario.curve, scenario.algo, s.d, s.k, s.msg_hash, normalized=scenario.normalized
        )
        for s in scenario.sigs
    ]
    partner = None
    if scenario.partner is not None:
        p = scenario.partner
        partner = signing.sign(
            scenario.curve, scenario.algo, p.d, p.k, p.msg_hash, normalized=scenario.normalized
        )
    return primary, partner


def planted_key(signed_primary: list[signing.SignedSig]) -> int:
    return int.from_bytes(signed_primary[0].recovered_key, "big")


_KNOWN_NONCE_CAUSES = frozenset({
    replay.CLASS_HNP,
    replay.CLASS_SMALL_NONCE,
    replay.CLASS_K_EQUAL_H,
    replay.CLASS_K_EQUAL_QX,
    replay.CLASS_K_EQUAL_QY,
})


def recover_key(
    scenario: Scenario,
    signed_primary: list[signing.SignedSig],
    signed_partner: signing.SignedSig | None,
) -> int:
    curve, algo = scenario.curve, scenario.algo
    cause = scenario.recovery_cause
    sig = signed_primary[0]
    if cause in _KNOWN_NONCE_CAUSES:
        return recover.from_known_nonce(curve, algo, sig, sig.k_stored)
    if scenario.normalized:
        return recover.from_known_nonce(curve, algo, sig, sig.k_stored)
    if cause == replay.CLASS_INTRA_KEY_REUSE:
        return recover.from_dup_nonce(curve, algo, sig, signed_primary[1])
    if cause == replay.CLASS_CROSS_KEY_REUSE:
        if signed_partner is None:
            raise ValueError(f"shared-nonce scenario {scenario.name!r} has no partner signature")
        return recover.from_shared_nonce(
            curve, algo, signed_partner, int.from_bytes(signed_partner.recovered_key, "big"), sig
        )
    if cause == replay.CLASS_K_EQUAL_D:
        return recover.from_k_equals_d(curve, algo, sig)
    raise ValueError(f"scenario {scenario.name!r}: unhandled recovery cause {cause}")
