from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import TypeVar

import ecdsa

from analysis.bundle import curves as schema
from analysis.seed import signing
from scripts.backfill_estimate import feasible as feas

T = TypeVar("T")

_SEED_MAX = 1 << 64


class DetRng:
    def __init__(self, seed: int, label: str) -> None:
        if not 0 <= seed < _SEED_MAX:
            raise ValueError(f"seed {seed} not in [0, 2^64)")
        self._prefix = seed.to_bytes(8, "big") + label.encode("utf-8") + b"\x00"
        self._counter = 0
        self._buf = b""

    def randbytes(self, n: int) -> bytes:
        if n < 0:
            raise ValueError(f"randbytes({n})")
        while len(self._buf) < n:
            block = self._prefix + self._counter.to_bytes(8, "big")
            self._buf += hashlib.sha256(block).digest()
            self._counter += 1
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def randbits(self, k: int) -> int:
        if k < 0:
            raise ValueError(f"randbits({k})")
        if k == 0:
            return 0
        nbytes = (k + 7) // 8
        return int.from_bytes(self.randbytes(nbytes), "big") >> (nbytes * 8 - k)

    def randbelow(self, n: int) -> int:
        if n < 1:
            raise ValueError(f"randbelow({n})")
        k = n.bit_length()
        while True:
            r = self.randbits(k)
            if r < n:
                return r

    def randrange(self, lo: int, hi: int) -> int:
        if hi <= lo:
            raise ValueError(f"randrange({lo}, {hi}): empty range")
        return lo + self.randbelow(hi - lo)

    def shuffle(self, xs: list[T]) -> None:
        for i in range(len(xs) - 1, 0, -1):
            j = self.randbelow(i + 1)
            xs[i], xs[j] = xs[j], xs[i]


ECDSA = "ECDSA"
SCHNORR = "SCHNORR"
EDDSA = "EDDSA"
ALGO_CODE = {ECDSA: signing.ECDSA, SCHNORR: signing.SCHNORR, EDDSA: signing.EDDSA}

SIGNING_NAME = {
    "SECP256K1": schema.SECP256K1,
    "SECP256R1": schema.SECP256R1,
    "SECP384R1": schema.SECP384R1,
    "SECP521R1": schema.SECP521R1,
    "EDWARDS25519": schema.EDWARDS25519,
    "EDWARDS448": schema.EDWARDS448,
}

_WEIERSTRASS_LIB = {
    "SECP256K1": ecdsa.SECP256k1,
    "SECP256R1": ecdsa.NIST256p,
    "SECP384R1": ecdsa.NIST384p,
    "SECP521R1": ecdsa.NIST521p,
}
_EDWARDS_LIB = {"EDWARDS25519": ecdsa.Ed25519, "EDWARDS448": ecdsa.Ed448}

SMALL_NONCE_LO = 1 << 16
SMALL_NONCE_BITS = 20


def order(curve: str) -> int:
    return schema.CURVE_ORDER[SIGNING_NAME[curve]]


def nbits(curve: str) -> int:
    return order(curve).bit_length()


def width(curve: str) -> int:
    return schema.CURVE_FIELD_BYTES[SIGNING_NAME[curve]]


@dataclass(frozen=True)
class BiasClass:
    name: str
    bias_type: str
    position: str
    normalized: bool


BIAS_CLASSES: dict[str, BiasClass] = {
    c.name: c
    for c in (
        BiasClass("zero_prefix", "zero", "prefix", False),
        BiasClass("zero_suffix", "zero", "suffix", False),
        BiasClass("common_prefix", "common", "prefix", False),
        BiasClass("common_suffix", "common", "suffix", False),
        BiasClass("zero_prefix_normalized", "zero", "prefix", True),
        BiasClass("zero_suffix_normalized", "zero", "suffix", True),
        BiasClass("zero_offset", "zero", "offset", False),
        BiasClass("common_offset", "common", "offset", False),
    )
}


def fixed_value(cls: BiasClass, b: int, rng: DetRng) -> int:
    if cls.bias_type == "zero":
        return 0
    if cls.position == "offset":
        return rng.randbelow(1 << b)
    return rng.randrange(1 << max(b - 2, 0), (1 << (b - 1)) + 1)


def sample_nonce(
    curve: str, cls: BiasClass, b: int, offset: int | None, fixed: int, rng: DetRng
) -> int:
    n = order(curve)
    nb = n.bit_length()
    if cls.position == "offset":
        if offset is None:
            raise ValueError("offset class needs an offset")
        low_bound = 1 << offset
        high_bound = 1 << (nb - offset - b)
        for _ in range(64):
            k_low = rng.randbelow(low_bound)
            k_high = rng.randbelow(high_bound)
            cand = k_low + (k_high << (offset + b)) + (fixed << offset)
            if 0 < cand < n:
                return cand
        raise ValueError(f"no offset nonce in [1, n) after 64 draws ({curve} o={offset} b={b})")
    if offset is not None:
        raise ValueError("end class takes no offset")
    random_bits = nb - b
    two_pow = 1 << random_bits
    if cls.position == "prefix":
        prefix = fixed << random_bits
        hi = 0 if prefix >= n else min(n - prefix, two_pow)
    else:
        floor = fixed + 1
        hi = 0 if floor > n else min(((n - floor) >> b) + 1, two_pow)
    if hi <= 1:
        raise ValueError(f"empty nonce range for {cls.name} b={b} on {curve}")
    k_rand = rng.randrange(1, hi)
    if cls.position == "prefix":
        return (fixed << random_bits) | k_rand
    return (k_rand << b) | fixed


def window_value(curve: str, cls: BiasClass, b: int, offset: int | None, k: int) -> int:
    nb = nbits(curve)
    if cls.position == "prefix":
        return k >> (nb - b)
    if cls.position == "suffix":
        return k & ((1 << b) - 1)
    if offset is None:
        raise ValueError("offset class needs an offset")
    return (k >> offset) & ((1 << b) - 1)


def satisfies(curve: str, cls: BiasClass, b: int, offset: int | None, k: int, fixed: int) -> bool:
    candidates = (k, order(curve) - k) if cls.normalized else (k,)
    return any(window_value(curve, cls, b, offset, c) == fixed for c in candidates)


def all_share_window(curve: str, cls: BiasClass, b: int, offset: int | None, ks: list[int]) -> bool:
    if not ks:
        raise ValueError("empty nonce list")
    n = order(curve)
    first = (ks[0], n - ks[0]) if cls.normalized else (ks[0],)
    for f in first:
        target = 0 if cls.bias_type == "zero" else window_value(curve, cls, b, offset, f)
        if all(satisfies(curve, cls, b, offset, k, target) for k in ks):
            return True
    return False


def _frozen_generator(curve: str) -> ecdsa.ellipticcurve.PointJacobi:
    ec = _WEIERSTRASS_LIB[curve]
    c = ec.curve
    return ecdsa.ellipticcurve.PointJacobi(
        ecdsa.ellipticcurve.CurveFp(c.p(), c.a(), c.b()),
        int(ec.generator.x()),
        int(ec.generator.y()),
        1,
        order=ec.order,
        generator=False,
    )


def weierstrass_mul(curve: str, k: int) -> tuple[int, int]:
    pt = (k * _frozen_generator(curve)).to_affine()
    return int(pt.x()), int(pt.y())


def field_prime(curve: str) -> int:
    return _WEIERSTRASS_LIB[curve].curve.p()


def edwards_encode(curve: str, k: int) -> bytes:
    ec = _EDWARDS_LIB[curve]
    return ((k % ec.order) * ec.generator).to_bytes()


def eddsa_challenge(curve: str, r_enc: bytes, a_enc: bytes, m: bytes) -> int:
    if curve == "EDWARDS25519":
        digest = hashlib.sha512(r_enc + a_enc + m).digest()
    elif curve == "EDWARDS448":
        digest = hashlib.shake_256(b"SigEd448" + b"\x00\x00" + r_enc + a_enc + m).digest(114)
    else:
        raise ValueError(f"not an EdDSA curve: {curve}")
    return int.from_bytes(digest, "little") % order(curve)


def eddsa_dropped_prefix(curve: str, m: bytes) -> int:
    if curve == "EDWARDS25519":
        digest = hashlib.sha512(m).digest()
    elif curve == "EDWARDS448":
        digest = hashlib.shake_256(m).digest(114)
    else:
        raise ValueError(f"not an EdDSA curve: {curve}")
    return int.from_bytes(digest, "little") % order(curve)


def bip340_challenge(curve: str, rx: int, px: int, m: int) -> int:
    fw = width(curve)
    tag = hashlib.sha256(b"BIP0340/challenge").digest()
    data = tag + tag + rx.to_bytes(fw, "big") + px.to_bytes(fw, "big") + m.to_bytes(fw, "big")
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % order(curve)


def even_y_key(curve: str, d: int) -> tuple[int, int, int]:
    n = order(curve)
    x, y = weierstrass_mul(curve, d)
    if y & 1:
        return n - d, x, field_prime(curve) - y
    return d, x, y


def compressed(curve: str, d: int) -> bytes:
    x, y = weierstrass_mul(curve, d)
    return bytes([0x02 + (y & 1)]) + x.to_bytes(width(curve), "big")


@dataclass(frozen=True)
class Sig:
    r: bytes
    s: bytes
    msg_hash: bytes
    m: bytes | None
    eddsa_nonce_hash: bytes | None
    k_stored: int


@dataclass(frozen=True)
class Message:
    value: int
    raw: bytes | None


def draw_message(curve: str, algo: str, rng: DetRng) -> Message:
    if algo == EDDSA:
        return Message(0, rng.randbytes(32))
    return Message(rng.randrange(1, order(curve)), None)


def sign(curve: str, algo: str, d: int, k: int, msg: Message, *, normalized: bool) -> Sig:
    name = SIGNING_NAME[curve]
    if algo == EDDSA:
        if msg.raw is None:
            raise ValueError("EdDSA needs a raw message")
        a_enc = edwards_encode(curve, d)
        r_enc = edwards_encode(curve, k)
        e = eddsa_challenge(curve, r_enc, a_enc, msg.raw)
        s = signing.sign(name, signing.EDDSA, d, k, e, normalized=False)
        if s.r != r_enc or s.pubkey != a_enc:
            raise AssertionError("EdDSA encoding mismatch between plants and signing")
        return Sig(
            s.r,
            s.s,
            s.msg_hash,
            msg.raw,
            eddsa_dropped_prefix(curve, msg.raw).to_bytes(width(curve), "big"),
            s.k_stored,
        )
    s = signing.sign(name, ALGO_CODE[algo], d, k, msg.value, normalized=normalized)
    return Sig(s.r, s.s, s.msg_hash, None, None, s.k_stored)


def pubkey(curve: str, algo: str, d: int) -> bytes:
    if algo == EDDSA:
        return edwards_encode(curve, d)
    if algo == SCHNORR:
        _, x, _ = even_y_key(curve, d)
        return x.to_bytes(width(curve), "big")
    return compressed(curve, d)


def recovered_key(curve: str, algo: str, d: int) -> bytes:
    if algo == SCHNORR:
        d = even_y_key(curve, d)[0]
    return (d % order(curve)).to_bytes(width(curve), "big")


def sign_cross_bound(
    curve: str, algo: str, d1: int, k: int, msg: Message, d2: int, *, normalized: bool
) -> Sig:
    if algo == ECDSA:
        return sign(curve, algo, d1, k, msg, normalized=normalized)
    n = order(curve)
    fw = width(curve)
    if algo == SCHNORR:
        _, p2x, _ = even_y_key(curve, d2)
        rx, ry = weierstrass_mul(curve, k)
        if normalized and ry & 1:
            k = n - k
        e = bip340_challenge(curve, rx, p2x, msg.value)
        s = (k + e * d1) % n
        p1x, p1y = weierstrass_mul(curve, d1)
        p1 = ecdsa.ellipticcurve.PointJacobi(
            _frozen_generator(curve).curve(), p1x, p1y, 1, order=n, generator=False
        )
        r_check = (s * _frozen_generator(curve) + ((n - e) % n) * p1).to_affine()
        if int(r_check.x()) != rx:
            raise AssertionError("cross-bound Schnorr relation s·G − e·P1 = R failed")
        return Sig(
            rx.to_bytes(fw, "big"),
            s.to_bytes(fw, "big"),
            msg.value.to_bytes(fw, "big"),
            None,
            None,
            k,
        )
    if msg.raw is None:
        raise ValueError("EdDSA needs a raw message")
    a2_enc = edwards_encode(curve, d2)
    r_enc = edwards_encode(curve, k)
    e = eddsa_challenge(curve, r_enc, a2_enc, msg.raw)
    s = (k + e * d1) % n
    ec = _EDWARDS_LIB[curve]
    r_pt = ecdsa.ellipticcurve.PointEdwards.from_bytes(ec.curve, r_enc)
    a1_pt = ecdsa.ellipticcurve.PointEdwards.from_bytes(ec.curve, edwards_encode(curve, d1))
    if ((s or n) * ec.generator).to_bytes() != (r_pt + e * a1_pt).to_bytes():
        raise AssertionError("cross-bound EdDSA relation failed")
    return Sig(
        r_enc,
        s.to_bytes(fw, "big"),
        e.to_bytes(fw, "big"),
        msg.raw,
        eddsa_dropped_prefix(curve, msg.raw).to_bytes(fw, "big"),
        k,
    )


def degenerate_targets(curve: str, algo: str, d: int, msg: Message) -> list[int]:
    n = order(curve)
    if algo == EDDSA:
        if msg.raw is None:
            raise ValueError("EdDSA needs a raw message")
        x, y = edwards_coords(curve, d)
        return [d % n, eddsa_dropped_prefix(curve, msg.raw), x % n, y % n]
    if algo == SCHNORR:
        _, x, y = even_y_key(curve, d)
    else:
        x, y = weierstrass_mul(curve, d)
    return [d % n, msg.value % n, x % n, y % n]


def edwards_coords(curve: str, a: int) -> tuple[int, int]:
    return signing.eddsa_pubkey_coords(SIGNING_NAME[curve], a % order(curve))


RAW = "ae-raw"
NORMALIZED = "ae-normalized"
SOURCES = ({"name": RAW, "normalized": False}, {"name": NORMALIZED, "normalized": True})

END8 = (
    "zero_prefix",
    "zero_suffix",
    "common_prefix",
    "common_suffix",
    "zero_prefix_normalized",
    "zero_suffix_normalized",
    "zero_offset",
    "common_offset",
)
END6 = END8[:6]
EDDSA6 = (
    "zero_prefix",
    "zero_suffix",
    "common_prefix",
    "common_suffix",
    "zero_offset",
    "common_offset",
)
EDDSA4 = END8[:4]

LATTICE_PAIRS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("SECP256K1", ECDSA, END8),
    ("SECP256K1", SCHNORR, END8),
    ("SECP256R1", ECDSA, END8),
    ("SECP384R1", ECDSA, END6),
    ("SECP521R1", ECDSA, END6),
    ("EDWARDS25519", EDDSA, EDDSA6),
    ("EDWARDS448", EDDSA, EDDSA4),
)

RAW_SIGNER_SUFFIX = "@normalized-raw-signer"
LOW_S_SUFFIX = "@normalized-low-s"

EXPECTED_RUNGS: dict[tuple[str, str, str], tuple[tuple[int, int], tuple[int, int]]] = {}


def _fill(curve: str, algo: str, classes: tuple[str, ...], rows: str) -> None:
    for cls, cell in zip(classes, rows.split(), strict=True):
        wall, inner = cell.split(":")
        wb, wn = (int(x) for x in wall.split("/"))
        ib, inn = (int(x) for x in inner.split("/"))
        EXPECTED_RUNGS[(curve, algo, cls)] = ((wb, wn), (ib, inn))


_fill(
    "SECP256K1",
    ECDSA,
    END8,
    "6/52:8/37 6/51:8/37 6/64:8/43 6/65:8/44 6/70:8/45 6/68:8/45 16/22:18/19 16/21:18/19",
)
_fill(
    "SECP256K1",
    SCHNORR,
    END8,
    "6/52:8/37 6/50:8/36 6/64:8/43 6/65:8/44 6/72:8/46 6/68:8/45 16/22:18/19 16/23:18/20",
)
_fill(
    "SECP256R1",
    ECDSA,
    END8,
    "6/51:8/37 6/51:8/37 6/67:8/45 6/69:8/46 6/68:8/45 6/68:8/45 16/22:18/19 16/23:18/20",
)
_fill("SECP384R1", ECDSA, END6, "8/56:10/44 8/56:10/44 8/65:10/49 8/65:10/49 8/69:10/51 8/67:10/50")
_fill(
    "SECP521R1",
    ECDSA,
    END6,
    "12/48:14/41 12/48:14/41 13/48:15/41 13/48:15/41 13/49:15/41 13/48:15/41",
)
_fill(
    "EDWARDS25519", EDDSA, EDDSA6, "6/67:8/44 6/69:8/45 7/65:9/44 6/60:8/42 16/22:18/19 16/23:18/20"
)
_fill("EDWARDS448", EDDSA, EDDSA4, "8/67:10/52 8/67:10/52 8/80:10/59 8/80:10/59")

NO_PRODUCTION_SOURCE = frozenset({
    "SECP256K1/ECDSA/zero_prefix",
    "SECP256K1/ECDSA/zero_suffix",
    "SECP256K1/SCHNORR/zero_prefix",
    "SECP256K1/SCHNORR/zero_suffix",
    "SECP256R1/ECDSA/zero_prefix_normalized",
    "SECP256R1/ECDSA/zero_suffix_normalized",
    "SECP384R1/ECDSA/zero_prefix_normalized",
    "SECP384R1/ECDSA/zero_suffix_normalized",
    "SECP521R1/ECDSA/zero_prefix_normalized",
    "SECP521R1/ECDSA/zero_suffix_normalized",
})

ALGEBRAIC_PAIRS: tuple[tuple[str, str, bool], ...] = (
    ("SECP256K1", ECDSA, True),
    ("SECP256K1", SCHNORR, True),
    ("SECP256R1", ECDSA, False),
    ("SECP384R1", ECDSA, False),
    ("SECP521R1", ECDSA, False),
    ("EDWARDS25519", EDDSA, False),
    ("EDWARDS448", EDDSA, False),
)

SINGLE_CLASSES = ("dup_nonce", "k_eq_d", "k_eq_h", "k_eq_qx", "k_eq_qy", "small_nonce")
GROUP_CLASSES = {"xkey_lever": 3, "xkey_cycle2": 2, "xkey_cycle3": 3, "xkey_acyclic": 2}
ALGEBRAIC_CLASSES = SINGLE_CLASSES + tuple(GROUP_CLASSES)
SINGLE_SIGS = {"dup_nonce": 4}
ALGEBRAIC_INSTANCES = 3


@dataclass(frozen=True)
class Unit:
    kind: str
    role: str
    curve: str
    algo: str
    source: str
    signer_normalized: bool
    cls: str | None
    rung: str | None
    bias: int | None
    count: int
    cell: str
    expect: str
    keys: int = 1

    @property
    def source_normalized(self) -> bool:
        return self.source == NORMALIZED


def _resolved(cfg: feas.Config, curve: str, algo: str) -> feas.ResolvedCurve:
    return cfg.resolve(curve, algo)


def class_loss(cfg: feas.Config, curve: str, algo: str, cls: str) -> feas.ClassLoss:
    rc = _resolved(cfg, curve, algo)
    bc = BIAS_CLASSES[cls]
    if bc.position == "offset":
        loss = rc.offset_zero if bc.bias_type == "zero" else rc.offset_common
    else:
        bt = feas.BIAS_TYPE_ZERO if bc.bias_type == "zero" else feas.BIAS_TYPE_COMMON
        pos = feas.BIAS_POSITION_PREFIX if bc.position == "prefix" else feas.BIAS_POSITION_SUFFIX
        loss = rc.end.get((bt, pos, bc.normalized))
    if loss is None:
        raise ValueError(f"config does not schedule {curve}/{algo}/{cls}")
    return loss


def rung(cfg: feas.Config, curve: str, algo: str, cls: str, which: str) -> tuple[int, int]:
    loss = class_loss(cfg, curve, algo, cls)
    b = loss.min_bias + {"wall": 0, "inner": 2}[which]
    bt = feas.BIAS_TYPE_ZERO if BIAS_CLASSES[cls].bias_type == "zero" else feas.BIAS_TYPE_COMMON
    return b, feas.count_for_bias(loss.bias_loss, nbits(curve), bt, b)


def check_expected(cfg: feas.Config) -> None:
    for (curve, algo, cls), (wall, inner) in EXPECTED_RUNGS.items():
        got = (rung(cfg, curve, algo, cls, "wall"), rung(cfg, curve, algo, cls, "inner"))
        if got != (wall, inner):
            raise ValueError(
                f"config rungs for {curve}/{algo}/{cls} are {got}, the E2 table says "
                f"{(wall, inner)}; update the table only together with the config"
            )


def _source_for(cls: str) -> str:
    return NORMALIZED if BIAS_CLASSES[cls].normalized else RAW


def _lattice_planted(cfg: feas.Config) -> list[Unit]:
    out = []
    for curve, algo, classes in LATTICE_PAIRS:
        for cls in classes:
            src = _source_for(cls)
            for which in ("wall", "inner"):
                b, n = rung(cfg, curve, algo, cls, which)
                out.append(
                    Unit(
                        "lattice",
                        "planted",
                        curve,
                        algo,
                        src,
                        src == NORMALIZED,
                        cls,
                        which,
                        b,
                        n,
                        f"{curve}/{algo}/{cls}",
                        "recover",
                    )
                )
    for cls in ("common_prefix", "common_suffix"):
        for which in ("wall", "inner"):
            b, n = rung(cfg, "SECP256K1", ECDSA, cls, which)
            out.append(
                Unit(
                    "lattice",
                    "planted",
                    "SECP256K1",
                    ECDSA,
                    NORMALIZED,
                    False,
                    cls,
                    which,
                    b,
                    n,
                    f"SECP256K1/ECDSA/{cls}{RAW_SIGNER_SUFFIX}",
                    "recover",
                )
            )
    return out


def _families(planted: list[Unit]) -> dict[tuple[str, str, str], int]:
    fam: dict[tuple[str, str, str], int] = {}
    for u in planted:
        key = (u.curve, u.algo, u.source)
        fam[key] = max(fam.get(key, 0), u.count)
    return fam


def _controls(fam: dict[tuple[str, str, str], int], per_family: int) -> list[Unit]:
    out = []
    for (curve, algo, src), n in sorted(fam.items()):
        orient = "normalized" if src == NORMALIZED else "raw"
        for _ in range(per_family):
            out.append(
                Unit(
                    "lattice",
                    "control",
                    curve,
                    algo,
                    src,
                    src == NORMALIZED,
                    None,
                    None,
                    None,
                    n,
                    f"family:{curve}/{algo}/{orient}",
                    "no_recover",
                )
            )
    return out


def _info(cfg: feas.Config) -> list[Unit]:
    out = []
    for cls in ("common_prefix", "common_suffix"):
        b, n = rung(cfg, "SECP256K1", ECDSA, cls, "inner")
        out.append(
            Unit(
                "lattice",
                "info",
                "SECP256K1",
                ECDSA,
                NORMALIZED,
                True,
                cls,
                "inner",
                b,
                n,
                f"SECP256K1/ECDSA/{cls}{LOW_S_SUFFIX}",
                "info",
            )
        )
    return out


def _wrong_pubkey_lattice(cfg: feas.Config, curve: str, algo: str) -> Unit:
    b, n = rung(cfg, curve, algo, "zero_prefix", "inner")
    return Unit(
        "lattice",
        "negative_gate",
        curve,
        algo,
        RAW,
        False,
        "zero_prefix",
        "inner",
        b,
        n,
        f"{curve}/{algo}/wrong_pubkey",
        "no_recover",
    )


def _algebraic(curve: str, algo: str, normalized: bool, instances: int) -> list[Unit]:
    src = NORMALIZED if normalized else RAW
    out = []
    for _ in range(instances):
        for cls in ALGEBRAIC_CLASSES:
            keys = GROUP_CLASSES.get(cls, 1)
            expect = "no_recover" if cls == "xkey_acyclic" else "recover"
            count = SINGLE_SIGS.get(cls, 3) if keys == 1 else 0
            out.append(
                Unit(
                    "algebraic",
                    "planted",
                    curve,
                    algo,
                    src,
                    normalized,
                    cls,
                    None,
                    None,
                    count,
                    f"{curve}/{algo}/{cls}",
                    expect,
                    keys,
                )
            )
    return out


def _wrong_pubkey_dup(curve: str, algo: str, normalized: bool) -> Unit:
    src = NORMALIZED if normalized else RAW
    return Unit(
        "algebraic",
        "negative_gate",
        curve,
        algo,
        src,
        normalized,
        "dup_nonce",
        None,
        None,
        4,
        f"{curve}/{algo}/wrong_pubkey_dup",
        "no_recover",
    )


def units(cfg: feas.Config, subset: str) -> list[Unit]:
    check_expected(cfg)
    if subset == "full":
        planted = _lattice_planted(cfg)
        out = planted + _controls(_families(planted), 2) + _info(cfg)
        out += [_wrong_pubkey_lattice(cfg, c, a) for c, a, _ in LATTICE_PAIRS]
        for curve, algo, norm in ALGEBRAIC_PAIRS:
            out += _algebraic(curve, algo, norm, ALGEBRAIC_INSTANCES)
            out.append(_wrong_pubkey_dup(curve, algo, norm))
        return out
    if subset == "smoke":
        b, n = rung(cfg, "SECP521R1", ECDSA, "zero_prefix", "inner")
        out = [
            Unit(
                "lattice",
                "planted",
                "SECP521R1",
                ECDSA,
                RAW,
                False,
                "zero_prefix",
                "inner",
                b,
                n,
                "SECP521R1/ECDSA/zero_prefix",
                "recover",
            ),
            Unit(
                "lattice",
                "control",
                "SECP521R1",
                ECDSA,
                RAW,
                False,
                None,
                None,
                None,
                n,
                "family:SECP521R1/ECDSA/raw",
                "no_recover",
            ),
            _wrong_pubkey_lattice(cfg, "SECP521R1", ECDSA),
        ]
        out += _algebraic("SECP256K1", ECDSA, True, 1)
        out.append(_wrong_pubkey_dup("SECP256K1", ECDSA, True))
        return out
    raise ValueError(f"unknown subset {subset!r} (want full | smoke)")
