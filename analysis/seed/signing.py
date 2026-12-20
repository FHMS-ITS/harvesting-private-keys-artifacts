from __future__ import annotations

import hashlib
from dataclasses import dataclass

import ecdsa

from analysis.bundle import curves as schema

ECDSA = 1
SCHNORR = 2
EDDSA = 3

AS_IS = "as_is"
NEGATED = "negated"

_WEIERSTRASS: dict[str, ecdsa.curves.Curve] = {
    schema.SECP256K1: ecdsa.SECP256k1,
    schema.SECP256R1: ecdsa.NIST256p,
    schema.SECP384R1: ecdsa.NIST384p,
    schema.SECP521R1: ecdsa.NIST521p,
    schema.BRAINPOOL_P256R1: ecdsa.BRAINPOOLP256r1,
    schema.BRAINPOOL_P384R1: ecdsa.BRAINPOOLP384r1,
    schema.BRAINPOOL_P512R1: ecdsa.BRAINPOOLP512r1,
}

_EDWARDS: dict[str, ecdsa.curves.Curve] = {
    schema.EDWARDS25519: ecdsa.Ed25519,
    schema.EDWARDS448: ecdsa.Ed448,
}

_G_FROZEN: dict[str, tuple[int, int, int, int, int, int]] = {
    name: (
        ec.curve.p(),
        ec.curve.a(),
        ec.curve.b(),
        int(ec.generator.x()),
        int(ec.generator.y()),
        ec.order,
    )
    for name, ec in _WEIERSTRASS.items()
}


def _point(curve: str, x: int, y: int) -> ecdsa.ellipticcurve.PointJacobi:
    p, a, b, _, _, order = _G_FROZEN[curve]
    return ecdsa.ellipticcurve.PointJacobi(
        ecdsa.ellipticcurve.CurveFp(p, a, b), x, y, 1, order=order, generator=False
    )


def _base_point(curve: str) -> ecdsa.ellipticcurve.PointJacobi:
    _, _, _, gx, gy, _ = _G_FROZEN[curve]
    return _point(curve, gx, gy)


def _pubkey_point(
    curve: str, pubkey: bytes, ec: ecdsa.curves.Curve
) -> ecdsa.ellipticcurve.PointJacobi:
    q = ecdsa.VerifyingKey.from_string(pubkey, curve=ec).pubkey.point
    return _point(curve, int(q.x()), int(q.y()))


def _compressed_sec1(px: int, py: int, fw: int) -> bytes:
    return bytes([0x02 + (py & 1)]) + _be(px, fw)


@dataclass(frozen=True)
class SignedSig:
    r: bytes
    s: bytes
    msg_hash: bytes
    pubkey: bytes
    recovered_key: bytes
    k_stored: int
    orientation: str


def _be(value: int, width: int) -> bytes:
    return value.to_bytes(width, "big")


def _point_xy(point: ecdsa.ellipticcurve.PointJacobi) -> tuple[int, int]:
    affine = point.to_affine()
    return int(affine.x()), int(affine.y())


def weierstrass_pubkey_coords(curve: str, d: int) -> tuple[int, int]:
    _require_in_range(d, _WEIERSTRASS[curve].order, "private key d")
    return _point_xy(d * _base_point(curve))


def eddsa_pubkey_coords(curve: str, a: int) -> tuple[int, int]:
    ec = _EDWARDS[curve]
    order = ec.order
    _require_in_range(a, order, "secret scalar a")
    point = (a % order or order) * ec.generator
    return int(point.x()), int(point.y())


def sign(curve: str, algo: int, d: int, k: int, msg_hash: int, *, normalized: bool) -> SignedSig:
    if algo == ECDSA:
        return _sign_ecdsa(curve, d, k, msg_hash, normalized=normalized)
    if algo == SCHNORR:
        return _sign_schnorr(curve, d, k, msg_hash, normalized=normalized)
    if algo == EDDSA:
        return _sign_eddsa(curve, d, k, msg_hash)
    raise ValueError(f"unknown algo {algo!r} (want ECDSA=1, SCHNORR=2, EDDSA=3)")


def _sign_ecdsa(curve: str, d: int, k: int, h: int, *, normalized: bool) -> SignedSig:
    ec = _WEIERSTRASS[curve]
    n = ec.order
    fw = schema.CURVE_FIELD_BYTES[curve]
    _require_in_range(k, n, "nonce k")
    _require_in_range(d, n, "private key d")

    rx, _ = _point_xy(k * _base_point(curve))
    r = rx % n
    if r == 0:
        raise ValueError("degenerate nonce: r == 0 (choose a different k)")
    s = (pow(k, -1, n) * (h + r * d)) % n
    if s == 0:
        raise ValueError("degenerate nonce: s == 0 (choose a different k)")

    k_stored, orientation = k, AS_IS
    if normalized and s > n // 2:
        s = n - s
        k_stored = (n - k) % n
        orientation = NEGATED

    px, py = _point_xy(d * _base_point(curve))
    pubkey = _compressed_sec1(px, py, fw)
    sig = SignedSig(
        r=_be(r, fw),
        s=_be(s, fw),
        msg_hash=_be(h % n, fw),
        pubkey=pubkey,
        recovered_key=_be(d % n, fw),
        k_stored=k_stored,
        orientation=orientation,
    )
    _assert_verifies(curve, ECDSA, sig)
    return sig


def _even_y_canonical(curve: str, d: int) -> tuple[int, int]:
    ec = _WEIERSTRASS[curve]
    n = ec.order
    _, y = _point_xy(d * _base_point(curve))
    d_canon = n - d if (y & 1) else d
    px, _ = _point_xy(d_canon * _base_point(curve))
    return d_canon, px


def _bip340_challenge(rx: int, px: int, h: int, fw: int, n: int) -> int:
    tag = hashlib.sha256(b"BIP0340/challenge").digest()
    digest = hashlib.sha256(tag + tag + _be(rx, fw) + _be(px, fw) + _be(h, fw)).digest()
    return int.from_bytes(digest, "big") % n


def linear_challenge(curve: str, algo: int, r: bytes, pubkey: bytes, msg_hash: bytes) -> int:
    if algo == EDDSA:
        return int.from_bytes(msg_hash, "big") % _EDWARDS[curve].order
    if algo == SCHNORR:
        n = _WEIERSTRASS[curve].order
        fw = schema.CURVE_FIELD_BYTES[curve]
        return _bip340_challenge(
            int.from_bytes(r, "big"),
            int.from_bytes(pubkey, "big"),
            int.from_bytes(msg_hash, "big"),
            fw,
            n,
        )
    raise ValueError(f"linear_challenge is for SCHNORR/EDDSA, not algo {algo!r}")


def _sign_schnorr(curve: str, d: int, k: int, m: int, *, normalized: bool) -> SignedSig:
    ec = _WEIERSTRASS[curve]
    n = ec.order
    fw = schema.CURVE_FIELD_BYTES[curve]
    _require_in_range(k, n, "nonce k")
    _require_in_range(d, n, "private key d")

    d_canon, px = _even_y_canonical(curve, d)
    rx, ry = _point_xy(k * _base_point(curve))

    k_eff, orientation = k, AS_IS
    if normalized and (ry & 1):
        k_eff = n - k
        orientation = NEGATED

    e = _bip340_challenge(rx, px, m, fw, n)
    s = (k_eff + e * d_canon) % n
    sig = SignedSig(
        r=_be(rx, fw),
        s=_be(s, fw),
        msg_hash=_be(m % n, fw),
        pubkey=_be(px, fw),
        recovered_key=_be(d_canon, fw),
        k_stored=k_eff,
        orientation=orientation,
    )
    _assert_verifies(curve, SCHNORR, sig)
    return sig


def _eddsa_challenge(curve: str, r_enc: bytes, a_enc: bytes, e_supplied: int, enc_len: int) -> int:
    del curve, r_enc, a_enc, enc_len
    return e_supplied


def _sign_eddsa(curve: str, a: int, k: int, e: int) -> SignedSig:
    ec = _EDWARDS[curve]
    order = ec.order
    enc_len = schema.CURVE_FIELD_BYTES[curve]
    _require_in_range(k, order, "nonce k")
    _require_in_range(a, order, "secret scalar a")

    a_red, k_red = a % order, k % order
    a_enc = ((a_red or order) * ec.generator).to_bytes()
    r_enc = ((k_red or order) * ec.generator).to_bytes()
    e_red = _eddsa_challenge(curve, r_enc, a_enc, e, enc_len) % order
    s = (k_red + e_red * a_red) % order

    sig = SignedSig(
        r=r_enc,
        s=_be(s, enc_len),
        msg_hash=_be(e_red, enc_len),
        pubkey=a_enc,
        recovered_key=_be(a_red, enc_len),
        k_stored=k_red,
        orientation=AS_IS,
    )
    _assert_verifies(curve, EDDSA, sig)
    return sig


def verify(curve: str, algo: int, pubkey: bytes, r: bytes, s: bytes, msg_hash: bytes) -> bool:
    if algo == ECDSA:
        return _verify_ecdsa(curve, pubkey, r, s, msg_hash)
    if algo == SCHNORR:
        return _verify_schnorr(curve, pubkey, r, s, msg_hash)
    if algo == EDDSA:
        return _verify_eddsa(curve, pubkey, r, s, msg_hash)
    raise ValueError(f"unknown algo {algo!r}")


def _verify_ecdsa(curve: str, pubkey: bytes, r: bytes, s: bytes, msg_hash: bytes) -> bool:
    ec = _WEIERSTRASS[curve]
    n = ec.order
    r_i, s_i, h = (
        int.from_bytes(r, "big"),
        int.from_bytes(s, "big"),
        int.from_bytes(msg_hash, "big"),
    )
    if not (1 <= r_i < n and 1 <= s_i < n):
        return False
    w = pow(s_i, -1, n)
    u1, u2 = (h * w) % n, (r_i * w) % n
    q = _pubkey_point(curve, pubkey, ec)
    point = u1 * _base_point(curve) + u2 * q
    return _point_xy(point)[0] % n == r_i


def _verify_schnorr(curve: str, pubkey: bytes, r: bytes, s: bytes, msg_hash: bytes) -> bool:
    ec = _WEIERSTRASS[curve]
    n = ec.order
    fw = schema.CURVE_FIELD_BYTES[curve]
    r_i, s_i, m = (
        int.from_bytes(r, "big"),
        int.from_bytes(s, "big"),
        int.from_bytes(msg_hash, "big"),
    )
    px = int.from_bytes(pubkey, "big")
    if not (1 <= s_i < n):
        return False
    p_even = _pubkey_point(curve, b"\x02" + pubkey, ec)
    e = _bip340_challenge(r_i, px, m, fw, n)
    point = s_i * _base_point(curve) + ((n - e) % n) * p_even
    return _point_xy(point)[0] == r_i


def _verify_eddsa(curve: str, pubkey: bytes, r: bytes, s: bytes, msg_hash: bytes) -> bool:
    ec = _EDWARDS[curve]
    order = ec.order
    s_i, e = int.from_bytes(s, "big"), int.from_bytes(msg_hash, "big")
    r_point = ecdsa.ellipticcurve.PointEdwards.from_bytes(ec.curve, r)
    a_point = ecdsa.ellipticcurve.PointEdwards.from_bytes(ec.curve, pubkey)
    lhs = ((s_i % order) or order) * ec.generator
    rhs = r_point + (e % order) * a_point
    return lhs.to_bytes() == rhs.to_bytes()


def nonce_from_stored(
    curve: str, algo: int, recovered_key: bytes, pubkey: bytes, r: bytes, s: bytes, msg_hash: bytes
) -> int:
    if algo == ECDSA:
        n = _WEIERSTRASS[curve].order
        r_i, s_i, h = (
            int.from_bytes(r, "big"),
            int.from_bytes(s, "big"),
            int.from_bytes(msg_hash, "big"),
        )
        d = int.from_bytes(recovered_key, "big")
        return ((h + r_i * d) * pow(s_i, -1, n)) % n
    if algo == SCHNORR:
        n = _WEIERSTRASS[curve].order
        fw = schema.CURVE_FIELD_BYTES[curve]
        r_i, s_i, m = (
            int.from_bytes(r, "big"),
            int.from_bytes(s, "big"),
            int.from_bytes(msg_hash, "big"),
        )
        d_canon = int.from_bytes(recovered_key, "big")
        px = int.from_bytes(pubkey, "big")
        e = _bip340_challenge(r_i, px, m, fw, n)
        return (s_i - e * d_canon) % n
    if algo == EDDSA:
        order = _EDWARDS[curve].order
        s_i, e = int.from_bytes(s, "big"), int.from_bytes(msg_hash, "big")
        a = int.from_bytes(recovered_key, "big")
        return (s_i - e * a) % order
    raise ValueError(f"unknown algo {algo!r}")


def _require_in_range(value: int, order: int, label: str) -> None:
    if not (1 <= value < order):
        raise ValueError(f"{label}={value} not in [1, {order})")


def _assert_verifies(curve: str, algo: int, sig: SignedSig) -> None:
    if not verify(curve, algo, sig.pubkey, sig.r, sig.s, sig.msg_hash):
        raise AssertionError(
            f"internal error: genuine {curve}/algo={algo} signature failed independent verification"
        )
