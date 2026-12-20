import hashlib
import hmac
from collections.abc import Callable
from dataclasses import dataclass

from analysis.bundle.curves import (
    BRAINPOOL_P256R1,
    BRAINPOOL_P384R1,
    BRAINPOOL_P512R1,
    CURVE_FIELD_BYTES,
    CURVE_ORDER,
    EDWARDS448,
    EDWARDS25519,
    SECP256K1,
    SECP256R1,
    SECP384R1,
    SECP521R1,
)

_RFC6979_HASH: dict[str, Callable[[bytes], "hashlib._Hash"]] = {
    SECP256K1: hashlib.sha256,
    SECP256R1: hashlib.sha256,
    SECP384R1: hashlib.sha384,
    SECP521R1: hashlib.sha512,
}

_RFC6979_NOT_APPLICABLE: frozenset[str] = frozenset({
    EDWARDS25519,
    EDWARDS448,
    BRAINPOOL_P256R1,
    BRAINPOOL_P384R1,
    BRAINPOOL_P512R1,
})


@dataclass(frozen=True)
class Candidate:
    target: str
    nonce: int


def _bits2int(b: bytes, qlen: int) -> int:
    x = int.from_bytes(b, "big")
    blen = len(b) * 8
    return x >> (blen - qlen) if blen > qlen else x


def _proper(x: int, h_octets: bytes, n: int, qlen: int, hash_ctor: Callable) -> int:
    holen = hash_ctor().digest_size
    rolen = (qlen + 7) // 8
    v = b"\x01" * holen
    k = b"\x00" * holen
    k = hmac.new(k, v + b"\x00" + x.to_bytes(rolen, "big") + h_octets, hash_ctor).digest()
    v = hmac.new(k, v, hash_ctor).digest()
    k = hmac.new(k, v + b"\x01" + x.to_bytes(rolen, "big") + h_octets, hash_ctor).digest()
    v = hmac.new(k, v, hash_ctor).digest()
    while True:
        t = b""
        while len(t) < rolen:
            v = hmac.new(k, v, hash_ctor).digest()
            t += v
        secret = _bits2int(t, qlen)
        if 1 <= secret < n:
            return secret
        k = hmac.new(k, v + b"\x00", hash_ctor).digest()
        v = hmac.new(k, v, hash_ctor).digest()


def candidates(d_blob: bytes, h_blob: bytes, curve: str) -> list[Candidate]:
    if curve not in CURVE_ORDER:
        raise ValueError(f"unknown curve {curve!r}: not in the frozen curve maps")
    if curve in _RFC6979_NOT_APPLICABLE:
        return []
    hash_ctor = _RFC6979_HASH.get(curve)
    if hash_ctor is None:
        raise ValueError(
            f"no RFC 6979 hash mapped for {curve!r}: add it to _RFC6979_HASH "
            f"or _RFC6979_NOT_APPLICABLE",
        )
    field_bytes = CURVE_FIELD_BYTES[curve]
    for name, blob in (("d", d_blob), ("h", h_blob)):
        if len(blob) != field_bytes:
            raise ValueError(
                f"{name} blob length {len(blob)} != field_bytes {field_bytes} "
                f"for {curve!r}: violates the fixed-width big-int contract",
            )
    n = CURVE_ORDER[curve]
    qlen = n.bit_length()
    x = int.from_bytes(d_blob, "big")

    rolen = (qlen + 7) // 8
    h_octets = (int.from_bytes(h_blob, "big") % n).to_bytes(rolen, "big")

    raw: list[tuple[str, int]] = [
        ("rfc6979:proper", _proper(x, h_octets, n, qlen, hash_ctor)),
        ("rfc6979:H(d|h)", int.from_bytes(hash_ctor(d_blob + h_blob).digest(), "big") % n),
        ("rfc6979:H(h|d)", int.from_bytes(hash_ctor(h_blob + d_blob).digest(), "big") % n),
        (
            "rfc6979:single-round-hmac-over-h",
            int.from_bytes(hmac.new(d_blob, h_blob, hash_ctor).digest(), "big") % n,
        ),
    ]
    return [Candidate(target=name, nonce=value) for name, value in raw if 1 <= value < n]
