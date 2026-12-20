from __future__ import annotations

import hashlib

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER

ECDSA = 1
SCHNORR = 2
EDDSA = 3


def _bip340_challenge(rx: int, px: int, h: int, fw: int, n: int) -> int:
    tag = hashlib.sha256(b"BIP0340/challenge").digest()
    digest = hashlib.sha256(
        tag + tag + rx.to_bytes(fw, "big") + px.to_bytes(fw, "big") + h.to_bytes(fw, "big")
    ).digest()
    return int.from_bytes(digest, "big") % n


def recompute_nonce(
    curve: str,
    algo: int,
    recovered_key: bytes,
    pubkey: bytes,
    r: bytes,
    s: bytes,
    msg_hash: bytes,
) -> int:
    if algo == ECDSA:
        n = CURVE_ORDER[curve]
        r_i, s_i, h = (
            int.from_bytes(r, "big"),
            int.from_bytes(s, "big"),
            int.from_bytes(msg_hash, "big"),
        )
        d = int.from_bytes(recovered_key, "big")
        return ((h + r_i * d) * pow(s_i, -1, n)) % n
    if algo == SCHNORR:
        n = CURVE_ORDER[curve]
        fw = CURVE_FIELD_BYTES[curve]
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
        order = CURVE_ORDER[curve]
        s_i, e = int.from_bytes(s, "big"), int.from_bytes(msg_hash, "big")
        a = int.from_bytes(recovered_key, "big")
        return (s_i - e * a) % order
    raise ValueError(f"unknown algo {algo!r} (want ECDSA=1, SCHNORR=2, EDDSA=3)")
