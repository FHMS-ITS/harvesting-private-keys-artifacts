from __future__ import annotations

import random

import coincurve

from analysis.bundle import curves as schema

_N = schema.CURVE_ORDER[schema.SECP256K1]
_FIELD_BYTES = schema.CURVE_FIELD_BYTES[schema.SECP256K1]


def _require_secp256k1(curve: str) -> None:
    if curve != schema.SECP256K1:
        raise NotImplementedError(
            f"_crypto only signs on secp256k1 (coincurve is a libsecp256k1 "
            f"binding); a fixture needs {curve!r} — add a real implementation "
            f"for that curve here, do not hand-roll the value at the call site"
        )


def seeded_rng(seed: int) -> random.Random:
    return random.Random(seed)


def gen_privkey(rng: random.Random, curve: str = schema.SECP256K1) -> int:
    _require_secp256k1(curve)
    return rng.randrange(1, _N)


def _scalar_bytes(x: int) -> bytes:
    return (x % _N).to_bytes(_FIELD_BYTES, "big")


def pubkey_sec1(d: int, curve: str = schema.SECP256K1) -> bytes:
    _require_secp256k1(curve)
    return coincurve.PrivateKey.from_int(d).public_key.format(compressed=True)


def _point_x(scalar: int) -> int:
    return coincurve.PublicKey.from_valid_secret(_scalar_bytes(scalar)).point()[0]


def verify(pubkey: bytes, msg_hash: int, r: int, s: int, curve: str = schema.SECP256K1) -> bool:
    _require_secp256k1(curve)
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    w = pow(s, -1, _N)
    u1 = (msg_hash * w) % _N
    u2 = (r * w) % _N
    q = coincurve.PublicKey(pubkey)
    terms = []
    if u1 != 0:
        terms.append(coincurve.PublicKey.from_valid_secret(_scalar_bytes(u1)))
    if u2 != 0:
        terms.append(q.multiply(_scalar_bytes(u2)))
    if not terms:
        return False
    combined = terms[0] if len(terms) == 1 else coincurve.PublicKey.combine_keys(terms)
    return (combined.point()[0] % _N) == r


def sign_with_nonce(
    d: int, msg_hash: int, k: int, curve: str = schema.SECP256K1
) -> tuple[int, int]:
    _require_secp256k1(curve)
    if not (1 <= k < _N):
        raise ValueError(f"nonce k={k} not in [1, n)")
    if not (1 <= d < _N):
        raise ValueError(f"private key d={d} not in [1, n)")
    r = _point_x(k) % _N
    if r == 0:
        raise ValueError("degenerate nonce: r == 0 (choose a different k)")
    s = (pow(k, -1, _N) * (msg_hash + r * d)) % _N
    if s == 0:
        raise ValueError("degenerate nonce: s == 0 (choose a different k)")
    pub = pubkey_sec1(d, curve)
    if not verify(pub, msg_hash, r, s, curve):
        raise AssertionError("internal error: hand-rolled (r, s) failed independent verification")
    return r, s


def sign(
    d: int, msg_hash: int, rng: random.Random, curve: str = schema.SECP256K1
) -> tuple[int, int, int]:
    _require_secp256k1(curve)
    for _ in range(100):
        k = rng.randrange(1, _N)
        try:
            r, s = sign_with_nonce(d, msg_hash, k, curve)
        except ValueError:
            continue
        return r, s, k
    raise AssertionError("could not find a non-degenerate nonce in 100 draws")
