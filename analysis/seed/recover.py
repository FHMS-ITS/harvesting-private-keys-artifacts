from __future__ import annotations

from analysis.bundle import curves as schema
from analysis.seed import signing


def _ints(sig: signing.SignedSig) -> tuple[int, int, int]:
    return (
        int.from_bytes(sig.r, "big"),
        int.from_bytes(sig.s, "big"),
        int.from_bytes(sig.msg_hash, "big"),
    )


def _order(curve: str, algo: int) -> int:
    return schema.CURVE_ORDER[curve]


def _challenge(curve: str, algo: int, sig: signing.SignedSig) -> int:
    return signing.linear_challenge(curve, algo, sig.r, sig.pubkey, sig.msg_hash)


def _solve_d_from_nonce(curve: str, algo: int, sig: signing.SignedSig, k: int) -> int:
    order = _order(curve, algo)
    r_i, s_i, h = _ints(sig)
    if algo == signing.ECDSA:
        return ((s_i * k - h) * pow(r_i, -1, order)) % order
    e = _challenge(curve, algo, sig)
    return ((s_i - k) * pow(e, -1, order)) % order


def _solve_k_from_key(curve: str, algo: int, sig: signing.SignedSig, d: int) -> int:
    order = _order(curve, algo)
    r_i, s_i, h = _ints(sig)
    if algo == signing.ECDSA:
        return ((h + r_i * d) * pow(s_i, -1, order)) % order
    e = _challenge(curve, algo, sig)
    return (s_i - e * d) % order


def from_known_nonce(curve: str, algo: int, sig: signing.SignedSig, k: int) -> int:
    return _solve_d_from_nonce(curve, algo, sig, k)


def from_dup_nonce(curve: str, algo: int, sig1: signing.SignedSig, sig2: signing.SignedSig) -> int:
    order = _order(curve, algo)
    r1, s1, h1 = _ints(sig1)
    _, s2, h2 = _ints(sig2)
    if algo == signing.ECDSA:
        k = ((h1 - h2) * pow(s1 - s2, -1, order)) % order
        return ((s1 * k - h1) * pow(r1, -1, order)) % order
    e1, e2 = _challenge(curve, algo, sig1), _challenge(curve, algo, sig2)
    return ((s1 - s2) * pow(e1 - e2, -1, order)) % order


def from_shared_nonce(
    curve: str,
    algo: int,
    partner: signing.SignedSig,
    partner_key: int,
    victim: signing.SignedSig,
) -> int:
    k = _solve_k_from_key(curve, algo, partner, partner_key)
    return _solve_d_from_nonce(curve, algo, victim, k)


def from_k_equals_d(curve: str, algo: int, sig: signing.SignedSig) -> int:
    order = _order(curve, algo)
    r_i, s_i, h = _ints(sig)
    if algo == signing.ECDSA:
        return (h * pow(s_i - r_i, -1, order)) % order
    e = _challenge(curve, algo, sig)
    return (s_i * pow(1 + e, -1, order)) % order
