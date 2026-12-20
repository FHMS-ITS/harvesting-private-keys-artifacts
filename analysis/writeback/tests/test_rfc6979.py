import hashlib
import hmac

import pytest

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.correlations import rfc6979

_CURVE = "secp256k1"
_N = CURVE_ORDER[_CURVE]


def _d_h():
    d = (0x1234567890ABCDEF).to_bytes(32, "big")
    h = (0xFEDCBA9876543210).to_bytes(32, "big")
    return d, h


def test_expected_variant_set():
    d, h = _d_h()
    names = {c.target for c in rfc6979.candidates(d, h, _CURVE)}
    assert names == {
        "rfc6979:proper",
        "rfc6979:H(d|h)",
        "rfc6979:H(h|d)",
        "rfc6979:single-round-hmac-over-h",
    }


def test_genuine_rfc6979_proper_is_emitted():
    d, h = _d_h()
    names = {c.target for c in rfc6979.candidates(d, h, _CURVE)}
    assert "rfc6979:proper" in names
    assert "rfc6979:proper-over-h" not in names


def test_candidate_nonces_are_in_n_space():
    d, h = _d_h()
    for c in rfc6979.candidates(d, h, _CURVE):
        assert 1 <= c.nonce < _N, f"{c.target} produced out-of-range nonce {c.nonce}"


def test_broken_variants_differ_from_proper():
    d, h = _d_h()
    by_name = {c.target: c.nonce for c in rfc6979.candidates(d, h, _CURVE)}
    proper = by_name["rfc6979:proper"]
    for broken in ("rfc6979:H(d|h)", "rfc6979:H(h|d)", "rfc6979:single-round-hmac-over-h"):
        assert by_name[broken] != proper, f"{broken} collapsed onto proper"


def test_proper_reproduces_published_rfc6979_vectors():
    cases = [
        (
            "secp256r1",
            hashlib.sha256,
            0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721,
            {
                b"sample": 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
                b"test": 0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
            },
        ),
        (
            "secp384r1",
            hashlib.sha384,
            int(
                "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba"
                "9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
                16,
            ),
            {
                b"sample": int(
                    "94ed910d1a099dad3254e9242ae85abde4ba15168eaf0ca8"
                    "7a555fd56d10fbca2907e3e83ba95368623b8c4686915cf9",
                    16,
                ),
                b"test": int(
                    "015ee46a5bf88773ed9123a5ab0807962d193719503c527b"
                    "031b4c2d225092ada71f4a459bc0da98adb95837db8312ea",
                    16,
                ),
            },
        ),
        (
            "secp521r1",
            hashlib.sha512,
            int(
                "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75ca"
                "a896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b83538",
                16,
            ),
            {
                b"sample": int(
                    "01dae2ea071f8110dc26882d4d5eae0621a3256fc8847fb9022e2b7d28e6f10198"
                    "b1574fdd03a9053c08a1854a168aa5a57470ec97dd5ce090124ef52a2f7ecbffd3",
                    16,
                ),
                b"test": int(
                    "016200813020ec986863bedfc1b121f605c1215645018aea1a7b215a564de9eb1b"
                    "38a67aa1128b80ce391c4fb71187654aaa3431027bfc7f395766ca988c964dc56d",
                    16,
                ),
            },
        ),
    ]
    for curve, hash_fn, x, vectors in cases:
        field_bytes = CURVE_FIELD_BYTES[curve]
        d_blob = x.to_bytes(field_bytes, "big")
        for message, k_rfc in vectors.items():
            h = int.from_bytes(hash_fn(message).digest(), "big")
            h_blob = h.to_bytes(field_bytes, "big")
            proper = next(
                c for c in rfc6979.candidates(d_blob, h_blob, curve) if c.target == "rfc6979:proper"
            )
            assert proper.nonce == k_rfc, f"{curve} {message!r}: {proper.nonce:#x} != {k_rfc:#x}"


def test_no_candidates_for_rfc6979_not_applicable_curves():
    for curve in (
        "edwards25519",
        "edwards448",
        "brainpoolP256r1",
        "brainpoolP384r1",
        "brainpoolP512r1",
    ):
        blob = b"\x01" * CURVE_FIELD_BYTES[curve]
        assert rfc6979.candidates(blob, blob, curve) == []


def test_unmapped_non_excluded_curve_fails_loud(monkeypatch):
    patched = dict(rfc6979._RFC6979_HASH)
    del patched[_CURVE]
    monkeypatch.setattr(rfc6979, "_RFC6979_HASH", patched)
    d, h = _d_h()
    with pytest.raises(ValueError, match="no RFC 6979 hash mapped"):
        rfc6979.candidates(d, h, _CURVE)


def test_proper_matches_reference_rfc6979():
    d, h = _d_h()
    qlen = _N.bit_length()
    holen = hashlib.sha256().digest_size
    rolen = (qlen + 7) // 8

    def bits2int(b: bytes) -> int:
        x = int.from_bytes(b, "big")
        blen = len(b) * 8
        return x >> (blen - qlen) if blen > qlen else x

    def int2octets(x: int) -> bytes:
        return x.to_bytes(rolen, "big")

    def bits2octets(b: bytes) -> bytes:
        z1 = bits2int(b)
        z2 = z1 % _N
        return int2octets(z2)

    x = int.from_bytes(d, "big")
    h_octets = bits2octets(h)
    v = b"\x01" * holen
    k = b"\x00" * holen
    k = hmac.new(k, v + b"\x00" + int2octets(x) + h_octets, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + int2octets(x) + h_octets, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        t = b""
        while len(t) < rolen:
            v = hmac.new(k, v, hashlib.sha256).digest()
            t += v
        secret = bits2int(t)
        if 1 <= secret < _N:
            break
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()

    proper = next(c for c in rfc6979.candidates(d, h, _CURVE) if c.target == "rfc6979:proper")
    assert proper.nonce == secret
