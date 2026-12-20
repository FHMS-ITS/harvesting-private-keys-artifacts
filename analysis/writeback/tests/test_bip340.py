import hashlib

import coincurve
import pytest

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER, SECP256K1
from analysis.correlations import bip340

_N = CURVE_ORDER[SECP256K1]
_AUX0 = bytes(32)
_AUX1 = (1).to_bytes(32, "big")


def _compressed(secret_int: int) -> bytes:
    return coincurve.PrivateKey(secret_int.to_bytes(32, "big")).public_key.format(compressed=True)


def _point_x(k: int) -> int:
    return coincurve.PublicKey.from_valid_secret((k % _N).to_bytes(32, "big")).point()[0]


def _reference_sig_rx(secret_int: int, m: bytes, aux: bytes) -> int:
    sig = coincurve.PrivateKey(secret_int.to_bytes(32, "big")).sign_schnorr(m, aux_randomness=aux)
    return int.from_bytes(sig[:32], "big")


def _even_y_secret(secret_int: int) -> int:
    comp = _compressed(secret_int)
    return secret_int if comp[0] == 0x02 else _N - secret_int


def _odd_y_seckey() -> int:
    for s in range(1, 100):
        if _compressed(s)[0] == 0x03:
            return s
    raise AssertionError("no odd-Y secret found in [1, 100) — impossible on secp256k1")


def test_proper_reproduces_libsecp256k1_reference_vector0():
    secret, m = 3, bytes(32)
    comp = _compressed(secret)
    assert comp[0] == 0x02
    px = comp[1:]
    d_even = _even_y_secret(secret)
    rx = _reference_sig_rx(secret, m, _AUX0)

    cands = bip340.candidates(d_even.to_bytes(32, "big"), px, m, SECP256K1)
    aux0 = next(c for c in cands if c.target == "bip340:proper" and c.input_name == "aux=0")
    assert _point_x(aux0.nonce) == rx


@pytest.mark.parametrize("aux_name,aux", [("aux=0", _AUX0), ("aux=1", _AUX1)])
def test_proper_both_auxes_match_reference_x_only_path(aux_name, aux):
    secret = 3
    m = hashlib.sha256(b"taproot sighash").digest()
    px = _compressed(secret)[1:]
    d_even = _even_y_secret(secret)
    rx = _reference_sig_rx(secret, m, aux)

    cands = bip340.candidates(d_even.to_bytes(32, "big"), px, m, SECP256K1)
    cand = next(c for c in cands if c.target == "bip340:proper" and c.input_name == aux_name)
    assert _point_x(cand.nonce) == rx


@pytest.mark.parametrize("aux_name,aux", [("aux=0", _AUX0), ("aux=1", _AUX1)])
def test_proper_odd_y_33byte_branch_matches_reference(aux_name, aux):
    secret = _odd_y_seckey()
    comp = _compressed(secret)
    assert comp[0] == 0x03
    m = hashlib.sha256(b"odd-Y message").digest()
    rx = _reference_sig_rx(secret, m, aux)

    cands = bip340.candidates(secret.to_bytes(32, "big"), comp, m, SECP256K1)
    cand = next(c for c in cands if c.target == "bip340:proper" and c.input_name == aux_name)
    assert _point_x(cand.nonce) == rx


def test_x_only_and_compressed_paths_agree():
    secret = _odd_y_seckey()
    comp = _compressed(secret)
    m = hashlib.sha256(b"agree").digest()
    d_even = _even_y_secret(secret)

    x_only = bip340.candidates(d_even.to_bytes(32, "big"), comp[1:], m, SECP256K1)
    compressed = bip340.candidates(secret.to_bytes(32, "big"), comp, m, SECP256K1)
    assert {(c.target, c.input_name, c.nonce) for c in x_only} == {
        (c.target, c.input_name, c.nonce) for c in compressed
    }


def _ref_tagged_hash(tag: bytes, msg: bytes) -> bytes:
    t = hashlib.sha256(tag).digest()
    return hashlib.sha256(t + t + msg).digest()


def test_no_aux_and_untagged_match_from_scratch_reference():
    secret = 7
    m = hashlib.sha256(b"broken variants").digest()
    d_even = _even_y_secret(secret)
    px = _compressed(secret)[1:]
    d_eb = d_even.to_bytes(32, "big")

    exp_no_aux = int.from_bytes(_ref_tagged_hash(b"BIP0340/nonce", d_eb + px + m), "big") % _N
    exp_untagged = int.from_bytes(hashlib.sha256(d_eb + px + m).digest(), "big") % _N

    cands = {(c.target, c.input_name): c for c in bip340.candidates(d_eb, px, m, SECP256K1)}
    assert cands["bip340:no-aux", None].nonce == exp_no_aux
    assert cands["bip340:untagged", None].nonce == exp_untagged


def test_variant_set_and_inputs():
    secret = 11
    m = hashlib.sha256(b"set").digest()
    d_even = _even_y_secret(secret)
    px = _compressed(secret)[1:]
    cands = bip340.candidates(d_even.to_bytes(32, "big"), px, m, SECP256K1)
    assert {(c.target, c.input_name) for c in cands} == {
        ("bip340:proper", "aux=0"),
        ("bip340:proper", "aux=1"),
        ("bip340:no-aux", None),
        ("bip340:untagged", None),
    }
    proper = {c.input_name: c.nonce for c in cands if c.target == "bip340:proper"}
    assert proper["aux=0"] != proper["aux=1"]


def test_tagged_hash_returns_bytes():
    out = bip340._tagged_hash(b"BIP0340/nonce", b"hello")
    assert isinstance(out, bytes)
    assert out == _ref_tagged_hash(b"BIP0340/nonce", b"hello")


def test_candidates_are_in_n_space():
    secret = 13
    m = hashlib.sha256(b"range").digest()
    d_even = _even_y_secret(secret)
    px = _compressed(secret)[1:]
    for c in bip340.candidates(d_even.to_bytes(32, "big"), px, m, SECP256K1):
        assert 1 <= c.nonce < _N, f"{c.target}/{c.input_name} out of range: {c.nonce}"


def test_empty_off_secp256k1():
    for curve in ("edwards25519", "edwards448", "secp256r1", "secp384r1", "secp521r1"):
        fb = CURVE_FIELD_BYTES[curve]
        assert bip340.candidates(bytes(fb), bytes(32), bytes(fb), curve) == []


def test_unknown_curve_fails_loud():
    with pytest.raises(ValueError, match="unknown curve"):
        bip340.candidates(bytes(32), bytes(32), bytes(32), "not-a-curve")


@pytest.mark.parametrize(
    "d_blob,pubkey,msg_hash,match",
    [
        (bytes(31), bytes(32), bytes(32), "d blob length"),
        (bytes(32), bytes(32), bytes(31), "msg_hash blob length"),
        (bytes(32), bytes(31), bytes(32), "unexpected pubkey width"),
        (bytes(32), bytes(34), bytes(32), "unexpected pubkey width"),
    ],
)
def test_bad_widths_fail_loud(d_blob, pubkey, msg_hash, match):
    with pytest.raises(ValueError, match=match):
        bip340.candidates(d_blob, pubkey, msg_hash, SECP256K1)


def test_bad_sec1_prefix_fails_loud():
    bogus = bytes([0x04]) + bytes(32)
    with pytest.raises(ValueError, match="unexpected SEC1 prefix"):
        bip340.candidates(bytes(32), bogus, bytes(32), SECP256K1)


def test_degenerate_nonce_dropped_not_coerced(monkeypatch):
    monkeypatch.setattr(bip340, "_tagged_hash", lambda tag, msg: bytes(32))
    secret = 17
    m = hashlib.sha256(b"degenerate").digest()
    d_even = _even_y_secret(secret)
    px = _compressed(secret)[1:]
    cands = bip340.candidates(d_even.to_bytes(32, "big"), px, m, SECP256K1)
    names = {(c.target, c.input_name) for c in cands}
    assert ("bip340:proper", "aux=0") not in names
    assert ("bip340:proper", "aux=1") not in names
    assert ("bip340:no-aux", None) not in names
    assert ("bip340:untagged", None) in names
