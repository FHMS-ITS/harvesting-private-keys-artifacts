import hashlib

from analysis.bundle import curves as schema
from analysis.correlations import bip340, hashes, targets
from analysis.nspace import nonce_value_nspace
from analysis.writeback.tests import _crypto

_CURVE = "secp256k1"
_FIELD_BYTES = schema.CURVE_FIELD_BYTES[schema.SECP256K1]


def _scalar_blob(value: int) -> bytes:
    return value.to_bytes(_FIELD_BYTES, "big")


def _real_key(seed: int) -> tuple[bytes, bytes, int]:
    rng = _crypto.seeded_rng(seed)
    d_int = _crypto.gen_privkey(rng)
    return _crypto.pubkey_sec1(d_int), _scalar_blob(d_int), d_int


def _real_sig(d_int: int, seed: int) -> tuple[bytes, bytes, bytes]:
    rng = _crypto.seeded_rng(seed)
    msg_hash = rng.randrange(1, schema.CURVE_ORDER[schema.SECP256K1])
    k = _crypto.gen_privkey(rng)
    r, s = _crypto.sign_with_nonce(d_int, msg_hash, k)
    return _scalar_blob(msg_hash), _scalar_blob(r), _scalar_blob(s)


def test_per_key_targets_hash_pubkey_and_d():
    pubkey, d, _ = _real_key(seed=0xA0)
    ts = targets.per_key_targets(pubkey=pubkey, d=d)
    by_label = {(t.name, t.input_name): t for t in ts}
    assert ("sha256", "pubkey") in by_label
    assert ("sha256", "d") in by_label
    digest = hashlib.sha256(pubkey).digest()
    assert by_label["sha256", "pubkey"].value == digest
    assert by_label["sha256", "pubkey"].width_bits == len(digest) * 8


def test_per_key_targets_cross_field_pubkey_and_d():
    pubkey, d, _ = _real_key(seed=0xA1)
    ts = targets.per_key_targets(pubkey=pubkey, d=d)
    by_label = {(t.name, t.input_name): t for t in ts}
    assert ("cross-field", "pubkey") in by_label
    assert ("cross-field", "d") in by_label
    assert by_label["cross-field", "pubkey"].value == pubkey
    assert by_label["cross-field", "pubkey"].width_bits == len(pubkey) * 8


def test_per_key_targets_do_not_include_per_sig_inputs():
    pubkey, d, _ = _real_key(seed=0xA2)
    ts = targets.per_key_targets(pubkey=pubkey, d=d)
    inputs = {t.input_name for t in ts}
    assert inputs <= {"pubkey", "d"}


def test_per_sig_targets_hash_msg_hash_r_s():
    pubkey, d, d_int = _real_key(seed=0xA3)
    msg_hash, r, s = _real_sig(d_int, seed=0xB3)
    ts = targets.per_sig_targets(msg_hash=msg_hash, r=r, s=s, d=d, pubkey=pubkey, curve=_CURVE)
    labels = {(t.name, t.input_name) for t in ts}
    assert ("sha256", "msg_hash") in labels
    assert ("sha256", "r") in labels
    assert ("sha256", "s") in labels


def test_per_sig_targets_cross_field_msg_hash():
    pubkey, d, d_int = _real_key(seed=0xA4)
    msg_hash, r, s = _real_sig(d_int, seed=0xB4)
    ts = targets.per_sig_targets(msg_hash=msg_hash, r=r, s=s, d=d, pubkey=pubkey, curve=_CURVE)
    by_label = {(t.name, t.input_name): t for t in ts}
    assert ("cross-field", "msg_hash") in by_label
    assert by_label["cross-field", "msg_hash"].value == msg_hash
    assert by_label["cross-field", "msg_hash"].width_bits == len(msg_hash) * 8


def test_per_sig_targets_include_rfc6979_with_null_input():
    pubkey, d, d_int = _real_key(seed=0xA5)
    msg_hash, r, s = _real_sig(d_int, seed=0xB5)
    ts = targets.per_sig_targets(msg_hash=msg_hash, r=r, s=s, d=d, pubkey=pubkey, curve=_CURVE)
    rfc = [t for t in ts if t.name.startswith("rfc6979:")]
    assert rfc, "expected rfc6979 targets in the per-sig set"
    expected = {
        "rfc6979:proper",
        "rfc6979:H(d|h)",
        "rfc6979:H(h|d)",
        "rfc6979:single-round-hmac-over-h",
    }
    assert {t.name for t in rfc} == expected
    for t in rfc:
        assert t.input_name is None


def test_per_sig_targets_include_bip340_variants():
    pubkey, d, d_int = _real_key(seed=0xA7)
    msg_hash, r, s = _real_sig(d_int, seed=0xB7)
    ts = targets.per_sig_targets(msg_hash=msg_hash, r=r, s=s, d=d, pubkey=pubkey, curve=_CURVE)
    bip = {(t.name, t.input_name): t for t in ts if t.name.startswith("bip340:")}
    assert set(bip) == {
        ("bip340:proper", "aux=0"),
        ("bip340:proper", "aux=1"),
        ("bip340:no-aux", None),
        ("bip340:untagged", None),
    }
    for cand in bip340.candidates(d, pubkey, msg_hash, _CURVE):
        value, width = nonce_value_nspace(cand.nonce.to_bytes(_FIELD_BYTES, "big"), _CURVE)
        target = bip[cand.target, cand.input_name]
        assert target.value == value
        assert target.width_bits == width


def test_per_sig_full_hash_menu_covered():
    pubkey, d, d_int = _real_key(seed=0xA6)
    msg_hash, r, s = _real_sig(d_int, seed=0xB6)
    ts = targets.per_sig_targets(msg_hash=msg_hash, r=r, s=s, d=d, pubkey=pubkey, curve=_CURVE)
    for algo in hashes.MENU:
        for inp in ("msg_hash", "r", "s"):
            assert (algo, inp) in {(t.name, t.input_name) for t in ts}
