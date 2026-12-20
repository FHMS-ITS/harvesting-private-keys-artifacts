from __future__ import annotations

import hashlib

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.eval_viewer.data import _oriented_nonce_hex

_N = CURVE_ORDER["secp256k1"]
_WIDTH = CURVE_FIELD_BYTES["secp256k1"]
_BAND_OFFSET = 130
_BAND_SIZE = 74

_HIGH = int.from_bytes(hashlib.sha256(b"orientation:high").digest(), "big") % (1 << 51)
_LOW = int.from_bytes(hashlib.sha256(b"orientation:low").digest(), "big") % (_N % (1 << 128))
_ZERO_BAND = (_HIGH << 205) | (1 << 204) | (1 << 129) | _LOW
_NEGATED = _ZERO_BAND.to_bytes(_WIDTH, "big").hex()
_AS_IS = (_N - _ZERO_BAND).to_bytes(_WIDTH, "big").hex()


def test_synthetic_nonce_has_the_interior_zero_band() -> None:
    band_mask = ((1 << _BAND_SIZE) - 1) << _BAND_OFFSET
    assert 0 < _ZERO_BAND < _N
    assert _ZERO_BAND & band_mask == 0
    assert (_N - _ZERO_BAND) & band_mask == band_mask


def test_negated_orientation_shows_the_n_minus_k_form() -> None:
    assert _oriented_nonce_hex(bytes.fromhex(_AS_IS), "secp256k1", "negated") == _NEGATED


def test_as_is_orientation_shows_the_stored_nonce() -> None:
    assert _oriented_nonce_hex(bytes.fromhex(_AS_IS), "secp256k1", "as_is") == _AS_IS


def test_ambiguous_orientation_shows_the_stored_nonce() -> None:
    assert _oriented_nonce_hex(bytes.fromhex(_AS_IS), "secp256k1", "ambiguous") == _AS_IS


def test_negate_is_an_involution() -> None:
    once = _oriented_nonce_hex(bytes.fromhex(_AS_IS), "secp256k1", "negated")
    twice = _oriented_nonce_hex(bytes.fromhex(once), "secp256k1", "negated")
    assert twice == _AS_IS
