import pytest

from analysis import nspace as bigint
from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER


def test_blob_to_int_big_endian():
    assert bigint.blob_to_int(b"\x01\x00") == 256
    assert bigint.blob_to_int(b"\x00\x00\x00\x05") == 5
    assert bigint.blob_to_int(b"\xff") == 255
    assert bigint.blob_to_int(b"\x00" * 32) == 0


def test_top_bits_extracts_leading_bits():
    blob = b"\xab" + b"\x00" * 31
    assert bigint.top_bits(blob, field_bytes=32, length=8) == 0xAB
    assert bigint.top_bits(blob, field_bytes=32, length=4) == 0xA
    assert bigint.top_bits(blob, field_bytes=32, length=12) == 0xAB0


def test_top_bits_raises_on_width_mismatch():
    trimmed = b"\xab" + b"\x00" * 30
    with pytest.raises(ValueError, match="field_bytes"):
        bigint.top_bits(trimmed, field_bytes=32, length=8)


def test_bottom_bits_extracts_trailing_bits():
    blob = b"\x00" * 31 + b"\xcd"
    assert bigint.bottom_bits(blob, field_bytes=32, length=8) == 0xCD
    assert bigint.bottom_bits(blob, field_bytes=32, length=4) == 0xD
    assert bigint.bottom_bits(blob, field_bytes=32, length=12) == 0x0CD


def test_bottom_bits_raises_on_width_mismatch():
    trimmed = b"\x00" * 30 + b"\xcd"
    with pytest.raises(ValueError, match="field_bytes"):
        bigint.bottom_bits(trimmed, field_bytes=32, length=8)


_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_TWO_256 = 1 << 256


def test_igo_constant_zero_multiplier():
    assert bigint.igo_constant("secp256k1", 0) == 0


def test_igo_constant_one_multiplier():
    expected = _TWO_256 - _SECP256K1_N
    assert bigint.igo_constant("secp256k1", 1) == _TWO_256 % _SECP256K1_N
    assert bigint.igo_constant("secp256k1", 1) == expected


def test_igo_constant_two_multiplier():
    assert bigint.igo_constant("secp256k1", 2) == (2 * _TWO_256) % _SECP256K1_N


def test_igo_constant_raises_on_non_secp256k1():
    with pytest.raises(ValueError, match="2\\^256 < n"):
        bigint.igo_constant("secp521r1", 1)


def test_nonce_bits_nspace_secp256k1_width_is_256():
    blob = b"\xab" + b"\x00" * 31
    bits = bigint.nonce_bits_nspace(blob, "secp256k1")
    assert len(bits) == 256
    assert bits[:8] == "10101011"
    assert bits[8:] == "0" * 248


def test_nonce_bits_nspace_left_pads_to_bitlen_n():
    blob = b"\x00" * 31 + b"\x05"
    bits = bigint.nonce_bits_nspace(blob, "secp256k1")
    assert len(bits) == 256
    assert bits == "0" * 253 + "101"


def test_nonce_bits_nspace_secp521r1_width_is_521_not_528():
    field_bytes = 66
    blob = b"\x00" * field_bytes
    bits = bigint.nonce_bits_nspace(blob, "secp521r1")
    assert len(bits) == 521


def test_nonce_bits_nspace_raises_on_width_mismatch():
    trimmed = b"\xab" + b"\x00" * 30
    with pytest.raises(ValueError, match="field_bytes"):
        bigint.nonce_bits_nspace(trimmed, "secp256k1")


def test_nonce_bits_nspace_raises_on_value_at_or_above_n():
    n = _SECP256K1_N
    blob = n.to_bytes(32, "big")
    with pytest.raises(ValueError, match=r"n-space|< n"):
        bigint.nonce_bits_nspace(blob, "secp256k1")


def test_top_bits_nspace_secp256k1_matches_field_width():
    blob = b"\xab" + b"\x00" * 31
    assert bigint.top_bits_nspace(blob, "secp256k1", length=8) == 0xAB
    assert bigint.top_bits_nspace(blob, "secp256k1", length=4) == 0xA
    assert bigint.top_bits_nspace(blob, "secp256k1", length=12) == 0xAB0


def test_top_bits_nspace_secp521r1_uses_order_width_not_field_pad():
    curve = "secp521r1"
    bitlen_n = CURVE_ORDER[curve].bit_length()
    field_bytes = CURVE_FIELD_BYTES[curve]
    length = 10
    pattern = 0b1010101010
    value = pattern << (bitlen_n - length)
    assert value < CURVE_ORDER[curve], "planted value must be a valid n-space scalar"
    blob = value.to_bytes(field_bytes, "big")
    assert bigint.top_bits_nspace(blob, curve, length=length) == pattern
    assert bitlen_n != field_bytes * 8, "secp521r1 must exercise the n-space seam"


def test_top_bits_nspace_raises_on_width_mismatch():
    trimmed = b"\xab" + b"\x00" * 30
    with pytest.raises(ValueError, match="field_bytes"):
        bigint.top_bits_nspace(trimmed, "secp256k1", length=8)


def test_top_bits_nspace_raises_on_unknown_curve():
    blob = b"\x00" * 32
    with pytest.raises(ValueError, match="unknown curve"):
        bigint.top_bits_nspace(blob, "not-a-curve", length=8)
