import pytest

from analysis.writeback import codes


def test_curve_name_maps_context_spellings():
    assert codes.curve_name(1) == "secp256k1"
    assert codes.curve_name(2) == "secp256r1"
    assert codes.curve_name(8) == "edwards25519"
    assert codes.curve_name(9) == "edwards448"


def test_curve_name_rejects_zero_and_out_of_range():
    for bad in (0, 10, -1):
        with pytest.raises(codes.SeedDecodeError):
            codes.curve_name(bad)
