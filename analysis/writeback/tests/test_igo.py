import hashlib

import pytest

from analysis.bundle import curves as schema
from analysis.correlations import igo
from analysis.nspace import igo_constant, nonce_value_nspace
from analysis.writeback.correlation import signature_leads

_CURVE = schema.SECP256K1
_FIELD_BYTES = schema.CURVE_FIELD_BYTES[schema.SECP256K1]


def _scalar_blob(value: int) -> bytes:
    return value.to_bytes(_FIELD_BYTES, "big")


def _igo_leads(k: int, floor_bits: int = 16) -> list:
    leads = signature_leads(
        r=_scalar_blob(0x1234),
        msg_hash=_scalar_blob(0x5678),
        nonce_by_orientation={False: nonce_value_nspace(_scalar_blob(k), _CURVE)},
        targets=list(igo.targets(_CURVE)),
        floor_bits=floor_bits,
    )
    return [lead for lead in leads if lead.target == "igo"]


def _igo_nonce(m: int, *, high: int | None = None) -> int:
    if high is None:
        high = int.from_bytes(hashlib.sha256(b"igo-test-high").digest()[:14], "big")
    return (high << igo.IGO_TAIL_BITS) | igo_constant(_CURVE, m)


def test_igo_nonce_yields_one_igo_lead_at_the_tail_width():
    igo_leads = _igo_leads(_igo_nonce(1))
    assert len(igo_leads) == 1
    (lead,) = igo_leads
    assert lead.target_input is None
    assert lead.length_bits == igo.IGO_TAIL_BITS


def test_igo_lead_carries_the_matched_constant_value():
    m = 3
    (lead,) = _igo_leads(_igo_nonce(m))
    expected_value, expected_width = nonce_value_nspace(
        igo_constant(_CURVE, m).to_bytes(_FIELD_BYTES, "big"), _CURVE
    )
    assert lead.target_value == expected_value
    assert lead.target_width_bits == expected_width


def test_random_nonce_yields_no_igo_lead():
    k = int.from_bytes(hashlib.sha256(b"not-an-igo-nonce").digest(), "big") % (1 << 250)
    assert _igo_leads(k, floor_bits=16) == []


def test_zero_prefix_nonce_yields_no_igo_lead():
    k = int.from_bytes(hashlib.sha256(b"small").digest()[:8], "big")
    assert _igo_leads(k, floor_bits=16) == []


def test_igo_value_in_the_middle_yields_no_igo_lead():
    low = int.from_bytes(hashlib.sha256(b"low").digest()[:12], "big") | 1
    k = (igo_constant(_CURVE, 1) << 100) | low
    assert k < schema.CURVE_ORDER[_CURVE]
    assert _igo_leads(k, floor_bits=16) == []


def test_no_zero_margin_above_value_yields_no_igo_lead():
    v = igo_constant(_CURVE, 1)
    b = v.bit_length()
    assert b < igo.IGO_TAIL_BITS
    assert _igo_leads((1 << b) | v, floor_bits=16) == []
    assert len(_igo_leads(_igo_nonce(1, high=1))) == 1


def test_targets_are_secp256k1_only_and_fixed_tail_width():
    assert igo.targets(schema.EDWARDS25519) == ()
    assert igo.targets(schema.SECP256R1) == ()
    ts = igo.targets(_CURVE)
    assert ts, "secp256k1 must have igo targets"
    assert {t.name for t in ts} == {"igo"}
    assert all(t.input_name is None for t in ts)
    for m, t in enumerate(ts, start=igo._M_MIN):
        assert t.tail_value is not None
        assert t.tail_width_bits == igo.IGO_TAIL_BITS
        assert t.tail_value == igo_constant(_CURVE, m).to_bytes(igo.IGO_TAIL_BITS // 8, "big")


def test_targets_fail_loud_when_a_value_exceeds_the_tail_width(monkeypatch):
    monkeypatch.setattr(igo, "IGO_TAIL_BITS", 100)
    igo.targets.cache_clear()
    with pytest.raises(ValueError, match="exceeds"):
        igo.targets(_CURVE)
    igo.targets.cache_clear()
