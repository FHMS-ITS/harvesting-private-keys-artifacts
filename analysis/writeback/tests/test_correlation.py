from analysis.bundle.curves import CURVE_FIELD_BYTES, SECP256K1
from analysis.correlations import bip340, rfc6979
from analysis.correlations.targets import Target, per_sig_targets
from analysis.nspace import nonce_value_nspace
from analysis.writeback.correlation import signature_leads
from analysis.writeback.tests import _crypto

_R = b"\x11" * 32
_MH = b"\x22" * 32
_FB = CURVE_FIELD_BYTES[SECP256K1]


def _to_value(bits: str) -> tuple[bytes, int]:
    width = len(bits)
    nbytes = (width + 7) // 8
    return (int(bits, 2) << (nbytes * 8 - width)).to_bytes(nbytes, "big"), width


def _target(name: str, bits: str, input_name: str | None = "pubkey") -> Target:
    value, width = _to_value(bits)
    return Target(name=name, input_name=input_name, value=value, width_bits=width)


def test_constructed_bitrun_surfaces_lead():
    pattern = "101" * 8
    nonce_bits = pattern + "01010101" + "0" * 32
    target_bits = pattern + "10101010"
    leads = signature_leads(
        r=_R,
        msg_hash=_MH,
        nonce_by_orientation={False: _to_value(nonce_bits)},
        targets=[_target("cross-field", target_bits)],
        floor_bits=16,
    )
    assert len(leads) == 1
    lead = leads[0]
    assert lead.target == "cross-field"
    assert lead.target_input == "pubkey"
    assert lead.flipped is False
    assert lead.length_bits == 24
    assert lead.nonce_offset_bits == 0
    assert lead.target_offset_bits == 0


def test_subfloor_run_is_suppressed():
    leads = signature_leads(
        r=_R,
        msg_hash=_MH,
        nonce_by_orientation={False: _to_value("1010101010101010")},
        targets=[_target("cross-field", "0101010101010101")],
        floor_bits=16,
    )
    assert leads == []


def test_exact_floor_length_run_surfaces():
    pattern = "1" * 16
    nonce_bits = pattern + "0" * 16
    target_bits = pattern + "1" * 16
    leads = signature_leads(
        r=_R,
        msg_hash=_MH,
        nonce_by_orientation={False: _to_value(nonce_bits)},
        targets=[_target("cross-field", target_bits)],
        floor_bits=16,
    )
    assert len(leads) == 1
    assert leads[0].length_bits == 16


def test_both_orientations_are_matched_independently():
    pattern = "1" * 24
    match_bits = pattern + "00000000"
    no_match_bits = "0" * 32
    target_bits = pattern + "11111111"
    leads = signature_leads(
        r=_R,
        msg_hash=_MH,
        nonce_by_orientation={False: _to_value(no_match_bits), True: _to_value(match_bits)},
        targets=[_target("cross-field", target_bits)],
        floor_bits=16,
    )
    assert len(leads) == 1
    assert leads[0].flipped is True
    assert leads[0].length_bits == 24


def test_rfc6979_proper_lead_surfaces():
    d = (0x1234_5678_9ABC_DEF0 << 64) | 0x0FED_CBA9_8765_4321
    d_blob = d.to_bytes(_FB, "big")
    h_blob = (0xDEAD_BEEF_CAFE_1234).to_bytes(_FB, "big")

    cands = rfc6979.candidates(d_blob, h_blob, SECP256K1)
    names = {c.target for c in cands}
    assert "rfc6979:proper" in names
    assert "rfc6979:proper-over-h" not in names
    assert all(name.startswith("rfc6979:") for name in names)

    proper = next(c for c in cands if c.target == "rfc6979:proper")
    nonce = nonce_value_nspace(proper.nonce.to_bytes(_FB, "big"), SECP256K1)
    pubkey = _crypto.pubkey_sec1(d)
    targets = per_sig_targets(
        msg_hash=h_blob, r=_R, s=b"\x33" * 32, d=d_blob, pubkey=pubkey, curve=SECP256K1
    )
    leads = signature_leads(
        r=_R,
        msg_hash=_MH,
        nonce_by_orientation={False: nonce},
        targets=targets,
        floor_bits=16,
    )
    rfc_leads = [ld for ld in leads if ld.target.startswith("rfc6979:")]
    assert any(ld.target == "rfc6979:proper" for ld in rfc_leads)
    proper_lead = next(ld for ld in rfc_leads if ld.target == "rfc6979:proper")
    assert proper_lead.target_input is None
    assert proper_lead.length_bits == 256


def test_bip340_proper_lead_surfaces():
    d = (0x1234_5678_9ABC_DEF0 << 64) | 0x0FED_CBA9_8765_4321
    d_blob = d.to_bytes(_FB, "big")
    pubkey = _crypto.pubkey_sec1(d)
    m_blob = (0xDEAD_BEEF_CAFE_1234).to_bytes(_FB, "big")

    aux0 = next(
        c
        for c in bip340.candidates(d_blob, pubkey, m_blob, SECP256K1)
        if c.target == "bip340:proper" and c.input_name == "aux=0"
    )
    nonce = nonce_value_nspace(aux0.nonce.to_bytes(_FB, "big"), SECP256K1)
    targets = per_sig_targets(
        msg_hash=m_blob, r=_R, s=b"\x33" * 32, d=d_blob, pubkey=pubkey, curve=SECP256K1
    )
    leads = signature_leads(
        r=_R,
        msg_hash=_MH,
        nonce_by_orientation={False: nonce},
        targets=targets,
        floor_bits=16,
    )
    bip_leads = [ld for ld in leads if ld.target.startswith("bip340:")]
    proper_lead = next(
        ld for ld in bip_leads if ld.target == "bip340:proper" and ld.target_input == "aux=0"
    )
    assert proper_lead.length_bits == 256
