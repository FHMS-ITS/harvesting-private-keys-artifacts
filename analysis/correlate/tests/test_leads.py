from __future__ import annotations

import hashlib

from analysis.analyze import pg
from analysis.bundle.curves import CURVE_ORDER
from analysis.correlate.build import _scope_leads
from analysis.correlations.igo import IGO_TAIL_BITS
from analysis.nspace import igo_constant, nonce_bits_nspace
from analysis.seed import catalog, signing

_FLOOR_BITS = 16


def _scope_and_rows(
    name: str,
) -> tuple[pg.ScopeMeta, list[tuple[bytes, bytes, bytes, str, dict | None]]]:
    scenario = next(s for s in catalog.CATALOG if s.name == name)
    primary, _partner = catalog.sign_scenario(scenario)
    scope = pg.ScopeMeta(
        pubkey=primary[0].pubkey,
        source="seed",
        key_id=1,
        curve=scenario.curve,
        algo=scenario.algo,
        recovered_private_key=primary[0].recovered_key,
        signature_count=len(primary),
        classes=(),
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
    )
    rows = [(s.r, s.s, s.msg_hash, "seed", None) for s in primary]
    return scope, rows


def test_k_equal_d_yields_a_strong_cross_field_lead_with_a_tagged_winner() -> None:
    scope, rows = _scope_and_rows("k-equal-d/secp256k1/ecdsa/raw")
    per_sig_leads = _scope_leads(scope, rows, _FLOOR_BITS)

    all_leads = [lead for sig_leads in per_sig_leads for lead in sig_leads]
    assert all_leads, "k==d must produce at least one correlation lead"
    winners = [lead for lead in all_leads if lead.target_bits is not None]
    assert len(winners) == 1
    assert winners[0].length_bits == max(lead.length_bits for lead in all_leads)
    assert set(winners[0].target_bits) <= {"0", "1"}
    assert any(lead.target == "cross-field" and lead.target_input == "d" for lead in all_leads)


def _igo_scope_and_rows() -> tuple[
    pg.ScopeMeta, list[tuple[bytes, bytes, bytes, str, dict | None]]
]:
    curve, algo = "secp256k1", signing.ECDSA
    n = CURVE_ORDER[curve]
    const = igo_constant(curve, 1)
    d = (int.from_bytes(hashlib.sha256(b"igo-corr:d").digest(), "big") | (1 << 255)) % n
    high_cap = 1 << (n.bit_length() - IGO_TAIL_BITS - 2)
    signed = []
    for i in range(4):
        high = int.from_bytes(hashlib.sha256(f"igo-corr:hi{i}".encode()).digest(), "big") % high_cap
        k = (high << IGO_TAIL_BITS) | const
        signed.append(signing.sign(curve, algo, d, k, (i * 90001 + 11) % n or 1, normalized=False))
    scope = pg.ScopeMeta(
        pubkey=signed[0].pubkey,
        source="seed",
        key_id=1,
        curve=curve,
        algo=algo,
        recovered_private_key=signed[0].recovered_key,
        signature_count=len(signed),
        classes=(),
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
    )
    rows = [(s.r, s.s, s.msg_hash, "seed", None) for s in signed]
    return scope, rows


def test_igo_nonces_surface_a_tagged_igo_lead_through_the_build() -> None:
    scope, rows = _igo_scope_and_rows()
    per_sig_leads = _scope_leads(scope, rows, _FLOOR_BITS)

    all_leads = [lead for sig_leads in per_sig_leads for lead in sig_leads]
    assert any(lead.target == "igo" for lead in all_leads), (
        "an igo scope must surface an igo correlation lead through the build"
    )
    winners = [lead for lead in all_leads if lead.target_bits is not None]
    assert len(winners) == 1
    winner = winners[0]
    assert winner.target == "igo"
    assert winner.target_bits == nonce_bits_nspace(
        igo_constant("secp256k1", 1).to_bytes(32, "big"), "secp256k1"
    )


def test_ordinals_are_dense_and_index_aligned() -> None:
    scope, rows = _scope_and_rows("zero-prefix/secp256k1/ecdsa/raw")
    assert len(rows) == 4
    per_sig_leads = _scope_leads(scope, rows, _FLOOR_BITS)
    assert len(per_sig_leads) == 4
