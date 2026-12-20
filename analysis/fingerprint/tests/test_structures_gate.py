from __future__ import annotations

import sqlite3

from analysis.bundle.curves import SECP256K1
from analysis.fingerprint import csv_export, findings_details, rollup, rules
from analysis.fingerprint.evidence import KeyEvidence, assign_size_groups
from analysis.fingerprint.structures import (
    FULL_NONCE_TARGETS,
    SWITCH_TARGETS,
    StructureEvidence,
    load_structures,
)
from analysis.scatter.extract import BiasedKey, KeyHistory, ReconSig

_SOURCE = "bitcoin"
_N_BITS = 256


def _corr_conn(leads: list[tuple]) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute(
        "CREATE TABLE correlation_lead ("
        "pubkey BLOB NOT NULL, source TEXT NOT NULL, target TEXT NOT NULL, "
        "length_bits INTEGER NOT NULL, nonce_offset_bits INTEGER NOT NULL, "
        "target_offset_bits INTEGER NOT NULL)"
    )
    conn.executemany("INSERT INTO correlation_lead VALUES (?,?,?,?,?,?)", leads)
    return conn


def _dash_conn(scopes: list[tuple[bytes, str]]) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE key_scope (pubkey BLOB NOT NULL, curve TEXT NOT NULL, source TEXT)")
    conn.executemany(
        "INSERT INTO key_scope VALUES (?,?,?)", [(pk, curve, _SOURCE) for pk, curve in scopes]
    )
    return conn


def _lead(pubkey: bytes, target: str, length: int, noff: int = 0, toff: int = 0) -> tuple:
    return (pubkey, _SOURCE, target, length, noff, toff)


def _load(leads: list[tuple], scopes: list[tuple[bytes, str]]) -> dict[bytes, StructureEvidence]:
    dash = _dash_conn(scopes)
    corr = _corr_conn(leads)
    return load_structures(corr, _SOURCE, rollup.curve_by_pubkey(dash, _SOURCE))


def test_exact_full_width_switch_targets_fold_to_switched():
    pk_rfc, pk_bip = bytes([1]) + bytes(32), bytes([2]) + bytes(32)
    structs = _load(
        [_lead(pk_rfc, "rfc6979:proper", _N_BITS), _lead(pk_bip, "bip340:proper", _N_BITS)],
        [(pk_rfc, SECP256K1), (pk_bip, SECP256K1)],
    )
    assert (
        structs[pk_rfc].switched_deterministic
        and structs[pk_rfc].switched_target == "rfc6979:proper"
    )
    assert (
        structs[pk_bip].switched_deterministic
        and structs[pk_bip].switched_target == "bip340:proper"
    )
    assert structs[pk_rfc].tags == frozenset() and structs[pk_bip].tags == frozenset()


def test_subfullwidth_switch_target_is_not_a_switch():
    pk_rfc, pk_bip = bytes([3]) + bytes(32), bytes([4]) + bytes(32)
    structs = _load(
        [
            _lead(pk_rfc, "rfc6979:proper", 200),
            _lead(pk_bip, "bip340:proper", 32),
        ],
        [(pk_rfc, SECP256K1), (pk_bip, SECP256K1)],
    )
    assert structs == {}


def test_nonzero_offset_switch_target_is_not_a_switch():
    pk = bytes([5]) + bytes(32)
    assert _load([_lead(pk, "bip340:proper", _N_BITS, noff=8)], [(pk, SECP256K1)]) == {}
    assert _load([_lead(pk, "bip340:proper", _N_BITS, toff=8)], [(pk, SECP256K1)]) == {}


def test_deterministic_tiebreak_keeps_rfc6979():
    pk = bytes([6]) + bytes(32)
    for order in (
        [_lead(pk, "bip340:proper", _N_BITS), _lead(pk, "rfc6979:proper", _N_BITS)],
        [_lead(pk, "rfc6979:proper", _N_BITS), _lead(pk, "bip340:proper", _N_BITS)],
    ):
        structs = _load(order, [(pk, SECP256K1)])
        assert structs[pk].switched_target == "rfc6979:proper"


def test_exact_bip340_broken_variant_becomes_a_tag():
    pk = bytes([7]) + bytes(32)
    structs = _load(
        [_lead(pk, "bip340:no-aux", _N_BITS), _lead(pk, "bip340:untagged", _N_BITS)],
        [(pk, SECP256K1)],
    )
    assert structs[pk].tags == frozenset({"bip340:no-aux", "bip340:untagged"})
    assert not structs[pk].switched_deterministic


def test_partial_bip340_broken_variant_forms_no_tag():
    pk = bytes([8]) + bytes(32)
    structs = _load(
        [_lead(pk, "bip340:no-aux", 250), _lead(pk, "bip340:untagged", 128)],
        [(pk, SECP256K1)],
    )
    assert structs == {}


def test_free_floating_families_are_not_width_gated():
    pk = bytes([9]) + bytes(32)
    structs = _load(
        [_lead(pk, "cross-field", 40, noff=8), _lead(pk, "sha512", 64, toff=16)],
        [(pk, SECP256K1)],
    )
    assert structs[pk].tags == frozenset({"cross-field", "sha512"})
    assert "cross-field" not in FULL_NONCE_TARGETS


def test_broken_rfc6979_variants_are_dropped():
    pk = bytes([10]) + bytes(32)
    structs = _load(
        [_lead(pk, "rfc6979:H(d|h)", _N_BITS), _lead(pk, "rfc6979:single-round-hmac-over-h", 64)],
        [(pk, SECP256K1)],
    )
    assert structs == {}


def test_subfloor_lead_is_excluded():
    pk = bytes([11]) + bytes(32)
    assert _load([_lead(pk, "cross-field", 16)], [(pk, SECP256K1)]) == {}


def test_absent_pubkey_full_nonce_lead_is_skipped():
    pk_present, pk_absent = bytes([12]) + bytes(32), bytes([13]) + bytes(32)
    structs = _load(
        [
            _lead(pk_present, "bip340:proper", _N_BITS),
            _lead(pk_absent, "bip340:proper", _N_BITS),
        ],
        [(pk_present, SECP256K1)],
    )
    assert set(structs) == {pk_present}
    assert structs[pk_present].switched_target == "bip340:proper"


def test_per_curve_full_width():
    pk = bytes([14]) + bytes(32)
    assert _load([_lead(pk, "rfc6979:proper", 256)], [(pk, "secp384r1")]) == {}
    assert _load([_lead(pk, "rfc6979:proper", 384)], [(pk, "secp384r1")])[pk].switched_deterministic


def _evidence(
    pk: bytes,
    struct: StructureEvidence,
    *,
    algo: int,
    bias_class: str,
    position: str,
    bias_size: int,
) -> KeyEvidence:
    return KeyEvidence(
        pubkey=pk,
        source=_SOURCE,
        algo=algo,
        curve=SECP256K1,
        bias_class=bias_class,
        position=position,
        bias_size=bias_size,
        biased_sigs=2,
        unbiased_sigs=0,
        first_height=100,
        last_height=200,
        structures=struct.tags,
        switched_deterministic=struct.switched_deterministic,
        switched_target=struct.switched_target,
        catalog_hits=frozenset(),
        funds_usd=None,
    )


def test_zero_suffix_key_not_regrouped_by_partial_bip340():
    pk = bytes([20]) + bytes(32)
    struct = _load([_lead(pk, "bip340:no-aux", 250)], [(pk, SECP256K1)])
    ev = _evidence(
        pk,
        struct.get(pk, StructureEvidence(frozenset(), False)),
        algo=2,
        bias_class="zero-suffix",
        position="suffix",
        bias_size=6,
    )
    (ev,) = assign_size_groups([ev])
    assert rules.primary_group(ev) == ev.size_group
    assert "bip340" not in rules.primary_group(ev)


def test_exact_bip340_no_aux_opens_its_group():
    pk = bytes([21]) + bytes(32)
    struct = _load([_lead(pk, "bip340:no-aux", _N_BITS)], [(pk, SECP256K1)])
    ev = _evidence(pk, struct[pk], algo=2, bias_class="zero-suffix", position="suffix", bias_size=6)
    (ev,) = assign_size_groups([ev])
    assert rules.primary_group(ev) == rules.GENERATIVE_STRUCTURES["bip340:no-aux"]


def _history(pk: bytes, *, algo: int, bias_class: str, position: str, bias_size: int) -> KeyHistory:
    key = BiasedKey(
        scope_id=0,
        pubkey=pk,
        curve=SECP256K1,
        algo=algo,
        private_key=bytes(32),
        bias_class=bias_class,
        position=position,
        bias_size=bias_size,
        ref_run=None,
    )
    sigs = (
        ReconSig(nonce=1, biased=True, block_time=1_600_000_000, block_height=100),
        ReconSig(nonce=2, biased=True, block_time=1_600_000_100, block_height=200),
    )
    return KeyHistory(key=key, key_id=int.from_bytes(pk[:4], "big"), sigs=sigs)


def _group_facts_by_label(facts, label: str):
    return next(f for f in facts if f.label == label)


def test_bip340_switch_label_count_and_rollup_agree():
    pk_sw, pk_partial = bytes([30]) + bytes(32), bytes([31]) + bytes(32)
    leads = [
        _lead(pk_sw, "bip340:proper", _N_BITS),
        _lead(pk_partial, "rfc6979:proper", 200),
    ]
    scopes = [(pk_sw, SECP256K1), (pk_partial, SECP256K1)]
    structs = _load(leads, scopes)

    histories = [
        _history(pk_sw, algo=2, bias_class="zero-prefix", position="prefix", bias_size=4),
        _history(pk_partial, algo=2, bias_class="zero-prefix", position="prefix", bias_size=4),
    ]
    dash = _dash_conn(scopes)
    evidences = rollup.build_evidence(
        dash, None, None, _SOURCE, histories=histories, structs=structs
    )
    facts = rollup.rollup(evidences)
    details = findings_details.build_group_details(
        _SOURCE, evidences=evidences, histories=histories, struct_map=structs
    )

    group = _group_facts_by_label(facts, "zero-prefix 4b")
    assert group.key_count == 2
    rollup_switched = group.switched_to_deterministic
    assert rollup_switched == 1

    detail = next(d for d in details if d.label == "zero-prefix 4b")
    md = findings_details.render_markdown(detail)
    details_switched = sum(any(t in SWITCH_TARGETS for t in k.structures) for k in detail.keys)
    assert details_switched == rollup_switched == 1
    assert "**Switched to deterministic:** 1/2" in md
    assert "bip340:proper" in md
    assert "rfc6979:proper" not in md


def test_ecdsa_secp256k1_key_folds_via_bip340_not_algo_gated():
    pk = bytes([40]) + bytes(32)
    structs = _load([_lead(pk, "bip340:proper", _N_BITS)], [(pk, SECP256K1)])
    histories = [_history(pk, algo=1, bias_class="zero-prefix", position="prefix", bias_size=4)]
    dash = _dash_conn([(pk, SECP256K1)])
    evidences = rollup.build_evidence(
        dash, None, None, _SOURCE, histories=histories, structs=structs
    )
    facts = rollup.rollup(evidences)
    assert facts[0].algo == 1
    assert facts[0].switched_to_deterministic == 1
    assert evidences[0].switched_target == "bip340:proper"


def test_csv_correlations_labels_real_switch_target():
    pk = bytes([50]) + bytes(32)
    ev = _evidence(
        pk,
        StructureEvidence(frozenset(), True, "bip340:proper"),
        algo=2,
        bias_class="zero-prefix",
        position="prefix",
        bias_size=4,
    )
    assert csv_export._correlations(ev) == "bip340:proper"
    ev_rfc = _evidence(
        pk,
        StructureEvidence(frozenset({"cross-field"}), True, "rfc6979:proper"),
        algo=1,
        bias_class="zero-prefix",
        position="prefix",
        bias_size=4,
    )
    assert csv_export._correlations(ev_rfc) == "cross-field rfc6979:proper"


def test_generative_bip340_excluded_from_hash_derived():
    pk = bytes([60]) + bytes(32)
    structs = _load(
        [_lead(pk, "bip340:no-aux", _N_BITS), _lead(pk, "sha512", 64)], [(pk, SECP256K1)]
    )
    histories = [_history(pk, algo=2, bias_class="zero-prefix", position="prefix", bias_size=4)]
    dash = _dash_conn([(pk, SECP256K1)])
    evidences = rollup.build_evidence(
        dash, None, None, _SOURCE, histories=histories, structs=structs
    )
    facts = rollup.rollup(evidences)
    group = next(f for f in facts if f.label == rules.GENERATIVE_STRUCTURES["bip340:no-aux"])
    assert "bip340:no-aux" in group.structures
    assert "bip340:no-aux" not in group.hash_derived
    assert "sha512" in group.hash_derived
