from __future__ import annotations

import pytest

from analysis.bundle import curves as schema
from analysis.classification.classify import (
    KeyEvidence,
    SigEvidence,
    WinningWindowSig,
    classify,
)
from analysis.seed import catalog, replay, signing

_PROV_POS_OFFSET_BASE = 1000


def test_catalog_is_nonempty_and_named_uniquely() -> None:
    names = [s.name for s in catalog.CATALOG]
    assert len(names) == len(set(names))
    assert len(catalog.CATALOG) > 50


@pytest.mark.parametrize("scenario", catalog.CATALOG, ids=lambda s: s.name)
def test_planted_key_recovers(scenario: catalog.Scenario) -> None:
    primary, partner = catalog.sign_scenario(scenario)
    want = catalog.planted_key(primary)
    got = catalog.recover_key(scenario, primary, partner)
    assert got == want


@pytest.mark.parametrize("scenario", catalog.CATALOG, ids=lambda s: s.name)
def test_expected_classification_is_consistent(scenario: catalog.Scenario) -> None:
    exp = scenario.expected
    assert all(0 <= i < len(scenario.sigs) for i in exp.biased_set)
    assert len(exp.orientations) == len(scenario.sigs)
    assert all(o in {signing.AS_IS, signing.NEGATED, catalog.AMBIGUOUS} for o in exp.orientations)
    if exp.bias_class in {
        catalog.DUPLICATE_NONCE,
        catalog.K_EQUAL_D,
        catalog.SHARED_NONCE,
        catalog.K_EQUAL_QX,
        catalog.K_EQUAL_QY,
    }:
        assert exp.bias_size is None
    assert catalog.status_for(scenario.recovery_cause) == 2


_DEPRECATED_CURVES = frozenset({
    schema.BRAINPOOL_P256R1,
    schema.BRAINPOOL_P384R1,
    schema.BRAINPOOL_P512R1,
})


def test_matrix_covers_all_active_curves_and_algos() -> None:
    curves = {s.curve for s in catalog.CATALOG}
    algos = {s.algo for s in catalog.CATALOG}
    assert curves == set(schema.CURVE_ORDER) - _DEPRECATED_CURVES
    assert curves.isdisjoint(_DEPRECATED_CURVES)
    assert algos == {signing.ECDSA, signing.SCHNORR, signing.EDDSA}


def _bias_provenance(scenario: catalog.Scenario) -> dict[str, int]:
    exp = scenario.expected
    bias_type = 1 if scenario.seed_class.startswith("zero") else 2
    if exp.position == catalog.OFFSET:
        assert exp.bias_offset is not None
        bias_position = _PROV_POS_OFFSET_BASE + exp.bias_offset
    elif exp.position == catalog.SUFFIX:
        bias_position = 2
    else:
        bias_position = 1
    assert scenario.seed_bias_size is not None
    return {
        "bias_type": bias_type,
        "bias_position": bias_position,
        "bias_size": scenario.seed_bias_size,
    }


def _evidence(scenario: catalog.Scenario, primary: list[signing.SignedSig]) -> KeyEvidence:
    sigs = tuple(SigEvidence(r=s.r, s=s.s, msg_hash=s.msg_hash) for s in primary)
    if scenario.recovery_cause == replay.CLASS_HNP:
        window = tuple(
            WinningWindowSig(
                r=primary[i].r, msg_hash=primary[i].msg_hash, orientation=primary[i].orientation
            )
            for i in scenario.expected.biased_set
        )
        provenance: dict[str, int] | None = _bias_provenance(scenario)
    else:
        window = ()
        provenance = None
    return KeyEvidence(
        curve=scenario.curve,
        algo=scenario.algo,
        recovered_key=primary[0].recovered_key,
        pubkey=primary[0].pubkey,
        normalized=scenario.normalized,
        break_class=scenario.recovery_cause,
        sigs=sigs,
        winning_window=window,
        bias_provenance=provenance,
    )


@pytest.mark.parametrize("scenario", catalog.CATALOG, ids=lambda s: s.name)
def test_classifier_exact_finding(scenario: catalog.Scenario) -> None:
    primary, _ = catalog.sign_scenario(scenario)
    got = classify(_evidence(scenario, primary))
    exp = scenario.expected
    assert got.bias_class == exp.bias_class
    assert got.bias_size == exp.bias_size
    assert got.position == exp.position
    assert got.bias_offset == exp.bias_offset
    assert got.biased_set == exp.biased_set
    assert got.orientations == exp.orientations
    assert not got.needs_review


def test_pooled_scenario_present() -> None:
    assert any(catalog.POOLED in s.sources for s in catalog.CATALOG)
    assert any(s.normalized for s in catalog.CATALOG)
    assert any(len(s.sigs) >= 500 for s in catalog.CATALOG)
