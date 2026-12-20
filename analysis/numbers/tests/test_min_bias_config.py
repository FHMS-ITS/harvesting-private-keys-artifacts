from __future__ import annotations

import json
import pathlib

import pytest

from analysis.bundle import curves
from analysis.numbers.macros import min_bias_by_curve_from_config


def test_takes_the_minimum_over_algos_and_positions() -> None:
    cfg = {
        "curves": {
            "SECP256K1": {
                "algos": {
                    "ECDSA": {
                        "end": {"zero_prefix": {"min_bias": 6}},
                        "offset": {"step": 8, "zero": {"min_bias": 32}},
                    },
                    "SCHNORR": {
                        "end": {"zero_prefix": {"min_bias": 6}},
                        "offset": {"step": 8, "zero": {"min_bias": 16}},
                    },
                }
            }
        }
    }
    assert min_bias_by_curve_from_config(cfg) == {curves.SECP256K1: 6}


def test_offset_group_min_bias_participates_in_the_minimum() -> None:
    cfg = {
        "curves": {
            "SECP256K1": {
                "algos": {
                    "ECDSA": {
                        "end": {"zero_prefix": {"min_bias": 8}},
                        "offset": {"step": 8, "zero": {"min_bias": 4}},
                    }
                }
            }
        }
    }
    assert min_bias_by_curve_from_config(cfg) == {curves.SECP256K1: 4}


def test_offset_step_scalar_is_skipped_not_read_as_min_bias() -> None:
    cfg = {
        "curves": {
            "EDWARDS25519": {
                "algos": {
                    "EDDSA": {
                        "end": {"zero_prefix": {"min_bias": 7}},
                        "offset": {"step": 8, "zero": {"min_bias": 16}},
                    }
                }
            }
        }
    }
    assert min_bias_by_curve_from_config(cfg) == {curves.EDWARDS25519: 7}


def test_maps_config_enum_name_to_canonical_curve_name() -> None:
    cfg = {"curves": {"BRAINPOOLP256R1": {"algos": {"ECDSA": {"end": {"zp": {"min_bias": 6}}}}}}}
    assert min_bias_by_curve_from_config(cfg) == {curves.BRAINPOOL_P256R1: 6}


def test_unknown_curve_fails_loud() -> None:
    cfg = {"curves": {"MYSTERY": {"algos": {"ECDSA": {"end": {"zp": {"min_bias": 6}}}}}}}
    with pytest.raises(ValueError, match="MYSTERY"):
        min_bias_by_curve_from_config(cfg)


def test_curve_with_no_min_bias_entries_fails_loud() -> None:
    cfg = {"curves": {"SECP256K1": {"algos": {"ECDSA": {"end": {}}}}}}
    with pytest.raises(ValueError, match="no min_bias"):
        min_bias_by_curve_from_config(cfg)


def test_matches_the_real_repo_config() -> None:
    cfg = json.loads(
        (pathlib.Path(__file__).resolve().parents[3] / "config" / "attack-params.json").read_text()
    )
    result = min_bias_by_curve_from_config(cfg)
    assert result[curves.SECP256K1] == 6
    assert result[curves.EDWARDS25519] == 6
