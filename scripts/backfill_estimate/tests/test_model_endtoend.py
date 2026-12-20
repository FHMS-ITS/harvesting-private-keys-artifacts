import json

import pytest
from backfill_estimate import feasible as feas
from backfill_estimate.model import MissingTimingCellError, TimingTable, estimate
from conftest import TESTDATA


def _load():
    cfg = feas.Config.load_bytes((TESTDATA / "tiny-params.json").read_bytes())
    timing = TimingTable.load_path(str(TESTDATA / "tiny-timing.json"))
    histogram = json.loads((TESTDATA / "tiny-histogram.json").read_text())
    return cfg, timing, histogram


def test_hand_computed_estimate():
    cfg, timing, histogram = _load()
    est = estimate(histogram, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False)

    expected = 0.52 / 3600.0
    assert est.fleet_core_hours == pytest.approx(expected, rel=1e-9)

    assert est.firing_pubkeys == 15
    assert est.total_attempts == 40
    assert est.per_class["zero-prefix"].attempts == 15
    assert est.per_class["common-prefix"].attempts == 5
    assert est.per_class["zero-prefix"].core_hours == pytest.approx((15 * 0.010) / 3600.0, rel=1e-9)
    assert est.per_class["common-prefix"].core_hours == pytest.approx(
        (5 * 0.020) / 3600.0, rel=1e-9
    )


def test_per_count_weight_is_pubkeys_equal_n_not_ccdf():
    cfg, timing, histogram = _load()
    est = estimate(histogram, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False)
    assert est.per_count[2]["pubkeys"] == 10
    assert est.per_count[3]["pubkeys"] == 5
    assert est.per_count[2]["cells"] == 2
    assert est.per_count[3]["cells"] == 4


def test_slide_multiplies_by_window_count():
    cfg, timing, histogram = _load()
    est = estimate(
        histogram, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False, mode="slide"
    )
    expected = (10 * 0.021 + 5 * 0.082) / 3600.0
    assert est.fleet_core_hours == pytest.approx(expected, rel=1e-9)

    assert est.total_attempts == 50
    assert est.per_class["zero-prefix"].attempts == 20
    assert est.per_class["common-prefix"].attempts == 5
    assert est.per_class["zero-prefix"].core_hours == pytest.approx(
        (10 * 1 * 0.010 + 5 * 2 * 0.010) / 3600.0, rel=1e-9
    )
    assert est.firing_pubkeys == 15


def test_slide_uses_unclamped_n_above_cap():
    cfg = feas.Config.load_bytes((TESTDATA / "tiny-params.json").read_bytes())
    timing = TimingTable.load_path(str(TESTDATA / "tiny-timing.json"))
    assert feas.max_cap(cfg.resolve("SECP256K1", "ECDSA")) == 3
    hist = {
        "schema": "bn.backfill.histogram/v1",
        "curve": "SECP256K1",
        "algo": "ECDSA",
        "normalized": False,
        "pubkeys": 1,
        "signatures": 10,
        "hist": {"10": 1},
    }
    est = estimate(hist, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False, mode="slide")
    assert est.total_attempts == 34
    assert est.per_class["zero-prefix"].attempts == 9
    assert est.per_class["common-prefix"].attempts == 8


def test_default_mode_none_is_unchanged():
    cfg, timing, histogram = _load()
    base = estimate(histogram, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False)
    explicit = estimate(
        histogram, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False, mode="none"
    )
    assert base.fleet_core_hours == explicit.fleet_core_hours
    assert base.total_attempts == explicit.total_attempts == 40


def test_missing_timing_cell_fails_loud():
    cfg, _timing, histogram = _load()
    data = json.loads((TESTDATA / "tiny-timing.json").read_text())
    data["cells"] = [
        c
        for c in data["cells"]
        if not (c["bias_type"] == "common" and c["bias_position"] == "prefix")
    ]
    timing = TimingTable(data)
    with pytest.raises(MissingTimingCellError) as ei:
        estimate(histogram, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False)
    assert "common|prefix" in str(ei.value)
