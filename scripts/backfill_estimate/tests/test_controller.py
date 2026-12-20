import pytest
from backfill_estimate.controller import RateError, bottleneck


def test_bottleneck_flags_the_slowest_stage():
    rep = bottleneck(
        total_signatures=3600,
        firing_pubkeys=7200,
        total_attempts=3600,
        ingest_rate=1.0,
        relay_rate=1.0,
        result_rate=2.0,
    )
    assert rep.binding.stage == "relay"
    assert rep.binding.wall_hours == pytest.approx(2.0)
    drains = {s.stage: s.wall_hours for s in rep.stages}
    assert drains["ingest"] == pytest.approx(1.0)
    assert drains["result_handler"] == pytest.approx(0.5)


@pytest.mark.parametrize("missing", ["ingest", "relay", "result"])
def test_missing_rate_raises(missing):
    rates = {"ingest_rate": 1.0, "relay_rate": 1.0, "result_rate": 1.0}
    rates[f"{missing}_rate"] = None
    with pytest.raises(RateError):
        bottleneck(total_signatures=1, firing_pubkeys=1, total_attempts=1, **rates)


def test_nonpositive_rate_raises():
    with pytest.raises(RateError):
        bottleneck(
            total_signatures=1,
            firing_pubkeys=1,
            total_attempts=1,
            ingest_rate=0.0,
            relay_rate=1.0,
            result_rate=1.0,
        )
