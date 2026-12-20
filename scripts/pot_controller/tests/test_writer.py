import math

import pytest
from pot_controller.config import POT_KEY
from pot_controller.writer import InvalidRate, RateWriter, WriteUnavailable


class FakeClient:
    def __init__(self, fail=False, raise_exc=None):
        self.calls = []
        self._fail = fail
        self._raise = raise_exc

    def hset(self, key, mapping):
        if self._raise is not None:
            raise self._raise
        if self._fail:
            raise ConnectionError("redis down")
        self.calls.append((key, mapping))
        return len(mapping)


class WrongTypeError(Exception):
    pass


def test_write_sets_rate_and_max_burst_on_the_canonical_key():
    c = FakeClient()
    RateWriter(c).write(rate=4000.0, burst_seconds=1.0)
    assert len(c.calls) == 1
    key, mapping = c.calls[0]
    assert key == POT_KEY
    assert set(mapping) == {"rate", "max_burst"}
    assert float(mapping["rate"]) == 4000.0
    assert float(mapping["max_burst"]) == 4000.0


def test_max_burst_tracks_rate_times_burst_seconds():
    c = FakeClient()
    RateWriter(c).write(rate=4000.0, burst_seconds=2.5)
    _, mapping = c.calls[0]
    assert float(mapping["max_burst"]) == 10000.0


@pytest.mark.parametrize("bad", [0.0, -1.0, math.inf, math.nan])
def test_non_positive_or_non_finite_rate_is_rejected_before_any_write(bad):
    c = FakeClient()
    with pytest.raises(InvalidRate):
        RateWriter(c).write(rate=bad, burst_seconds=1.0)
    assert c.calls == []


def test_store_outage_is_a_transient_write_unavailable():
    c = FakeClient(fail=True)
    with pytest.raises(WriteUnavailable):
        RateWriter(c).write(rate=4000.0, burst_seconds=1.0)


def test_permanent_fault_propagates_loud_instead_of_masquerading_as_transient():
    c = FakeClient(raise_exc=WrongTypeError("WRONGTYPE"))
    with pytest.raises(WrongTypeError):
        RateWriter(c).write(rate=4000.0, burst_seconds=1.0)
