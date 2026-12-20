import json

import pytest
from backfill_estimate import window
from conftest import WINDOW_FIXTURE_JSON

WINDOW_FIXTURE_SCHEMA = "bn.backfill.window-fixture/v1"


def test_none_is_a_single_window():
    assert window.count_windows("none", count=1000, n=22, stride=0) == 1


def test_count_equals_window_size_is_one_window_every_mode():
    for mode, stride in (("none", 0), ("slide", 0), ("tile", 0), ("step", 2)):
        assert window.count_windows(mode, count=22, n=22, stride=stride) == 1


def test_slide_tile_step_counts():
    assert window.count_windows("slide", 100, 20, 0) == 81
    assert window.count_windows("tile", 100, 20, 0) == 5
    assert window.count_windows("step", 100, 20, 10) == 9


def test_unknown_mode_fails_loud():
    with pytest.raises(window.WindowError, match="unknown window mode"):
        window.count_windows("spread", 100, 20, 0)


def test_step_requires_stride_ge_2():
    with pytest.raises(window.WindowError, match="step requires --stride >= 2"):
        window.count_windows("step", 100, 20, 1)


def test_non_step_rejects_stride():
    with pytest.raises(window.WindowError, match="takes no --stride"):
        window.count_windows("tile", 100, 20, 3)


def test_count_below_window_size_fails_loud():
    with pytest.raises(window.WindowError, match="below window size"):
        window.count_windows("slide", 10, 20, 0)


def test_mirror_reproduces_go_window_fixture():
    fixture = json.loads(WINDOW_FIXTURE_JSON.read_text())
    assert fixture["schema"] == WINDOW_FIXTURE_SCHEMA
    cases = fixture["cases"]
    assert cases, "window fixture has no cases"
    for c in cases:
        got = window.count_windows(c["mode"], c["count"], c["n"], c["stride"])
        ctx = f"{c['mode']} count={c['count']} n={c['n']} stride={c['stride']}"
        want = c["num_windows"]
        assert got == want, f"window count mismatch: {ctx} (py {got} vs go {want})"
