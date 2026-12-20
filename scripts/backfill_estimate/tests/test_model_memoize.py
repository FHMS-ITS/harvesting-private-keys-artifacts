import json

from backfill_estimate import feasible as feas
from backfill_estimate.model import TimingTable, estimate
from conftest import PARAMS_JSON, TESTDATA


def _rc():
    return feas.Config.load_path(str(PARAMS_JSON)).resolve("SECP256K1", "ECDSA")


def test_max_cap_secp256k1_matches_formula_anchor():
    assert feas.max_cap(_rc()) == 65


def test_feasible_clamp_is_exact_over_both_orientations():
    rc = _rc()
    cap = feas.max_cap(rc)
    for normalized in (False, True):
        for n in range(2, 3 * cap + 1):
            assert feas.feasible(rc, normalized, 0, n) == feas.feasible(
                rc, normalized, 0, min(n, cap)
            ), f"clamp not exact at n={n} normalized={normalized}"


def test_estimate_per_count_keys_on_original_unclamped_n():
    cfg = feas.Config.load_path(str(TESTDATA / "tiny-params.json"))
    timing = TimingTable(json.loads((TESTDATA / "tiny-timing.json").read_text()))
    big_n = 1_000_000
    hist = {
        "schema": "bn.backfill.histogram/v1",
        "curve": "SECP256K1",
        "algo": "ECDSA",
        "normalized": False,
        "pubkeys": 1,
        "signatures": big_n,
        "hist": {str(big_n): 1},
    }
    est = estimate(hist, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False)
    assert big_n in est.per_count, "per_count must key on the original N, not clamped"
