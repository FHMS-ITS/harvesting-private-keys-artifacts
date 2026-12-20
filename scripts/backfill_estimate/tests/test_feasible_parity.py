import hashlib
import json

from backfill_estimate import feasible as feas
from conftest import FIXTURE_JSON, PARAMS_JSON


def test_mirror_reproduces_go_fixture():
    fixture = json.loads(FIXTURE_JSON.read_text())
    config_bytes = PARAMS_JSON.read_bytes()
    assert hashlib.sha256(config_bytes).hexdigest() == fixture["config_sha256"], (
        "config_sha256 mismatch — the fixture is stale vs params.json (regenerate it)"
    )
    cfg = feas.Config.load_bytes(config_bytes)
    cases = fixture["cases"]
    assert cases, "fixture has no cases"
    for case in cases:
        rc = cfg.resolve(case["curve"], case["algo"])
        cells = feas.feasible(rc, case["normalized"], case["watermark"], case["current_count"])
        count, sha = feas.cells_hash(cells, case["normalized"])
        ctx = (
            f"{case['curve']}/{case['algo']} normalized={case['normalized']} "
            f"count={case['current_count']}"
        )
        assert count == case["cell_count"], (
            f"cell_count mismatch: {ctx} (py {count} vs go {case['cell_count']})"
        )
        assert sha == case["cells_sha256"], f"cells_sha256 mismatch: {ctx}"
