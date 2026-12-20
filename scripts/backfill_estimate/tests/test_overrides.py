import json

import pytest
from backfill_estimate import feasible as feas
from backfill_estimate.overrides import OverrideError, apply_sets
from conftest import PARAMS_JSON


def _base() -> dict:
    return json.loads(PARAMS_JSON.read_text())


_OFF = "curves.SECP256K1.algos.ECDSA.offset"
_CURVE = "curves.SECP256K1"


def test_set_parses_value_types():
    out = apply_sets(
        _base(),
        [
            f"{_OFF}.step=4",
            f"{_OFF}.zero.min_bias=20",
            f"{_OFF}.zero.bias_loss=1.5",
            f"{_CURVE}.reduction=bkz",
        ],
    )
    off = out["curves"]["SECP256K1"]["algos"]["ECDSA"]["offset"]
    assert off["step"] == 4 and isinstance(off["step"], int)
    assert off["zero"]["min_bias"] == 20
    assert off["zero"]["bias_loss"] == pytest.approx(1.5)
    assert out["curves"]["SECP256K1"]["reduction"] == "bkz"


def test_set_does_not_mutate_input():
    base = _base()
    apply_sets(base, [f"{_OFF}.step=99"])
    assert base["curves"]["SECP256K1"]["algos"]["ECDSA"]["offset"]["step"] != 99


def test_set_rejects_bad_format_and_path():
    with pytest.raises(OverrideError, match="key=value"):
        apply_sets(_base(), [f"{_OFF}.step"])
    with pytest.raises(OverrideError, match="empty path segment"):
        apply_sets(_base(), [f"{_OFF}..step=4"])
    with pytest.raises(OverrideError, match="not an object"):
        apply_sets(_base(), [f"{_CURVE}.reduction.x=1"])


def test_merged_config_revalidates_through_loader():
    merged = apply_sets(_base(), [f"{_OFF}.step=4"])
    feas.Config.load_bytes(json.dumps(merged).encode())
    bogus = apply_sets(_base(), [f"{_CURVE}.ofset=1"])
    with pytest.raises(feas.ConfigError):
        feas.Config.load_bytes(json.dumps(bogus).encode())
