import pytest
from backfill_estimate import feasible as feas

GOOD = """{"curves":{
  "SECP256K1":{"reduction":"bkz","reduction_params":{"block_size":20},
    "algos":{"ECDSA":{
      "end":{
        "zero_prefix":{"bias_loss":2,"min_bias":6},"zero_suffix":{"bias_loss":2,"min_bias":6},
        "common_prefix":{"bias_loss":2,"min_bias":6},"common_suffix":{"bias_loss":2,"min_bias":6},
        "zero_prefix_normalized":{"bias_loss":2,"min_bias":7},
        "zero_suffix_normalized":{"bias_loss":2,"min_bias":7}},
      "offset":{"step":8,"zero":{"bias_loss":4,"min_bias":16},
        "common":{"bias_loss":4,"min_bias":16}}}}},
  "SECP384R1":{"reduction":"bkz","reduction_params":{"block_size":20},
    "algos":{"ECDSA":{
      "end":{"zero_prefix":{"bias_loss":2,"min_bias":6},
        "zero_suffix":{"bias_loss":2,"min_bias":6}}}}}}}"""


def test_count_for_bias_golden_anchor():
    assert feas.count_for_bias(2.0, 256, feas.BIAS_TYPE_ZERO, 6) == 64
    assert feas.count_for_bias(2.0, 256, feas.BIAS_TYPE_COMMON, 6) == 65
    assert feas.cap_count(2.0, 256, feas.BIAS_TYPE_ZERO, 6) == 64
    assert feas.count_for_bias(2.0, 256, feas.BIAS_TYPE_ZERO, 7) <= 64


def test_feasible_collapses_to_breakover_frontier():
    cfg = feas.Config.load_bytes(GOOD.encode())
    rc = cfg.resolve("SECP256K1", "ECDSA")
    cells = feas.feasible(rc, False, 0, 64)
    zps = [
        c
        for c in cells
        if c.bias_type == feas.BIAS_TYPE_ZERO and c.bias_position == feas.BIAS_POSITION_PREFIX
    ]
    by_size = {c.bias_size: c.signature_count for c in zps}
    assert by_size.get(6) == 64
    assert by_size.get(7) == 52
    assert all(c.bias_size >= 6 for c in zps)
    counts = [c.signature_count for c in zps]
    assert len(counts) == len(set(counts))


def test_normalized_uses_norm_floor():
    cfg = feas.Config.load_bytes(GOOD.encode())
    rc = cfg.resolve("SECP256K1", "ECDSA")
    norm = feas.feasible(rc, True, 0, 86)
    zps = [
        c
        for c in norm
        if c.bias_type == feas.BIAS_TYPE_ZERO and c.bias_position == feas.BIAS_POSITION_PREFIX
    ]
    assert zps, "no normalized zero-prefix cells"
    assert min(c.bias_size for c in zps) == 7, "normalized floor is 7, not the raw 6"
    assert all(c.normalized for c in zps)


def test_offset_excluded_curve_has_no_offset_cells():
    cfg = feas.Config.load_bytes(GOOD.encode())
    rc = cfg.resolve("SECP384R1", "ECDSA")
    cells = feas.feasible(rc, False, 0, 400)
    assert all(c.bias_position <= feas.POSITION_OFFSET_BASE for c in cells)


def test_bias_size_upper_geometry():
    assert feas.bias_size_upper(256, 6, feas.BIAS_POSITION_PREFIX) == 254
    assert feas.bias_size_upper(256, 16, feas.POSITION_OFFSET_BASE + 64) == 256 - 64 - 1
    assert feas.bias_size_upper(256, 250, feas.POSITION_OFFSET_BASE + 200) == 250


@pytest.mark.parametrize(
    "bad",
    [
        '{"curves":{"SECP256K1":{}}}',
        '{"curves":{"SECP256K1":{"reduction":"bkz","reduction_params":{},"algos":{"ECDSA":{}}}}}',
        '{"curves":{"SECP256K1":{"reduction":"flatter","reduction_params":{},'
        '"algos":{"ECDSA":{}}}},"bogus":1}',
        '{"curves":{"SECP256K1":{"reduction":"flatter","reduction_params":{},'
        '"algos":{"ECDSA":{"end":{"zero_prefxi":{"bias_loss":2,"min_bias":6}}}}}}}',
        '{"curves":{"SECP256K1":{"reduction":"flatter","reduction_params":{},'
        '"algos":{"ECDSA":{"end":{"zero_prefix":{"bias_loss":1,"min_bias":3}}}}}}}',
        '{"curves":{"EDWARDS25519":{"reduction":"flatter",'
        '"reduction_params":{},"algos":{"EDDSA":{"end":{'
        '"zero_prefix_normalized":{"bias_loss":2,"min_bias":6}}}}}}}',
        '{"curves":{"SECP256K1":{"reduction":"flatter","reduction_params":{},'
        '"algos":{"EDDSA":{}}}}}',
        '{"curves":{"SECP256K1":{"reduction":"flatter","reduction_params":{},'
        '"algos":{"ECDSA":{"end":{"zero_prefix":{"bias_loss":6,"min_bias":6}}}}}}}',
    ],
)
def test_config_load_rejects_malformed(bad):
    with pytest.raises(feas.ConfigError):
        feas.Config.load_bytes(bad.encode())
