from analysis.correlations import matcher


def _val(*byte_values: int) -> tuple[bytes, int]:
    raw = bytes(byte_values)
    return raw, len(raw) * 8


def _lm(
    nonce: tuple[bytes, int], target: tuple[bytes, int], floor_bits: int
) -> matcher.Match | None:
    nonce_value, nonce_width = nonce
    target_value, target_width = target
    probe = matcher.prepare_nonce(nonce_value, nonce_width, floor_bits)
    return matcher.longest_match(probe, target_value, target_width)


def _tm(nonce: tuple[bytes, int], tail: tuple[bytes, int]) -> matcher.Match | None:
    nonce_value, nonce_width = nonce
    tail_value, tail_width = tail
    return matcher.tail_match(nonce_value, nonce_width, tail_value, tail_width)


def test_free_floating_finds_run_at_nonzero_offset():
    nonce = _val(0x00, 0xFF, 0xAB, 0xCD)
    target = _val(0xAB, 0xCD)
    assert _lm(nonce, target, 16) == matcher.Match(16, 0, 16)


def test_free_floating_finds_run_at_nonzero_target_offset():
    nonce = _val(0xAB, 0xCD)
    target = _val(0x00, 0xFF, 0xAB, 0xCD)
    assert _lm(nonce, target, 16) == matcher.Match(0, 16, 16)


def test_no_match_below_floor_returns_none():
    assert _lm(_val(0x00, 0x00), _val(0xFF, 0xFF), 16) is None


def test_one_differing_bit_ends_the_run_exact():
    nonce = _val(0xAB, 0xCD, 0xEF)
    target = _val(0xAB, 0xCC, 0xEF)
    assert _lm(nonce, target, 16) is None
    assert _lm(nonce, target, 15) == matcher.Match(0, 0, 15)


def test_floor_boundary_15_rejected_16_accepted():
    fifteen_nonce = _val(0xFF, 0xFF)
    fifteen_target = _val(0xFF, 0xFE)
    assert _lm(fifteen_nonce, fifteen_target, 16) is None
    assert _lm(fifteen_nonce, fifteen_target, 15) == matcher.Match(0, 0, 15)
    assert _lm(_val(0xFF, 0xFF), _val(0xFF, 0xFF), 16) == matcher.Match(0, 0, 16)


def test_longest_run_wins_over_shorter():
    nonce = _val(0xAA, 0xAA, 0xAB, 0xCD, 0xEF, 0x12)
    target = _val(0xAB, 0xCD, 0xEF, 0x12, 0x00, 0xAA, 0xAA)
    assert _lm(nonce, target, 16) == matcher.Match(16, 0, 32)


def test_tie_break_smallest_offsets_deterministic():
    assert _lm(_val(0xAB, 0xAB), _val(0xAB), 8) == matcher.Match(0, 0, 8)


def test_tail_match_exact_suffix():
    nonce = _val(0x12, 0x34, 0xAB, 0xCD)
    tail = _val(0xAB, 0xCD)
    assert _tm(nonce, tail) == matcher.Match(16, 16, 16)


def test_tail_match_rejects_differing_suffix():
    nonce = _val(0x12, 0x34, 0xAB, 0xCE)
    assert _tm(nonce, _val(0xAB, 0xCD)) is None


def test_tail_match_rejects_value_in_the_middle():
    nonce = _val(0xAB, 0xCD, 0x00, 0x00)
    assert _tm(nonce, _val(0xAB, 0xCD)) is None


def test_tail_match_rejects_partial_suffix():
    nonce = _val(0x00, 0x00, 0x34, 0xCD)
    assert _tm(nonce, _val(0xAB, 0xCD)) is None


def test_tail_match_zero_padding_above_value_must_be_zero():
    tail = _val(0x00, 0xAB, 0xCD)
    assert _tm(_val(0xFF, 0x00, 0xAB, 0xCD), tail) == matcher.Match(8, 8, 24)
    assert _tm(_val(0xFF, 0x01, 0xAB, 0xCD), tail) is None


def test_tail_match_none_when_nonce_shorter_than_value():
    assert _tm(_val(0xAB), _val(0x12, 0xAB)) is None
