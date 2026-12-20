from __future__ import annotations

import random

import pytest

from analysis.correlations import matcher

_BYTE = 8


def _ref_run_length(a: str, i: int, b: str, j: int) -> int:
    n = 0
    limit = min(len(a) - i, len(b) - j)
    while n < limit and a[i + n] == b[j + n]:
        n += 1
    return n


def _ref_longest_match(nonce_bits: str, target_bits: str, floor_bits: int) -> matcher.Match | None:
    if floor_bits <= 0:
        raise ValueError(f"floor_bits must be positive, got {floor_bits}")
    best: matcher.Match | None = None
    for i in range(0, len(nonce_bits), _BYTE):
        for j in range(0, len(target_bits), _BYTE):
            length = _ref_run_length(nonce_bits, i, target_bits, j)
            if length < floor_bits:
                continue
            if (
                best is None
                or length > best.length_bits
                or (
                    length == best.length_bits
                    and (i, j) < (best.nonce_offset_bits, best.target_offset_bits)
                )
            ):
                best = matcher.Match(nonce_offset_bits=i, target_offset_bits=j, length_bits=length)
    return best


def _to_value(bits: str) -> tuple[bytes, int]:
    width = len(bits)
    if width == 0:
        return b"", 0
    nbytes = (width + _BYTE - 1) // _BYTE
    value = int(bits, 2) << (nbytes * _BYTE - width)
    return value.to_bytes(nbytes, "big"), width


def _new_match(nonce_bits: str, target_bits: str, floor_bits: int) -> matcher.Match | None:
    nonce_value, nonce_width = _to_value(nonce_bits)
    target_value, target_width = _to_value(target_bits)
    probe = matcher.prepare_nonce(nonce_value, nonce_width, floor_bits)
    return matcher.longest_match(probe, target_value, target_width)


def _rand_bits(rng: random.Random, length: int) -> str:
    return "".join(rng.choice("01") for _ in range(length))


def _biased_bits(rng: random.Random, length: int) -> str:
    return "".join("0" if rng.random() < 0.8 else "1" for _ in range(length))


@pytest.mark.parametrize("seed", range(80))
def test_matches_reference_over_random_corpus(seed: int) -> None:
    rng = random.Random(seed)
    gen = rng.choice([_rand_bits, _biased_bits])
    nlen = rng.choice([8, 12, 16, 20, 24, 32, 64, 128, 253, 256, 384, 446, 521])
    tlen = rng.choice([8, 12, 13, 16, 20, 24, 32, 40, 128, 253, 256, 384, 521])
    nonce_bits = gen(rng, nlen)
    target_bits = gen(rng, tlen)
    floor = rng.choice([1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 24, 33])
    assert _new_match(nonce_bits, target_bits, floor) == _ref_longest_match(
        nonce_bits, target_bits, floor
    )


def test_tie_break_smallest_offsets_wins() -> None:
    nonce_bits = "".join(f"{b:08b}" for b in (0xAB, 0xAB, 0xAB, 0xAB))
    target_bits = "".join(f"{b:08b}" for b in (0xAB, 0xAB))
    got = _new_match(nonce_bits, target_bits, 16)
    assert got == _ref_longest_match(nonce_bits, target_bits, 16)
    assert got is not None and (got.nonce_offset_bits, got.target_offset_bits) == (0, 0)


def test_floor_boundary_exact_vs_one_short() -> None:
    nonce_bits = "".join(f"{b:08b}" for b in (0xFF, 0xFF))
    target_bits = nonce_bits
    assert _new_match(nonce_bits, target_bits, 16) == _ref_longest_match(
        nonce_bits, target_bits, 16
    )
    assert _new_match(nonce_bits, target_bits, 17) is None
    assert _ref_longest_match(nonce_bits, target_bits, 17) is None


def test_sub_byte_floor_naive_path() -> None:
    nonce_bits = "".join(f"{b:08b}" for b in (0xF0, 0x00))
    target_bits = "".join(f"{b:08b}" for b in (0xFF, 0xFF))
    for floor in (1, 2, 3, 4):
        assert _new_match(nonce_bits, target_bits, floor) == _ref_longest_match(
            nonce_bits, target_bits, floor
        )
    got = _new_match(nonce_bits, target_bits, 4)
    assert got is not None and got.length_bits == 4
    assert _new_match(nonce_bits, target_bits, 5) is None


def test_no_match_returns_none() -> None:
    nonce_bits = "".join(f"{b:08b}" for b in (0x00, 0x00))
    target_bits = "".join(f"{b:08b}" for b in (0xFF, 0xFF))
    assert _new_match(nonce_bits, target_bits, 8) is None
    assert _ref_longest_match(nonce_bits, target_bits, 8) is None


def test_empty_returns_none() -> None:
    valid = "".join(f"{b:08b}" for b in (0xAB, 0xCD))
    for nonce, target in (("", valid), (valid, ""), ("", "")):
        assert _new_match(nonce, target, 8) is None
        assert _ref_longest_match(nonce, target, 8) is None


@pytest.mark.parametrize("bad_floor", [0, -1, -16])
def test_non_positive_floor_raises(bad_floor: int) -> None:
    valid, width = _to_value("".join(f"{b:08b}" for b in (0xAB, 0xCD)))
    with pytest.raises(ValueError, match="floor_bits must be positive"):
        matcher.prepare_nonce(valid, width, bad_floor)
    with pytest.raises(ValueError, match="floor_bits must be positive"):
        matcher.prepare_nonce(b"", 0, bad_floor)
    with pytest.raises(ValueError, match="floor_bits must be positive"):
        _ref_longest_match("01", "01", bad_floor)


def test_tail_match_basic_and_fail_loud() -> None:
    nonce_int = (0xDEAD << 0) | (0x11 << 240)
    nonce_value = nonce_int.to_bytes(32, "big")
    tail_value = (0xDEAD).to_bytes(2, "big")
    got = matcher.tail_match(nonce_value, 256, tail_value, 16)
    assert got == matcher.Match(240, 240, 16)
    assert matcher.tail_match(nonce_value, 256, (0xBEEF).to_bytes(2, "big"), 16) is None
    assert matcher.tail_match((0x1).to_bytes(1, "big"), 8, (0x1).to_bytes(2, "big"), 16) is None
    with pytest.raises(ValueError, match="not byte-aligned"):
        matcher.tail_match(nonce_value, 256, tail_value, 15)
