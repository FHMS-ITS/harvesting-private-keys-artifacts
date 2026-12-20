from __future__ import annotations

import pytest

from analysis.bundle.curves import CURVE_ORDER
from analysis.fingerprint import prewindow
from analysis.seed import signing

_CURVE = "secp256k1"
_N = CURVE_ORDER[_CURVE]
_BITLEN = _N.bit_length()
_D = 0xC0FFEE_1234_ABCD


def _sig(k: int, *, msg_hash: int) -> tuple[bytes, bytes, bytes]:
    signed = signing.sign(_CURVE, signing.ECDSA, _D, k, msg_hash, normalized=False)
    return signed.r, signed.s, signed.msg_hash


def _pubkey_and_key() -> tuple[bytes, bytes]:
    signed = signing.sign(_CURVE, signing.ECDSA, _D, 0x1234_5678, 0x99, normalized=False)
    return signed.pubkey, signed.recovered_key


def _verify(bias: prewindow.WinningBias, ks: list[int], *, normalized: bool):
    pubkey, key = _pubkey_and_key()
    sigs = [_sig(k, msg_hash=0x1000 + i) for i, k in enumerate(ks)]
    return prewindow.verify(
        curve=_CURVE,
        algo=signing.ECDSA,
        recovered_key=key,
        pubkey=pubkey,
        normalized=normalized,
        bias=bias,
        oldest_window_sigs=sigs,
    )


def _zero_prefix_nonce(low: int) -> int:
    return low & ((1 << (_BITLEN - 16)) - 1)


def _clean_nonce(seed: int) -> int:
    return (1 << (_BITLEN - 1)) | (seed & ((1 << (_BITLEN - 1)) - 1))


_ZERO_PREFIX_16 = prewindow.WinningBias(position=prewindow.PREFIX, length=16, offset=None, value=0)


def test_unbiased_oldest_window_is_not_recoverable() -> None:
    verdict = _verify(_ZERO_PREFIX_16, [_clean_nonce(i) for i in range(5)], normalized=False)
    assert verdict.window_count == 5
    assert verdict.carriers == 0
    assert verdict.recoverable is False


def test_fully_biased_oldest_window_is_recoverable() -> None:
    ks = [_zero_prefix_nonce(1), _zero_prefix_nonce(2), _zero_prefix_nonce(3)]
    verdict = _verify(_ZERO_PREFIX_16, ks, normalized=False)
    assert verdict.window_count == 3
    assert verdict.carriers == 3
    assert verdict.recoverable is True


def test_one_break_saves_the_window() -> None:
    ks = [_zero_prefix_nonce(1), _zero_prefix_nonce(2), _zero_prefix_nonce(3), _clean_nonce(9)]
    verdict = _verify(_ZERO_PREFIX_16, ks, normalized=False)
    assert verdict.carriers == 3
    assert verdict.window_count == 4
    assert verdict.recoverable is False


def test_common_prefix_recoverable_only_when_all_share_the_value() -> None:
    value = 0xABCD
    bias = prewindow.WinningBias(position=prewindow.PREFIX, length=16, offset=None, value=value)
    top = value << (_BITLEN - 16)
    all_share = [top | (i & 0xFFFF) for i in (1, 2, 3)]
    assert _verify(bias, all_share, normalized=False).recoverable is True
    one_differs = [top | 1, top | 2, (0x1234 << (_BITLEN - 16)) | 5]
    assert _verify(bias, one_differs, normalized=False).recoverable is False


def test_suffix_position() -> None:
    bias = prewindow.WinningBias(position=prewindow.SUFFIX, length=12, offset=None, value=0)
    ks = [(_clean_nonce(i) >> 12) << 12 for i in range(2)]
    verdict = _verify(bias, ks, normalized=False)
    assert verdict.carriers == 2
    assert verdict.recoverable is True


def test_offset_position() -> None:
    off, length, value = 40, 8, 0b10110011
    bias = prewindow.WinningBias(position=prewindow.OFFSET, length=length, offset=off, value=value)
    base = _clean_nonce(3) & ~(((1 << length) - 1) << off)
    ks = [base | (value << off), base | (value << off) | 1]
    verdict = _verify(bias, ks, normalized=False)
    assert verdict.carriers == 2
    assert verdict.recoverable is True


def test_normalized_source_reads_both_signs() -> None:
    ks = [(_N - _zero_prefix_nonce(i)) % _N for i in (1, 2, 3)]
    assert _verify(_ZERO_PREFIX_16, ks, normalized=False).recoverable is False
    verdict = _verify(_ZERO_PREFIX_16, ks, normalized=True)
    assert verdict.carriers == 3
    assert verdict.recoverable is True


def test_empty_window() -> None:
    verdict = _verify(_ZERO_PREFIX_16, [], normalized=False)
    assert verdict.window_count == 0
    assert verdict.carriers == 0
    assert verdict.recoverable is False


def test_winning_bias_from_finding_builds_value_from_shared_pattern() -> None:
    bias = prewindow.winning_bias_from_finding(
        position="prefix",
        bias_size=16,
        bias_offset=None,
        shared_pattern=(0xABCD).to_bytes(32, "big"),
    )
    assert bias == prewindow.WinningBias(prewindow.PREFIX, 16, None, 0xABCD)


def test_winning_bias_from_finding_unverifiable_returns_none() -> None:
    assert prewindow.winning_bias_from_finding(None, None, None, None) is None
    assert prewindow.winning_bias_from_finding("prefix", 16, None, None) is None


@pytest.mark.parametrize(
    "kwargs",
    [
        {"position": "sideways", "length": 8, "offset": None, "value": 0},
        {"position": "prefix", "length": 0, "offset": None, "value": 0},
        {"position": "offset", "length": 8, "offset": None, "value": 0},
        {"position": "prefix", "length": 8, "offset": None, "value": 1 << 8},
    ],
)
def test_winning_bias_rejects_malformed(kwargs) -> None:
    with pytest.raises(ValueError):
        prewindow.WinningBias(**kwargs)


def test_verify_rejects_run_wider_than_nspace() -> None:
    bias = prewindow.WinningBias(position=prewindow.OFFSET, length=8, offset=_BITLEN - 4, value=0)
    with pytest.raises(ValueError, match="n-space|bitlen|range"):
        _verify(bias, [_clean_nonce(1)], normalized=False)
