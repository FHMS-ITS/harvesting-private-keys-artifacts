from __future__ import annotations

from dataclasses import dataclass

from analysis.bundle.curves import CURVE_ORDER
from analysis.classification.nonce import recompute_nonce

PREFIX = "prefix"
SUFFIX = "suffix"
OFFSET = "offset"
_POSITIONS = frozenset({PREFIX, SUFFIX, OFFSET})


@dataclass(frozen=True)
class WinningBias:
    position: str
    length: int
    offset: int | None
    value: int

    def __post_init__(self) -> None:
        if self.position not in _POSITIONS:
            raise ValueError(f"position must be one of {sorted(_POSITIONS)}, got {self.position!r}")
        if self.length < 1:
            raise ValueError(f"length must be >= 1, got {self.length}")
        if self.position == OFFSET:
            if self.offset is None or self.offset < 0:
                raise ValueError(f"offset run needs a non-negative offset, got {self.offset!r}")
        elif self.offset is not None:
            raise ValueError(f"{self.position} run must not carry an offset, got {self.offset}")
        if not 0 <= self.value < (1 << self.length):
            raise ValueError(f"value {self.value} does not fit in {self.length} bits")


@dataclass(frozen=True)
class OldestWindowVerdict:
    window_count: int
    carriers: int
    recoverable: bool


def winning_bias_from_finding(
    position: str | None,
    bias_size: int | None,
    bias_offset: int | None,
    shared_pattern: bytes | None,
) -> WinningBias | None:
    if position not in _POSITIONS or bias_size is None or shared_pattern is None:
        return None
    return WinningBias(
        position=position,
        length=bias_size,
        offset=bias_offset if position == OFFSET else None,
        value=int.from_bytes(shared_pattern, "big") & ((1 << bias_size) - 1),
    )


def _run_bits(nonce: int, bitlen_n: int, bias: WinningBias) -> int:
    if bias.position == PREFIX:
        if bias.length > bitlen_n:
            raise ValueError(f"prefix run {bias.length} exceeds n-space width {bitlen_n}")
        return nonce >> (bitlen_n - bias.length)
    if bias.position == SUFFIX:
        if bias.length > bitlen_n:
            raise ValueError(f"suffix run {bias.length} exceeds n-space width {bitlen_n}")
        return nonce & ((1 << bias.length) - 1)
    assert bias.offset is not None
    if bias.offset + bias.length > bitlen_n:
        raise ValueError(
            f"offset run [{bias.offset}, {bias.offset + bias.length}) exceeds n-space width "
            f"{bitlen_n}"
        )
    return (nonce >> bias.offset) & ((1 << bias.length) - 1)


def _carries(nonce: int, bitlen_n: int, bias: WinningBias) -> bool:
    return _run_bits(nonce, bitlen_n, bias) == bias.value


def verify(
    *,
    curve: str,
    algo: int,
    recovered_key: bytes,
    pubkey: bytes,
    normalized: bool,
    bias: WinningBias,
    oldest_window_sigs: list[tuple[bytes, bytes, bytes]],
) -> OldestWindowVerdict:
    n = CURVE_ORDER[curve]
    bitlen_n = n.bit_length()
    carriers = 0
    for r, s, msg_hash in oldest_window_sigs:
        k = recompute_nonce(curve, algo, recovered_key, pubkey, r, s, msg_hash) % n
        signs = (k, (n - k) % n) if normalized else (k,)
        if any(_carries(kv, bitlen_n, bias) for kv in signs):
            carriers += 1
    count = len(oldest_window_sigs)
    return OldestWindowVerdict(
        window_count=count, carriers=carriers, recoverable=count > 0 and carriers == count
    )
