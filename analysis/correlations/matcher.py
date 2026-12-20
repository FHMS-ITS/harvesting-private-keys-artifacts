from dataclasses import dataclass

_BYTE = 8


@dataclass(frozen=True)
class Match:
    nonce_offset_bits: int
    target_offset_bits: int
    length_bits: int


@dataclass(frozen=True)
class NonceProbe:
    value: bytes
    width_bits: int
    floor_bits: int
    seed: int
    index: dict[bytes, list[int]] | None


def prepare_nonce(nonce_value: bytes, nonce_width: int, floor_bits: int) -> NonceProbe:
    if floor_bits <= 0:
        raise ValueError(f"floor_bits must be positive, got {floor_bits}")
    seed = floor_bits // _BYTE
    index: dict[bytes, list[int]] | None = None
    if seed >= 1:
        index = {}
        full_bytes = nonce_width // _BYTE
        for bi in range(full_bytes - seed + 1):
            index.setdefault(nonce_value[bi : bi + seed], []).append(bi)
    return NonceProbe(
        value=nonce_value, width_bits=nonce_width, floor_bits=floor_bits, seed=seed, index=index
    )


def _run_length(
    nonce_value: bytes, nonce_width: int, bi: int, target_value: bytes, target_width: int, bj: int
) -> int:
    overlap = nonce_width - _BYTE * bi
    tw = target_width - _BYTE * bj
    if tw < overlap:
        overlap = tw
    full = overlap // _BYTE
    t = 0
    while t < full and nonce_value[bi + t] == target_value[bj + t]:
        t += 1
    if t < full:
        diff = nonce_value[bi + t] ^ target_value[bj + t]
        return t * _BYTE + (_BYTE - diff.bit_length())
    rem = overlap - _BYTE * full
    if rem == 0:
        return overlap
    na = nonce_value[bi + full] >> (_BYTE - rem)
    tb = target_value[bj + full] >> (_BYTE - rem)
    if na == tb:
        return overlap
    diff = na ^ tb
    return full * _BYTE + (rem - diff.bit_length())


def _better(length: int, i: int, j: int, best: Match | None) -> bool:
    return (
        best is None
        or length > best.length_bits
        or (
            length == best.length_bits
            and (i, j) < (best.nonce_offset_bits, best.target_offset_bits)
        )
    )


def longest_match(probe: NonceProbe, target_value: bytes, target_width: int) -> Match | None:
    nonce_value = probe.value
    nonce_width = probe.width_bits
    floor = probe.floor_bits
    if nonce_width == 0 or target_width == 0:
        return None

    best: Match | None = None
    if probe.seed == 0:
        for bi in range(len(nonce_value)):
            for bj in range(len(target_value)):
                length = _run_length(nonce_value, nonce_width, bi, target_value, target_width, bj)
                if length >= floor and _better(length, bi * _BYTE, bj * _BYTE, best):
                    best = Match(bi * _BYTE, bj * _BYTE, length)
        return best

    index = probe.index
    assert index is not None
    seed = probe.seed
    target_full = target_width // _BYTE
    for bj in range(target_full - seed + 1):
        candidates = index.get(target_value[bj : bj + seed])
        if not candidates:
            continue
        for bi in candidates:
            length = _run_length(nonce_value, nonce_width, bi, target_value, target_width, bj)
            if length >= floor and _better(length, bi * _BYTE, bj * _BYTE, best):
                best = Match(bi * _BYTE, bj * _BYTE, length)
    return best


def tail_match(
    nonce_value: bytes, nonce_width: int, tail_value: bytes, tail_width: int
) -> Match | None:
    if tail_width > nonce_width:
        return None
    offset = nonce_width - tail_width
    if offset % _BYTE != 0:
        raise ValueError(
            f"tail suffix is not byte-aligned: (nonce_width {nonce_width} - tail_width "
            f"{tail_width}) % 8 != 0; the anchored family requires a byte-aligned tail"
        )
    nonce_int = int.from_bytes(nonce_value, "big") >> (len(nonce_value) * _BYTE - nonce_width)
    tail_int = int.from_bytes(tail_value, "big") >> (len(tail_value) * _BYTE - tail_width)
    if (nonce_int & ((1 << tail_width) - 1)) != tail_int:
        return None
    return Match(nonce_offset_bits=offset, target_offset_bits=offset, length_bits=tail_width)
