from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER, SECP256K1


def blob_to_int(blob: bytes) -> int:
    return int.from_bytes(blob, byteorder="big")


def _check_width(blob: bytes, field_bytes: int) -> None:
    if len(blob) != field_bytes:
        raise ValueError(
            f"blob length {len(blob)} != field_bytes {field_bytes}: "
            "violates the fixed-width big-int contract",
        )


def top_bits(blob: bytes, field_bytes: int, length: int) -> int:
    _check_width(blob, field_bytes)
    total_bits = field_bytes * 8
    if not 0 <= length <= total_bits:
        raise ValueError(f"length {length} out of range [0, {total_bits}]")
    value = int.from_bytes(blob, byteorder="big")
    return value >> (total_bits - length)


def bottom_bits(blob: bytes, field_bytes: int, length: int) -> int:
    _check_width(blob, field_bytes)
    total_bits = field_bytes * 8
    if not 0 <= length <= total_bits:
        raise ValueError(f"length {length} out of range [0, {total_bits}]")
    value = int.from_bytes(blob, byteorder="big")
    return value & ((1 << length) - 1)


def top_bits_nspace(blob: bytes, curve: str, length: int) -> int:
    if curve not in CURVE_ORDER:
        raise ValueError(f"unknown curve {curve!r}: not in the frozen curve maps")
    field_bytes = CURVE_FIELD_BYTES[curve]
    _check_width(blob, field_bytes)
    bitlen_n = CURVE_ORDER[curve].bit_length()
    if not 0 <= length <= bitlen_n:
        raise ValueError(f"length {length} out of range [0, {bitlen_n}] (bitlen_n)")
    value = int.from_bytes(blob, byteorder="big")
    return value >> (bitlen_n - length)


def igo_constant(curve: str, m: int) -> int:
    if curve != SECP256K1:
        raise ValueError(
            f"igo_constant is defined only for secp256k1 (the 2^256 < n "
            f"invariant); refusing to compute a degenerate constant for {curve!r}",
        )
    if m < 0:
        raise ValueError(f"igo multiplier m must be non-negative, got {m}")
    n = CURVE_ORDER[SECP256K1]
    return (m * (1 << 256)) % n


def _nspace_scalar(blob: bytes, curve: str) -> tuple[int, int]:
    if curve not in CURVE_ORDER:
        raise ValueError(f"unknown curve {curve!r}: not in the frozen curve maps")
    field_bytes = CURVE_FIELD_BYTES[curve]
    _check_width(blob, field_bytes)
    value = int.from_bytes(blob, byteorder="big")
    n = CURVE_ORDER[curve]
    if not 0 <= value < n:
        raise ValueError(
            f"nonce value {value} is not in n-space [0, n) for {curve!r} "
            f"(n has {n.bit_length()} bits); refusing to render a non-scalar",
        )
    return value, n.bit_length()


def nonce_bits_nspace(blob: bytes, curve: str) -> str:
    value, width = _nspace_scalar(blob, curve)
    return format(value, f"0{width}b")


def nonce_value_nspace(blob: bytes, curve: str) -> tuple[bytes, int]:
    value, width = _nspace_scalar(blob, curve)
    nbytes = (width + 7) // 8
    return (value << (nbytes * 8 - width)).to_bytes(nbytes, "big"), width
