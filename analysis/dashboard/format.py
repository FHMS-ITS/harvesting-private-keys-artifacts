from __future__ import annotations

from dataclasses import dataclass

from markupsafe import Markup

from analysis.bundle.curves import BIAS_CLASSES, CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.classification.classify import (
    CLASS_CROSS_KEY_REUSE,
    CLASS_HNP,
    CLASS_INTRA_KEY_REUSE,
    CLASS_K_EQUAL_D,
    CLASS_K_EQUAL_H,
    CLASS_K_EQUAL_QX,
    CLASS_K_EQUAL_QY,
    CLASS_SMALL_NONCE,
    CLASS_SMALL_PRIVATEKEY,
    DUPLICATE_NONCE,
    K_EQUAL_D,
    K_EQUAL_QX,
    K_EQUAL_QY,
    NONCE_IS_HASH,
    SHARED_NONCE,
    SMALL_NONCE,
    SMALL_PRIVATEKEY,
)
from analysis.nspace import nonce_bits_nspace

_BIAS_CLASSES: frozenset[str] = frozenset(BIAS_CLASSES)

_HNP = "hnp"
CAUSE_NAMES: dict[int, str] = {
    CLASS_HNP: _HNP,
    CLASS_INTRA_KEY_REUSE: DUPLICATE_NONCE,
    CLASS_K_EQUAL_D: K_EQUAL_D,
    CLASS_CROSS_KEY_REUSE: SHARED_NONCE,
    CLASS_SMALL_NONCE: SMALL_NONCE,
    CLASS_K_EQUAL_H: NONCE_IS_HASH,
    CLASS_K_EQUAL_QX: K_EQUAL_QX,
    CLASS_K_EQUAL_QY: K_EQUAL_QY,
    CLASS_SMALL_PRIVATEKEY: SMALL_PRIVATEKEY,
}

ALGO_NAMES: dict[int, str] = {1: "ecdsa", 2: "schnorr", 3: "eddsa"}

_HEX_KEEP = 10


def cause_name(class_code: int) -> str:
    try:
        return CAUSE_NAMES[class_code]
    except KeyError:
        raise ValueError(f"unknown break-class code {class_code!r} (not 1..9)") from None


def algo_name(algo_code: int) -> str:
    try:
        return ALGO_NAMES[algo_code]
    except KeyError:
        raise ValueError(f"unknown algo code {algo_code!r} (not 1..3)") from None


def hexstr(value: bytes | None) -> str:
    return value.hex() if value else ""


def truncate_hex(value: bytes | None, keep: int = _HEX_KEEP) -> str:
    full = hexstr(value)
    if len(full) <= 2 * keep:
        return full
    return f"{full[:keep]}…{full[-keep:]}"


def cause_tag(bias_class: str) -> str:
    if bias_class not in _BIAS_CLASSES:
        raise ValueError(f"unknown bias-class slug {bias_class!r} (not in BIAS_CLASSES)")
    return bias_class.replace("-", " ")


def bias_size_label(bias_size: int | None) -> str:
    return f"{bias_size}b" if bias_size is not None else ""


@dataclass(frozen=True)
class AlignView:
    nonce_hex: Markup
    length_bits: int
    flipped: bool
    nonce_offset_bits: int
    target_offset_bits: int
    target_hex: Markup | None = None


def align_view(  # noqa: PLR0913
    *,
    nonce: bytes,
    curve: str,
    flipped: bool,
    nonce_offset_bits: int,
    length_bits: int,
    target_offset_bits: int = 0,
    target_bits: str | None = None,
) -> AlignView:
    n = CURVE_ORDER[curve]
    field_bytes = CURVE_FIELD_BYTES[curve]
    k = int.from_bytes(nonce, "big")
    value = (n - k) % n if flipped else k
    nonce_bits = nonce_bits_nspace(value.to_bytes(field_bytes, "big"), curve)

    if target_bits is None:
        nonce_hex: Markup = _hex_with_run(nonce_bits, nonce_offset_bits, length_bits)
        target_hex: Markup | None = None
    else:
        nonce_nibble = nonce_offset_bits // 4
        target_nibble = target_offset_bits // 4
        nonce_hex = _pad(target_nibble - nonce_nibble) + _hex_with_run(
            nonce_bits, nonce_offset_bits, length_bits
        )
        target_hex = _pad(nonce_nibble - target_nibble) + _hex_with_run(
            target_bits, target_offset_bits, length_bits
        )

    return AlignView(
        nonce_hex=nonce_hex,
        length_bits=length_bits,
        flipped=flipped,
        nonce_offset_bits=nonce_offset_bits,
        target_offset_bits=target_offset_bits,
        target_hex=target_hex,
    )


def _pad(nibbles: int) -> Markup:
    return Markup("{}").format(" " * max(0, nibbles))


def _hex_with_run(bits: str, offset_bits: int, length_bits: int) -> Markup:
    padded = bits + "0" * (-len(bits) % 4)
    nibbles = [f"{int(padded[i : i + 4], 2):x}" for i in range(0, len(padded), 4)]
    if length_bits <= 0:
        return Markup("").join(nibbles)
    start = offset_bits // 4
    end = min((offset_bits + length_bits - 1) // 4, len(nibbles) - 1)
    pre = "".join(nibbles[:start])
    run = "".join(nibbles[start : end + 1])
    post = "".join(nibbles[end + 1 :])
    return Markup("{}<mark>{}</mark>{}").format(pre, run, post)


def cause_badge(class_code: int) -> str:
    return f"badge-cause-{cause_name(class_code)}"


def bias_badge(bias_class: str) -> str:
    return f"badge-bias-{bias_class}"
