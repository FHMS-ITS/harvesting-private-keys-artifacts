from functools import cache

from analysis.bundle.curves import CURVE_FIELD_BYTES, SECP256K1
from analysis.correlations.targets import Target
from analysis.nspace import igo_constant, nonce_value_nspace

_M_MIN = 1
_M_MAX = 32

TARGET_NAME = "igo"

IGO_TAIL_BITS = 136


@cache
def targets(curve: str) -> tuple[Target, ...]:
    if curve != SECP256K1:
        return ()
    field_bytes = CURVE_FIELD_BYTES[curve]
    out: list[Target] = []
    for m in range(_M_MIN, _M_MAX + 1):
        constant = igo_constant(curve, m)
        if constant.bit_length() > IGO_TAIL_BITS:
            raise ValueError(
                f"igo constant m={m} is {constant.bit_length()} bits, exceeds the "
                f"{IGO_TAIL_BITS}-bit tail width",
            )
        value, width = nonce_value_nspace(constant.to_bytes(field_bytes, "big"), curve)
        out.append(
            Target(
                name=TARGET_NAME,
                input_name=None,
                value=value,
                width_bits=width,
                tail_value=constant.to_bytes(IGO_TAIL_BITS // 8, "big"),
                tail_width_bits=IGO_TAIL_BITS,
            )
        )
    return tuple(out)
