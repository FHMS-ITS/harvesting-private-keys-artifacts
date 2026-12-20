from analysis.bundle.curves import (
    BRAINPOOL_P256R1,
    BRAINPOOL_P384R1,
    BRAINPOOL_P512R1,
    EDWARDS448,
    EDWARDS25519,
    SECP256K1,
    SECP256R1,
    SECP384R1,
    SECP521R1,
)


class SeedDecodeError(ValueError):
    pass


_CURVE_BY_CODE: dict[int, str] = {
    1: SECP256K1,
    2: SECP256R1,
    3: SECP384R1,
    4: SECP521R1,
    5: BRAINPOOL_P256R1,
    6: BRAINPOOL_P384R1,
    7: BRAINPOOL_P512R1,
    8: EDWARDS25519,
    9: EDWARDS448,
}


def curve_name(code: int) -> str:
    name = _CURVE_BY_CODE.get(code)
    if name is None:
        raise SeedDecodeError(f"unrecognised curve code {code!r} (not a proto Curve 1..9)")
    return name


_CURVE_CODE_BY_NAME: dict[str, int] = {name: code for code, name in _CURVE_BY_CODE.items()}

_ALGO_BY_CODE: dict[int, str] = {1: "ecdsa", 2: "schnorr", 3: "eddsa"}
_ALGO_CODE_BY_NAME: dict[str, int] = {name: code for code, name in _ALGO_BY_CODE.items()}


def curve_code(name: str) -> int:
    code = _CURVE_CODE_BY_NAME.get(name)
    if code is None:
        raise SeedDecodeError(
            f"unrecognised curve name {name!r} (not one of {sorted(_CURVE_CODE_BY_NAME)})"
        )
    return code


def algo_code(name: str) -> int:
    code = _ALGO_CODE_BY_NAME.get(name)
    if code is None:
        raise SeedDecodeError(
            f"unrecognised algo name {name!r} (not one of {sorted(_ALGO_CODE_BY_NAME)})"
        )
    return code
