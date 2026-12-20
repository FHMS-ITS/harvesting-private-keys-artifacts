from __future__ import annotations

import json
from dataclasses import dataclass

CLASS_HNP = 1
CLASS_INTRA_KEY_REUSE = 2
CLASS_K_EQUAL_D = 3
CLASS_CROSS_KEY_REUSE = 4
CLASS_SMALL_NONCE = 5
CLASS_K_EQUAL_H = 6
CLASS_K_EQUAL_QX = 7
CLASS_K_EQUAL_QY = 8
CLASS_SMALL_PRIVATEKEY = 9

SCHEMA_VERSION = 1

AS_IS = "as_is"
NEGATED = "negated"

_MATCHED_PARAM: dict[int, dict[str, bool]] = {
    CLASS_INTRA_KEY_REUSE: {"intra_key_reuse": True},
    CLASS_CROSS_KEY_REUSE: {"cross_key_reuse": True},
    CLASS_K_EQUAL_D: {"k_eq_d": True},
    CLASS_K_EQUAL_H: {"k_eq_h": True},
    CLASS_SMALL_NONCE: {"small_nonce": True},
    CLASS_K_EQUAL_QX: {"k_eq_qx": True},
    CLASS_K_EQUAL_QY: {"k_eq_qy": True},
}


@dataclass(frozen=True)
class ReplaySig:
    r: bytes
    msg_hash: bytes
    orientation: str


def _sig_objs(sigs: list[ReplaySig]) -> list[dict[str, str]]:
    out = []
    for s in sigs:
        if s.orientation not in {AS_IS, NEGATED}:
            raise ValueError(
                f"replay orientation must be {AS_IS!r}/{NEGATED!r}, got {s.orientation!r}"
            )
        out.append({"r": s.r.hex(), "msg_hash": s.msg_hash.hex(), "orientation": s.orientation})
    return out


def hnp_replay(
    curve: int,
    algo: int,
    sigs: list[ReplaySig],
    window_offset: int,
    bias: dict[str, object],
    reduction: dict[str, object],
) -> dict[str, object]:
    return {
        "v": SCHEMA_VERSION,
        "class": CLASS_HNP,
        "curve": curve,
        "algo": algo,
        "signatures": _sig_objs(sigs),
        "window_offset": window_offset,
        "bias": bias,
        "reduction": reduction,
    }


def degenerate_replay(
    class_: int, curve: int, algo: int, sigs: list[ReplaySig]
) -> dict[str, object]:
    matched = _MATCHED_PARAM.get(class_)
    if matched is None:
        raise ValueError(f"class {class_} is not a degenerate cause (no matched_param marker)")
    return {
        "v": SCHEMA_VERSION,
        "class": class_,
        "curve": curve,
        "algo": algo,
        "signatures": _sig_objs(sigs),
        "matched_param": matched,
    }


def to_json(blob: dict[str, object]) -> str:
    return json.dumps(blob, separators=(",", ":"))
