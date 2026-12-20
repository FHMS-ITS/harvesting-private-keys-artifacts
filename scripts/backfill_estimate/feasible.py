from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path

BIAS_TYPE_ZERO = 1
BIAS_TYPE_COMMON = 2
BIAS_POSITION_PREFIX = 1
BIAS_POSITION_SUFFIX = 2
POSITION_OFFSET_BASE = 1000

NBITS = {
    "SECP256K1": 256,
    "SECP256R1": 256,
    "SECP384R1": 384,
    "SECP521R1": 521,
    "BRAINPOOLP256R1": 256,
    "BRAINPOOLP384R1": 384,
    "BRAINPOOLP512R1": 512,
    "EDWARDS25519": 253,
    "EDWARDS448": 446,
}

REDUCTIONS = ("flatter", "lll", "bkz")

WEIERSTRASS_CURVES = frozenset({
    "SECP256K1",
    "SECP256R1",
    "SECP384R1",
    "SECP521R1",
    "BRAINPOOLP256R1",
    "BRAINPOOLP384R1",
    "BRAINPOOLP512R1",
})
EDWARDS_CURVES = frozenset({"EDWARDS25519", "EDWARDS448"})
ALGOS = ("ECDSA", "SCHNORR", "EDDSA")
MIN_BIAS_FLOOR = 4


def is_edwards(curve: str) -> bool:
    return curve in EDWARDS_CURVES


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Cell:
    bias_type: int
    bias_position: int
    bias_size: int
    signature_count: int
    normalized: bool
    eliminate_alpha: bool


@dataclass(frozen=True)
class ClassLoss:
    bias_loss: float
    min_bias: int


END_CLASS_KEYS = {
    "zero_prefix": (BIAS_TYPE_ZERO, BIAS_POSITION_PREFIX, False),
    "zero_suffix": (BIAS_TYPE_ZERO, BIAS_POSITION_SUFFIX, False),
    "common_prefix": (BIAS_TYPE_COMMON, BIAS_POSITION_PREFIX, False),
    "common_suffix": (BIAS_TYPE_COMMON, BIAS_POSITION_SUFFIX, False),
    "zero_prefix_normalized": (BIAS_TYPE_ZERO, BIAS_POSITION_PREFIX, True),
    "zero_suffix_normalized": (BIAS_TYPE_ZERO, BIAS_POSITION_SUFFIX, True),
}


@dataclass(frozen=True)
class ResolvedCurve:
    nbits: int
    reduction: str
    reduction_params: dict
    end: dict
    offset_step: int
    offset_zero: ClassLoss | None
    offset_common: ClassLoss | None


def count_floor(bias_type: int) -> int:
    if bias_type == BIAS_TYPE_ZERO:
        return 2
    if bias_type == BIAS_TYPE_COMMON:
        return 3
    raise ConfigError(f"unknown bias_type code {bias_type}")


def count_for_bias(bias_loss: float, nbits: int, bias_type: int, bias_size: int) -> int:
    base = math.ceil(float(nbits) / (float(bias_size) - bias_loss))
    if bias_type == BIAS_TYPE_COMMON:
        base += 1
    return max(count_floor(bias_type), base)


def cap_count(bias_loss: float, nbits: int, bias_type: int, min_bias: int) -> int:
    return count_for_bias(bias_loss, nbits, bias_type, min_bias)


def bias_size_upper(nbits: int, min_bias: int, bias_position: int) -> int:
    if bias_position > POSITION_OFFSET_BASE:
        offset = bias_position - POSITION_OFFSET_BASE
        geometry_cap = nbits - offset - 1
    else:
        geometry_cap = nbits - 2
    return max(min_bias, geometry_cap)


def centering_for(bias_type: int, bias_position: int, row_normalized: bool) -> bool:
    return (
        bias_type == BIAS_TYPE_ZERO
        and bias_position in {BIAS_POSITION_PREFIX, BIAS_POSITION_SUFFIX}
        and not row_normalized
    )


def reconcile_orientation_for(bias_type: int, bias_position: int, source_normalized: bool) -> bool:
    return (
        bias_type == BIAS_TYPE_COMMON
        and bias_position in {BIAS_POSITION_PREFIX, BIAS_POSITION_SUFFIX}
        and source_normalized
    )


_KNOWN_TOP = {"curves"}
_KNOWN_CURVE = {"reduction", "reduction_params", "algos"}
_KNOWN_ALGO = {"end", "offset"}
_KNOWN_CLASS = {"bias_loss", "min_bias"}
_KNOWN_OFFSET = {"step", "zero", "common"}


def _reject_unknown(obj: dict, known: set, where: str) -> None:
    extra = set(obj) - known
    if extra:
        raise ConfigError(f"{where}: unknown field(s) {sorted(extra)}")


def _resolve_class(spec, where: str) -> ClassLoss:
    if not isinstance(spec, dict):
        raise ConfigError(f"{where}: must be a JSON object")
    _reject_unknown(spec, _KNOWN_CLASS, where)
    bias_loss = spec.get("bias_loss")
    min_bias = spec.get("min_bias")
    if bias_loss is None or min_bias is None:
        raise ConfigError(f"{where}: bias_loss and min_bias are both required")
    if not isinstance(bias_loss, (int, float)) or isinstance(bias_loss, bool):
        raise ConfigError(f"{where}: bias_loss must be a number")
    if not isinstance(min_bias, int) or isinstance(min_bias, bool):
        raise ConfigError(f"{where}: min_bias must be an integer")
    return ClassLoss(bias_loss=float(bias_loss), min_bias=min_bias)


def _check_class(loss: ClassLoss, bias_type: int, nbits: int, where: str):
    if loss.min_bias < MIN_BIAS_FLOOR:
        raise ConfigError(
            f"{where}: min_bias {loss.min_bias} below the {MIN_BIAS_FLOOR}-bit recovery floor"
        )
    if loss.bias_loss < 0 or loss.bias_loss >= float(loss.min_bias):
        raise ConfigError(
            f"{where}: bias_loss {loss.bias_loss} must satisfy "
            f"0 <= bias_loss < min_bias {loss.min_bias} (pole)"
        )
    cap = cap_count(loss.bias_loss, nbits, bias_type, loss.min_bias)
    if cap > nbits:
        raise ConfigError(
            f"{where}: min_bias {loss.min_bias} breakover {cap} exceeds nbits {nbits}"
        )


class Config:
    def __init__(self, raw: dict):
        self._raw = raw

    @classmethod
    def load_bytes(cls, b: bytes) -> Config:
        try:
            raw = json.loads(b)
        except json.JSONDecodeError as e:
            raise ConfigError(f"parse attack-params config: {e}") from e
        if not isinstance(raw, dict):
            raise ConfigError("config must be a JSON object")
        _reject_unknown(raw, _KNOWN_TOP, "config")
        curves = raw.get("curves")
        if not isinstance(curves, dict):
            raise ConfigError("curves is required and must be a JSON object")
        cfg = cls(raw)
        cfg._validate()
        return cfg

    @classmethod
    def load_path(cls, path: str) -> Config:
        return cls.load_bytes(Path(path).read_bytes())

    def _validate(self) -> None:
        for cname, cs in self._raw["curves"].items():
            _validate_curve(cname, cs)

    def resolve(self, curve: str, algo: str) -> ResolvedCurve:
        if curve not in NBITS:
            raise ConfigError(f"unknown curve {curve!r}")
        if algo not in ALGOS:
            raise ConfigError(f"unknown algo {algo!r}")
        nbits = NBITS[curve]
        cs = self._raw["curves"].get(curve)
        if cs is None:
            return ResolvedCurve(
                nbits=nbits,
                reduction="",
                reduction_params={},
                end={},
                offset_step=0,
                offset_zero=None,
                offset_common=None,
            )
        as_ = cs.get("algos", {}).get(algo)
        if as_ is None:
            return ResolvedCurve(
                nbits=nbits,
                reduction=cs["reduction"],
                reduction_params=cs["reduction_params"],
                end={},
                offset_step=0,
                offset_zero=None,
                offset_common=None,
            )
        end: dict = {}
        for key_name, key in END_CLASS_KEYS.items():
            spec = as_.get("end", {}).get(key_name)
            if spec is not None:
                end[key] = ClassLoss(bias_loss=float(spec["bias_loss"]), min_bias=spec["min_bias"])
        offset_step = 0
        offset_zero = None
        offset_common = None
        off = as_.get("offset")
        if off is not None:
            offset_step = off["step"]
            z = off.get("zero")
            if z is not None:
                offset_zero = ClassLoss(bias_loss=float(z["bias_loss"]), min_bias=z["min_bias"])
            cm = off.get("common")
            if cm is not None:
                offset_common = ClassLoss(bias_loss=float(cm["bias_loss"]), min_bias=cm["min_bias"])
        return ResolvedCurve(
            nbits=nbits,
            reduction=cs["reduction"],
            reduction_params=cs["reduction_params"],
            end=end,
            offset_step=offset_step,
            offset_zero=offset_zero,
            offset_common=offset_common,
        )


def _validate_pairing(curve: str, algo: str) -> None:
    if is_edwards(curve):
        if algo != "EDDSA":
            raise ConfigError(f"curve {curve} (Edwards) supports only EDDSA, not {algo} ")
        return
    if algo == "EDDSA":
        raise ConfigError(f"curve {curve} (Weierstrass) supports only ECDSA/SCHNORR, not EDDSA")


def _validate_reduction(reduction: str, params, cname: str) -> None:
    if reduction not in REDUCTIONS:
        raise ConfigError(f"curve {cname}: unknown reduction {reduction!r}")
    if not isinstance(params, dict):
        raise ConfigError(f"curve {cname}: reduction_params must be a JSON object")
    if reduction == "bkz":
        bs = params.get("block_size")
        if not isinstance(bs, int) or isinstance(bs, bool) or bs <= 0:
            raise ConfigError(
                f"curve {cname}: bkz reduction_params requires a positive integer block_size"
            )


def _validate_curve(cname: str, cs) -> None:
    if cname not in NBITS:
        raise ConfigError(f"curves: unknown curve {cname!r}")
    if not isinstance(cs, dict):
        raise ConfigError(f"curve {cname}: must be a JSON object")
    _reject_unknown(cs, _KNOWN_CURVE, f"curve {cname}")
    if "reduction" not in cs or "reduction_params" not in cs:
        raise ConfigError(f"curve {cname}: reduction and reduction_params are required")
    _validate_reduction(cs["reduction"], cs["reduction_params"], cname)
    algos = cs.get("algos")
    if not isinstance(algos, dict):
        raise ConfigError(f"curve {cname}: algos is required and must be a JSON object")
    nbits = NBITS[cname]
    for aname, as_ in algos.items():
        _validate_algo(cname, aname, as_, nbits)


def _validate_algo(cname: str, aname: str, as_, nbits: int) -> None:
    if aname not in ALGOS:
        raise ConfigError(f"curve {cname}: unknown algo {aname!r}")
    if not isinstance(as_, dict):
        raise ConfigError(f"curve {cname} algo {aname}: must be a JSON object")
    _reject_unknown(as_, _KNOWN_ALGO, f"curve {cname} algo {aname}")
    _validate_pairing(cname, aname)
    _validate_end(cname, aname, as_.get("end"), nbits)
    _validate_offset(cname, aname, as_.get("offset"), nbits)


def _validate_end(cname, aname, end, nbits) -> None:
    if end is None:
        return
    if not isinstance(end, dict):
        raise ConfigError(f"curve {cname} algo {aname} end: must be a JSON object")
    for key_name, spec in end.items():
        key = END_CLASS_KEYS.get(key_name)
        if key is None:
            raise ConfigError(f"curve {cname} algo {aname}: unknown end class {key_name!r}")
        bias_type, _pos, normalized = key
        if is_edwards(cname) and normalized:
            raise ConfigError(
                f"curve {cname} algo {aname}: EdDSA is raw-only; normalized class "
                f"{key_name!r} is not allowed"
            )
        where = f"curve {cname} algo {aname} {key_name}"
        loss = _resolve_class(spec, where)
        _check_class(loss, bias_type, nbits, where)


def _validate_offset(cname, aname, off, nbits) -> None:
    if off is None:
        return
    if not isinstance(off, dict):
        raise ConfigError(f"curve {cname} algo {aname} offset: must be a JSON object")
    _reject_unknown(off, _KNOWN_OFFSET, f"curve {cname} algo {aname} offset")
    step = off.get("step")
    if not isinstance(step, int) or isinstance(step, bool) or step <= 0:
        raise ConfigError(f"curve {cname} algo {aname} offset: step must be a positive integer")
    for label, key, bias_type in (
        ("offset.zero", "zero", BIAS_TYPE_ZERO),
        ("offset.common", "common", BIAS_TYPE_COMMON),
    ):
        spec = off.get(key)
        if spec is None:
            continue
        where = f"curve {cname} algo {aname} {label}"
        loss = _resolve_class(spec, where)
        _check_class(loss, bias_type, nbits, where)


def _add_class(
    out, rc, watermark, current_count, bias_type, bias_position, normalized, loss: ClassLoss
):
    eliminate_alpha = bias_position <= POSITION_OFFSET_BASE
    upper = bias_size_upper(rc.nbits, loss.min_bias, bias_position)
    seen: set[int] = set()
    for b in range(loss.min_bias, upper + 1):
        breakover = count_for_bias(loss.bias_loss, rc.nbits, bias_type, b)
        if breakover in seen:
            continue
        seen.add(breakover)
        if breakover <= watermark or breakover > current_count:
            continue
        out.append(
            Cell(
                bias_type=bias_type,
                bias_position=bias_position,
                bias_size=b,
                signature_count=breakover,
                normalized=normalized,
                eliminate_alpha=eliminate_alpha,
            )
        )


def _add_offset_grid(out, rc, watermark, current_count, bias_type, loss: ClassLoss):
    o = rc.offset_step
    while o < rc.nbits - loss.min_bias:
        _add_class(
            out, rc, watermark, current_count, bias_type, POSITION_OFFSET_BASE + o, False, loss
        )
        o += rc.offset_step


def feasible(
    rc: ResolvedCurve, source_normalized: bool, watermark: int, current_count: int
) -> list[Cell]:
    out: list[Cell] = []
    for pos in (BIAS_POSITION_PREFIX, BIAS_POSITION_SUFFIX):
        loss = rc.end.get((BIAS_TYPE_ZERO, pos, source_normalized))
        if loss is not None:
            _add_class(
                out, rc, watermark, current_count, BIAS_TYPE_ZERO, pos, source_normalized, loss
            )
    for pos in (BIAS_POSITION_PREFIX, BIAS_POSITION_SUFFIX):
        loss = rc.end.get((BIAS_TYPE_COMMON, pos, False))
        if loss is not None:
            _add_class(out, rc, watermark, current_count, BIAS_TYPE_COMMON, pos, False, loss)
    if rc.offset_step > 0:
        if rc.offset_zero is not None:
            _add_offset_grid(out, rc, watermark, current_count, BIAS_TYPE_ZERO, rc.offset_zero)
        if rc.offset_common is not None:
            _add_offset_grid(out, rc, watermark, current_count, BIAS_TYPE_COMMON, rc.offset_common)
    return out


def max_cap(rc: ResolvedCurve) -> int:
    sentinel = 1 << 20
    m = 0
    for normalized in (False, True):
        for c in feasible(rc, normalized, 0, sentinel):
            m = max(m, c.signature_count)
    return m


def _bool(b: bool) -> str:
    return "true" if b else "false"


def canonical_cell_string(cell: Cell, source_normalized: bool) -> str:
    bt = "zero" if cell.bias_type == BIAS_TYPE_ZERO else "common"
    if cell.bias_position == BIAS_POSITION_PREFIX:
        pos, off = "prefix", "-"
    elif cell.bias_position == BIAS_POSITION_SUFFIX:
        pos, off = "suffix", "-"
    elif cell.bias_position > POSITION_OFFSET_BASE:
        pos, off = "offset", str(cell.bias_position - POSITION_OFFSET_BASE)
    else:
        pos, off = f"bias_position={cell.bias_position}", "-"
    centering = centering_for(cell.bias_type, cell.bias_position, cell.normalized)
    reconcile = reconcile_orientation_for(cell.bias_type, cell.bias_position, source_normalized)
    return (
        f"{bt}|{pos}|{off}|{cell.bias_size}|{cell.signature_count}|"
        f"{_bool(cell.normalized)}|{_bool(cell.eliminate_alpha)}|{_bool(centering)}|{_bool(reconcile)}"
    )


def coord_dict(cell: Cell, source_normalized: bool) -> dict:
    bt = "zero" if cell.bias_type == BIAS_TYPE_ZERO else "common"
    if cell.bias_position == BIAS_POSITION_PREFIX:
        pos, off = "prefix", None
    elif cell.bias_position == BIAS_POSITION_SUFFIX:
        pos, off = "suffix", None
    elif cell.bias_position > POSITION_OFFSET_BASE:
        pos, off = "offset", cell.bias_position - POSITION_OFFSET_BASE
    else:
        raise ConfigError(f"unknown bias_position code {cell.bias_position}")
    return {
        "bias_type": bt,
        "bias_position": pos,
        "bias_offset": off,
        "bias_size": cell.bias_size,
        "signature_count": cell.signature_count,
        "normalized": cell.normalized,
        "eliminate_alpha": cell.eliminate_alpha,
        "centering": centering_for(cell.bias_type, cell.bias_position, cell.normalized),
        "reconcile_orientation": reconcile_orientation_for(
            cell.bias_type, cell.bias_position, source_normalized
        ),
    }


def cells_hash(cells: list[Cell], source_normalized: bool) -> tuple[int, str]:
    lines = sorted(canonical_cell_string(c, source_normalized) for c in cells)
    h = hashlib.sha256()
    for line in lines:
        h.update(line.encode())
        h.update(b"\n")
    return len(cells), h.hexdigest()
