from __future__ import annotations

from collections.abc import Mapping, Sequence

from analysis.analyze.errors import NormalizedConflictError, ReplayBlobError
from analysis.classification.classify import (
    AS_IS,
    CLASS_HNP,
    NEGATED,
    KeyEvidence,
    SigEvidence,
    WinningWindowSig,
)

_SCHEMA_VERSION = 1
_ORIENTATIONS = frozenset({AS_IS, NEGATED})
_BIAS_FIELDS = ("bias_type", "bias_position", "bias_size")


def parse_replay_blob(
    blob: Mapping[str, object] | None, *, break_class: int
) -> tuple[tuple[WinningWindowSig, ...], dict[str, int] | None, int | None]:
    if blob is None:
        return (), None, None
    if not isinstance(blob, Mapping):
        raise ReplayBlobError(f"replay blob must be a JSON object, got {type(blob).__name__}")
    if blob.get("v") != _SCHEMA_VERSION:
        raise ReplayBlobError(f"replay blob v must be {_SCHEMA_VERSION}, got {blob.get('v')!r}")
    inner_class = blob.get("class")
    if inner_class != break_class:
        raise ReplayBlobError(
            f"replay blob class {inner_class!r} != row class {break_class!r}",
        )
    if break_class == CLASS_HNP:
        if blob.get("bias") is None:
            return (), None, None
        window = _parse_signatures(blob.get("signatures"))
        provenance = _parse_bias(blob.get("bias"))
        window_offset = _parse_window_offset(blob.get("window_offset"))
        return window, provenance, window_offset
    return (), None, None


def _parse_window_offset(raw: object) -> int | None:
    if raw is None:
        return None
    if not isinstance(raw, int) or isinstance(raw, bool):
        raise ReplayBlobError(f"HNP replay blob window_offset must be an integer, got {raw!r}")
    return raw


def _parse_signatures(raw: object) -> tuple[WinningWindowSig, ...]:
    if not isinstance(raw, Sequence) or isinstance(raw, str | bytes) or not raw:
        raise ReplayBlobError("replay blob signatures must be a non-empty array")
    out: list[WinningWindowSig] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            raise ReplayBlobError(f"replay signatures[{i}] must be an object")
        orientation = entry.get("orientation")
        if orientation not in _ORIENTATIONS:
            raise ReplayBlobError(
                f"replay signatures[{i}] orientation must be one of "
                f"{sorted(_ORIENTATIONS)}, got {orientation!r}",
            )
        out.append(
            WinningWindowSig(
                r=_hex_field(entry.get("r"), f"signatures[{i}].r"),
                msg_hash=_hex_field(entry.get("msg_hash"), f"signatures[{i}].msg_hash"),
                orientation=orientation,
            )
        )
    return tuple(out)


def _parse_bias(raw: object) -> dict[str, int]:
    if not isinstance(raw, Mapping):
        raise ReplayBlobError("HNP replay blob must carry a bias object")
    provenance: dict[str, int] = {}
    for name in _BIAS_FIELDS:
        value = raw.get(name)
        if not isinstance(value, int) or isinstance(value, bool):
            raise ReplayBlobError(f"HNP bias.{name} must be an integer, got {value!r}")
        provenance[name] = value
    return provenance


def _hex_field(value: object, where: str) -> bytes:
    if not isinstance(value, str):
        raise ReplayBlobError(f"replay {where} must be a hex string, got {type(value).__name__}")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise ReplayBlobError(f"replay {where} is not valid hex: {value!r}") from exc


def resolve_normalized(
    sig_sources: Sequence[str], normalized_by_source: Mapping[str, bool]
) -> bool:
    values: set[bool] = set()
    for source in sig_sources:
        if source not in normalized_by_source:
            raise NormalizedConflictError(f"source {source!r} missing from bn.sources")
        values.add(normalized_by_source[source])
    if len(values) != 1:
        raise NormalizedConflictError(
            f"constituent sources disagree on normalized: {sorted(sig_sources)} -> {values}",
        )
    return next(iter(values))


def build_key_evidence(
    *,
    curve: str,
    algo: int,
    recovered_key: bytes,
    pubkey: bytes,
    normalized: bool,
    break_class: int,
    sigs: Sequence[SigEvidence],
    replay_blob: Mapping[str, object] | None,
    floor_bits: int,
) -> tuple[KeyEvidence, int | None]:
    window, provenance, window_offset = parse_replay_blob(replay_blob, break_class=break_class)
    evidence = KeyEvidence(
        curve=curve,
        algo=algo,
        recovered_key=recovered_key,
        pubkey=pubkey,
        normalized=normalized,
        break_class=break_class,
        sigs=tuple(sigs),
        winning_window=window,
        bias_provenance=provenance,
        floor_bits=floor_bits,
    )
    return evidence, window_offset
