from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass

log = logging.getLogger(__name__)

_CARDANO_BYRON_GENESIS_UNIX = 1506203091
_CARDANO_BYRON_SLOT_SECONDS = 20
_CARDANO_SHELLEY_START_SLOT = 4492800
_CARDANO_SHELLEY_START_UNIX = 1596059091


class TemporalError(Exception):
    pass


@dataclass(frozen=True)
class TemporalSpec:
    unix_time_key: str | None
    height_key: str | None
    slot_from_time: bool = False


_SOURCE_TEMPORAL: dict[str, TemporalSpec] = {
    "bitcoin": TemporalSpec(unix_time_key="t", height_key="blk"),
    "eth-mainnet": TemporalSpec(unix_time_key=None, height_key="blk"),
    "eth-gnosis": TemporalSpec(unix_time_key=None, height_key="blk"),
    "solana": TemporalSpec(unix_time_key=None, height_key="s"),
    "cardano": TemporalSpec(unix_time_key="ts", height_key=None, slot_from_time=True),
    "dnssec": TemporalSpec(unix_time_key=None, height_key=None),
}

_SPECLESS_SOURCES: frozenset[str] = frozenset({"@pooled"})

_warned_missing_temporal_spec: set[str] = set()


def cardano_slot_from_unixtime(ts: int) -> int:
    if ts >= _CARDANO_SHELLEY_START_UNIX:
        return _CARDANO_SHELLEY_START_SLOT + (ts - _CARDANO_SHELLEY_START_UNIX)
    return (ts - _CARDANO_BYRON_GENESIS_UNIX) // _CARDANO_BYRON_SLOT_SECONDS


def _parse_int(value: object, source: str, key: str) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise TemporalError(
            f"source {source!r} metadata {key!r}={value!r} is not an integer",
        ) from exc


def signature_temporal(
    source: str, metadata: Mapping[str, object] | None
) -> tuple[int | None, int | None]:
    spec = _SOURCE_TEMPORAL.get(source)
    if spec is None:
        if source not in _SPECLESS_SOURCES and source not in _warned_missing_temporal_spec:
            _warned_missing_temporal_spec.add(source)
            log.warning(
                "source %r has no temporal spec in analysis.analyze.temporal._SOURCE_TEMPORAL; its "
                "signatures get (block_time, block_height) = (None, None) — no temporal placement. "
                "Add a TemporalSpec for it if it carries per-signature block time/height.",
                source,
            )
        return None, None
    md = metadata or {}
    block_time = (
        _parse_int(md.get(spec.unix_time_key), source, spec.unix_time_key)
        if spec.unix_time_key
        else None
    )
    height = (
        _parse_int(md.get(spec.height_key), source, spec.height_key) if spec.height_key else None
    )
    if height is None and spec.slot_from_time and block_time is not None:
        height = cardano_slot_from_unixtime(block_time)
    return block_time, height


__all__ = ["TemporalError", "TemporalSpec", "cardano_slot_from_unixtime", "signature_temporal"]
