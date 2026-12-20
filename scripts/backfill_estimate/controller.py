from __future__ import annotations

from dataclasses import dataclass


class RateError(Exception):
    pass


@dataclass
class StageDrain:
    stage: str
    items: int
    rate_per_sec: float
    wall_hours: float


@dataclass
class ControllerReport:
    stages: list[StageDrain]
    binding: StageDrain


def _require_rate(name: str, rate: float | None) -> float:
    if rate is None:
        raise RateError(f"--{name}-rate is required (measured throughput; no default)")
    if rate <= 0:
        raise RateError(f"--{name}-rate must be > 0, got {rate}")
    return float(rate)


def bottleneck(
    total_signatures: int,
    firing_pubkeys: int,
    total_attempts: int,
    ingest_rate: float | None,
    relay_rate: float | None,
    result_rate: float | None,
) -> ControllerReport:
    ingest = _require_rate("ingest", ingest_rate)
    relay = _require_rate("relay", relay_rate)
    result = _require_rate("result", result_rate)
    stages = [
        StageDrain("ingest", total_signatures, ingest, total_signatures / ingest / 3600.0),
        StageDrain("relay", firing_pubkeys, relay, firing_pubkeys / relay / 3600.0),
        StageDrain("result_handler", total_attempts, result, total_attempts / result / 3600.0),
    ]
    binding = max(stages, key=lambda s: s.wall_hours)
    return ControllerReport(stages=stages, binding=binding)
