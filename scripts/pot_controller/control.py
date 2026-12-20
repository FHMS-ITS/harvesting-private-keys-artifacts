from __future__ import annotations

import enum
import math
from dataclasses import dataclass


class Regime(enum.Enum):
    FILL = "fill"
    HOLD = "hold"
    DRAIN = "drain"
    HIGHWATER = "highwater"


@dataclass(frozen=True)
class Bounds:
    rate_floor: float
    rate_ceiling: float
    rate_min: float
    q_target: float
    q_highwater: float
    kp: float
    kd: float
    highwater_cut: float


@dataclass(frozen=True)
class Signals:
    ready: float
    unacked: float
    drain: float
    capacity: float
    dqdt: float


@dataclass(frozen=True)
class RateDecision:
    rate: float
    regime: Regime


def _clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


def _regime(ready: float, b: Bounds) -> Regime:
    band = 0.05 * b.q_target
    if ready < b.q_target - band:
        return Regime.FILL
    if ready > b.q_target + band:
        return Regime.DRAIN
    return Regime.HOLD


def next_rate(sig: Signals, bounds: Bounds) -> RateDecision:
    b = bounds
    if sig.ready > b.q_highwater:
        rate = _clamp(sig.drain * b.highwater_cut, b.rate_min, b.rate_ceiling)
        regime = Regime.HIGHWATER
    else:
        raw = sig.capacity + b.kp * (b.q_target - sig.ready) - b.kd * sig.dqdt
        rate = _clamp(raw, b.rate_floor, b.rate_ceiling)
        regime = _regime(sig.ready, b)
    if not math.isfinite(rate):
        raise ValueError(f"control law produced a non-finite rate {rate!r}")
    return RateDecision(rate=rate, regime=regime)
