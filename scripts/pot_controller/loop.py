from __future__ import annotations

import logging
import math
from dataclasses import dataclass

from pot_controller.config import Config
from pot_controller.control import Signals, next_rate
from pot_controller.signals import SignalsError
from pot_controller.writer import InvalidRate, WriteUnavailable

log = logging.getLogger("pot_controller")


@dataclass(frozen=True)
class Snapshot:
    rate: float
    drain: float
    capacity: float
    ready: float
    unacked: float
    regime: str
    error: bool
    degraded: bool
    ceiling_pinned: bool


def _ewma(prev: float | None, sample: float, dt: float, tau: float) -> float:
    if prev is None:
        return sample
    alpha = 1.0 - math.exp(-dt / tau)
    return alpha * sample + (1.0 - alpha) * prev


def _asym_ewma(prev: float, sample: float, dt: float, tau_up: float, tau_down: float) -> float:
    tau = tau_up if sample >= prev else tau_down
    return _ewma(prev, sample, dt, tau)


class Controller:
    def __init__(self, config: Config, signals, writer, metrics, clock, sleep):
        self._cfg = config
        self._signals = signals
        self._writer = writer
        self._metrics = metrics
        self._clock = clock
        self._sleep = sleep

        self._prev_rate = config.start_rate
        self._drain_ewma: float = config.start_rate
        self._capacity_ewma: float = config.start_rate
        self._dqdt_ewma: float | None = None
        self._prev_ready: float | None = None
        self._last_t: float | None = None
        self._pinned_ticks = 0
        self._stop = False

    def tick(self) -> Snapshot:
        now = self._clock()
        dt = self._cfg.t_ctrl if self._last_t is None else max(now - self._last_t, 1e-9)
        self._last_t = now

        try:
            raw = self._signals.sample()
        except SignalsError as e:
            return self._hold(str(e))

        b = self._cfg.bounds
        self._drain_ewma = _ewma(self._drain_ewma, raw.drain, dt, self._cfg.tau_drain)
        self._capacity_ewma = _asym_ewma(
            self._capacity_ewma, raw.drain, dt, self._cfg.tau_cap_up, self._cfg.tau_cap_down
        )
        dqdt_sample = 0.0 if self._prev_ready is None else (raw.ready - self._prev_ready) / dt
        self._dqdt_ewma = _ewma(self._dqdt_ewma, dqdt_sample, dt, self._cfg.tau_ready)
        self._prev_ready = raw.ready

        sig = Signals(
            ready=raw.ready,
            unacked=raw.unacked,
            drain=self._drain_ewma,
            capacity=self._capacity_ewma,
            dqdt=self._dqdt_ewma,
        )
        decision = next_rate(sig, b)

        degraded = not self._safe_write(decision.rate)
        pinned = self._update_escalation(decision.rate)
        self._prev_rate = decision.rate

        snap = Snapshot(
            rate=decision.rate,
            drain=self._drain_ewma,
            capacity=self._capacity_ewma,
            ready=raw.ready,
            unacked=raw.unacked,
            regime=decision.regime.value,
            error=False,
            degraded=degraded,
            ceiling_pinned=pinned,
        )
        self._metrics.publish(snap)
        return snap

    def run(self, max_ticks: int | None = None) -> None:
        n = 0
        while not self._stop and (max_ticks is None or n < max_ticks):
            self.tick()
            n += 1
            if self._stop or (max_ticks is not None and n >= max_ticks):
                break
            self._sleep(self._cfg.t_ctrl)

    def stop(self) -> None:
        self._stop = True

    def _hold(self, reason: str) -> Snapshot:
        b = self._cfg.bounds
        hold_rate = max(self._prev_rate, b.rate_floor)
        log.warning(
            "pot-controller: signals unavailable, holding rate=%.1f (%s)", hold_rate, reason
        )
        self._safe_write(hold_rate)
        self._prev_rate = hold_rate
        self._prev_ready = None
        snap = Snapshot(
            rate=hold_rate,
            drain=self._drain_ewma,
            capacity=self._capacity_ewma,
            ready=0.0,
            unacked=0.0,
            regime="hold",
            error=True,
            degraded=True,
            ceiling_pinned=self._pinned_ticks >= self._cfg.ceiling_pinned_ticks,
        )
        self._metrics.publish(snap)
        return snap

    def _safe_write(self, rate: float) -> bool:
        try:
            self._writer.write(rate, self._cfg.burst_seconds)
            return True
        except WriteUnavailable as e:
            log.warning("pot-controller: pot write unavailable, will retry next tick (%s)", e)
            return False
        except InvalidRate:
            log.exception("pot-controller: refusing to seed an invalid rate — fatal")
            raise

    def _update_escalation(self, rate: float) -> bool:
        b = self._cfg.bounds
        if rate >= b.rate_ceiling * 0.999:
            self._pinned_ticks += 1
        else:
            self._pinned_ticks = 0
        fired = self._pinned_ticks >= self._cfg.ceiling_pinned_ticks
        if fired and self._pinned_ticks == self._cfg.ceiling_pinned_ticks:
            log.error(
                "pot-controller: PINNED at the ceiling for %d ticks (rate=%.0f). The pot cannot "
                "raise emission further: either RATE_CEILING is too low, or the single-process "
                "bn-ingest-worker is the bottleneck — partition ingest_seq and run competing "
                "sig.ingest consumers rather than just raising the ceiling.",
                self._pinned_ticks,
                rate,
            )
        return fired
