from __future__ import annotations

import math
from dataclasses import dataclass

from pot_controller.control import Bounds

POT_KEY = "bn:extractor:shared-pot"

DEFAULT_REDIS_URL = "redis://shared-pot:6379"

_ENV_PREFIX = "BN_POT_CONTROLLER_"


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Config:
    prom_url: str
    redis_url: str
    prom_range: str
    bounds: Bounds
    start_rate: float
    burst_seconds: float
    t_ctrl: float
    tau_drain: float
    tau_ready: float
    tau_cap_up: float
    tau_cap_down: float
    ceiling_pinned_ticks: int
    metrics_addr: str
    io_timeout: float
    prefetch: int

    @classmethod
    def from_env(cls, env: dict[str, str]) -> Config:
        g = _Getter(env)

        rate_floor = g.req_float("RATE_FLOOR")
        rate_ceiling = g.req_float("RATE_CEILING")
        q_target = g.req_float("Q_TARGET")
        q_highwater = g.req_float("Q_HIGHWATER")

        bounds = Bounds(
            rate_floor=rate_floor,
            rate_ceiling=rate_ceiling,
            rate_min=g.opt_float("RATE_MIN", 1.0),
            q_target=q_target,
            q_highwater=q_highwater,
            kp=g.opt_float("KP", 0.02),
            kd=g.opt_float("KD", 0.0),
            highwater_cut=g.opt_float("HIGHWATER_CUT", 0.5),
        )

        cfg = cls(
            prom_url=g.req_str("PROM_URL"),
            redis_url=g.opt_str("REDIS_URL", DEFAULT_REDIS_URL),
            prom_range=g.opt_str("PROM_RANGE", "1m"),
            bounds=bounds,
            start_rate=g.opt_float("START_RATE", 5000.0),
            burst_seconds=g.opt_float("BURST_SECONDS", 1.0),
            t_ctrl=g.opt_float("T_CTRL", 30.0),
            tau_drain=g.opt_float("TAU_DRAIN", 60.0),
            tau_ready=g.opt_float("TAU_READY", 30.0),
            tau_cap_up=g.opt_float("TAU_CAP_UP", 10.0),
            tau_cap_down=g.opt_float("TAU_CAP_DOWN", 900.0),
            ceiling_pinned_ticks=g.opt_int("CEILING_PINNED_TICKS", 5),
            metrics_addr=g.opt_str("METRICS_ADDR", "0.0.0.0:9110"),
            io_timeout=g.opt_float("IO_TIMEOUT", 5.0),
            prefetch=g.opt_int("PREFETCH", 256),
        )
        _validate(cfg)
        return cfg


def _validate(cfg: Config) -> None:
    b = cfg.bounds
    if not (0.0 < b.rate_min <= b.rate_floor < b.rate_ceiling):
        raise ConfigError(
            "rates must satisfy 0 < RATE_MIN <= RATE_FLOOR < RATE_CEILING, got "
            f"min={b.rate_min} floor={b.rate_floor} ceiling={b.rate_ceiling}"
        )
    if not (0.0 < b.q_target < b.q_highwater):
        raise ConfigError(
            f"depths must satisfy 0 < Q_TARGET < Q_HIGHWATER, got "
            f"target={b.q_target} highwater={b.q_highwater}"
        )
    if not (b.rate_floor <= cfg.start_rate <= b.rate_ceiling):
        raise ConfigError(
            f"START_RATE must be within [RATE_FLOOR, RATE_CEILING], got start={cfg.start_rate} "
            f"floor={b.rate_floor} ceiling={b.rate_ceiling}"
        )
    if cfg.prefetch < 1:
        raise ConfigError(f"PREFETCH must be >= 1, got {cfg.prefetch}")
    if b.q_target < 2 * cfg.prefetch:
        raise ConfigError(
            f"Q_TARGET must be >= 2*PREFETCH (={2 * cfg.prefetch}) so the ingest slots "
            f"never idle, got {b.q_target} (PREFETCH={cfg.prefetch})"
        )
    if b.kp < 0 or b.kd < 0:
        raise ConfigError(f"gains must be >= 0, got kp={b.kp} kd={b.kd}")
    if not (0.0 < b.highwater_cut <= 1.0):
        raise ConfigError(f"HIGHWATER_CUT must be in (0, 1], got {b.highwater_cut}")
    for name, val in (
        ("BURST_SECONDS", cfg.burst_seconds),
        ("T_CTRL", cfg.t_ctrl),
        ("TAU_DRAIN", cfg.tau_drain),
        ("TAU_READY", cfg.tau_ready),
        ("TAU_CAP_UP", cfg.tau_cap_up),
        ("TAU_CAP_DOWN", cfg.tau_cap_down),
        ("IO_TIMEOUT", cfg.io_timeout),
    ):
        if val <= 0:
            raise ConfigError(f"{name} must be > 0, got {val}")
    if cfg.ceiling_pinned_ticks < 1:
        raise ConfigError(f"CEILING_PINNED_TICKS must be >= 1, got {cfg.ceiling_pinned_ticks}")
    _validate_host_port("METRICS_ADDR", cfg.metrics_addr)


def _validate_host_port(name: str, addr: str) -> None:
    host, sep, port = addr.rpartition(":")
    if not sep or not host:
        raise ConfigError(f"{_ENV_PREFIX + name} must be host:port, got {addr!r}")
    try:
        p = int(port)
    except ValueError as e:
        raise ConfigError(f"{_ENV_PREFIX + name} port must be an integer, got {addr!r}") from e
    if not (0 < p < 65536):
        raise ConfigError(f"{_ENV_PREFIX + name} port must be in 1..65535, got {p}")


class _Getter:
    def __init__(self, env: dict[str, str]):
        self._env = env

    def _raw(self, name: str) -> str | None:
        v = self._env.get(_ENV_PREFIX + name)
        if v is None:
            return None
        v = v.strip()
        return v if v else None

    def req_str(self, name: str) -> str:
        v = self._raw(name)
        if v is None:
            raise ConfigError(f"{_ENV_PREFIX + name} is required")
        return v

    def opt_str(self, name: str, default: str) -> str:
        v = self._raw(name)
        return default if v is None else v

    def req_float(self, name: str) -> float:
        return _to_float(name, self.req_str(name))

    def opt_float(self, name: str, default: float) -> float:
        v = self._raw(name)
        return default if v is None else _to_float(name, v)

    def opt_int(self, name: str, default: int) -> int:
        v = self._raw(name)
        if v is None:
            return default
        try:
            return int(v)
        except ValueError as e:
            raise ConfigError(f"{_ENV_PREFIX + name} must be an integer, got {v!r}") from e


def _to_float(name: str, raw: str) -> float:
    try:
        x = float(raw)
    except ValueError as e:
        raise ConfigError(f"{_ENV_PREFIX + name} must be a number, got {raw!r}") from e
    if not math.isfinite(x):
        raise ConfigError(f"{_ENV_PREFIX + name} must be finite, got {raw!r}")
    return x
