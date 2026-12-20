from __future__ import annotations

import argparse
import os
from dataclasses import dataclass

from analysis.analyze.errors import AnalyzeError
from analysis.funds.config import DEFAULT_PG_URL, PG_URL_ENV, env_default
from analysis.writeback import codes
from analysis.writeback.codes import SeedDecodeError
from analysis.writeback.config import DEFAULT_CORRELATION_FLOOR_BITS

FLOOR_BITS_ENV = "BN_ANALYSIS_CORRELATION_FLOOR_BITS"


def floor_bits_from_env() -> int:
    raw = os.environ.get(FLOOR_BITS_ENV)
    if raw is None or not raw.strip():
        return DEFAULT_CORRELATION_FLOOR_BITS
    try:
        value = int(raw)
    except ValueError as exc:
        raise AnalyzeError(f"{FLOOR_BITS_ENV} must be an integer, got {raw!r}") from exc
    if value <= 0:
        raise AnalyzeError(f"{FLOOR_BITS_ENV} must be positive, got {value}")
    return value


def _csv(raw: str) -> tuple[str, ...]:
    return tuple(token.strip() for token in raw.split(",") if token.strip())


def _algo_codes(raw: str) -> tuple[int, ...]:
    try:
        return tuple(codes.algo_code(name.lower()) for name in _csv(raw))
    except SeedDecodeError as exc:
        raise AnalyzeError(str(exc)) from exc


def _curve_codes(raw: str) -> tuple[int, ...]:
    try:
        return tuple(codes.curve_code(name.lower()) for name in _csv(raw))
    except SeedDecodeError as exc:
        raise AnalyzeError(str(exc)) from exc


@dataclass(frozen=True)
class AnalyzeConfig:
    pg_url: str
    sqlite_path: str
    jobs: int
    floor_bits: int
    sources: tuple[str, ...] = ()
    algos: tuple[int, ...] = ()
    curves: tuple[int, ...] = ()
    rebuild: bool = False

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> AnalyzeConfig:
        return cls(
            pg_url=args.pg_url,
            sqlite_path=args.sqlite,
            jobs=args.jobs,
            floor_bits=floor_bits_from_env(),
            sources=_csv(args.sources),
            algos=_algo_codes(args.algos),
            curves=_curve_codes(args.curves),
            rebuild=args.rebuild,
        )


__all__ = [
    "DEFAULT_PG_URL",
    "FLOOR_BITS_ENV",
    "PG_URL_ENV",
    "AnalyzeConfig",
    "env_default",
    "floor_bits_from_env",
]
