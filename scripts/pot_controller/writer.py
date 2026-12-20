from __future__ import annotations

import math

from pot_controller.config import POT_KEY


class WriteError(Exception):
    pass


class InvalidRate(WriteError):
    pass


class WriteUnavailable(WriteError):
    pass


class RateWriter:
    def __init__(self, client, key: str = POT_KEY):
        self._client = client
        self._key = key

    def write(self, rate: float, burst_seconds: float) -> None:
        if not (math.isfinite(rate) and rate > 0.0):
            raise InvalidRate(f"refusing to seed a non-positive/non-finite pot rate {rate!r}")
        max_burst = rate * burst_seconds
        mapping = {"rate": f"{rate:.6f}", "max_burst": f"{max_burst:.6f}"}
        try:
            self._client.hset(self._key, mapping=mapping)
        except Exception as e:
            if _is_transient(e):
                raise WriteUnavailable(f"pot HSET failed: {e}") from e
            raise


def _is_transient(e: BaseException) -> bool:
    if isinstance(e, (ConnectionError, TimeoutError, OSError)):
        return True
    try:
        from redis import exceptions as rex
    except Exception:
        return False
    if isinstance(e, rex.AuthenticationError):
        return False
    return isinstance(e, (rex.ConnectionError, rex.TimeoutError))


def connect(url: str, timeout: float):
    import redis  # noqa: PLC0415

    return redis.Redis.from_url(url, socket_timeout=timeout, socket_connect_timeout=timeout)
