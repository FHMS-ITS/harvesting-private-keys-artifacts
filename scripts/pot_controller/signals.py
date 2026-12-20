from __future__ import annotations

import json
import math
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

QUERY_READY = 'sum(rabbitmq_queue_messages_ready{queue=~"sig[.]ingest([.][0-9]+)?"})'
QUERY_UNACKED = 'sum(rabbitmq_queue_messages_unacked{queue=~"sig[.]ingest([.][0-9]+)?"})'
DRAIN_EXPR = "sum(rate(bn_bundle_ingested_total[{range}]))"


class SignalsError(Exception):
    pass


@dataclass(frozen=True)
class RawSample:
    ready: float
    unacked: float
    drain: float


def build_query_url(prom_url: str, expr: str) -> str:
    return f"{prom_url.rstrip('/')}/api/v1/query?" + urllib.parse.urlencode({"query": expr})


def parse_scalar(obj: dict) -> float:
    if obj.get("status") != "success":
        raise SignalsError(
            f"prometheus returned status={obj.get('status')!r}: {obj.get('error')!r}"
        )
    result = obj.get("data", {}).get("result", [])
    if not result:
        raise SignalsError("prometheus returned an empty result (metric absent?)")
    try:
        raw = result[0]["value"][1]
        val = float(raw)
    except (KeyError, IndexError, TypeError, ValueError) as e:
        raise SignalsError(f"malformed prometheus value: {e}") from e
    if not math.isfinite(val):
        raise SignalsError(f"prometheus returned a non-finite value {raw!r}")
    return val


Opener = Callable[..., object]


class PrometheusClient:
    def __init__(
        self,
        prom_url: str,
        prom_range: str,
        timeout: float,
        opener: Opener = urllib.request.urlopen,
    ):
        self._prom_url = prom_url
        self._drain_expr = DRAIN_EXPR.format(range=prom_range)
        self._timeout = timeout
        self._opener = opener

    def fetch(self, expr: str) -> float:
        url = build_query_url(self._prom_url, expr)
        try:
            with self._opener(url, timeout=self._timeout) as resp:
                body = resp.read()
        except (urllib.error.URLError, OSError, TimeoutError) as e:
            raise SignalsError(f"prometheus fetch failed: {e}") from e
        try:
            obj = json.loads(body)
        except (json.JSONDecodeError, ValueError) as e:
            raise SignalsError(f"prometheus returned non-JSON: {e}") from e
        return parse_scalar(obj)

    def sample(self) -> RawSample:
        return RawSample(
            ready=self.fetch(QUERY_READY),
            unacked=self.fetch(QUERY_UNACKED),
            drain=self.fetch(self._drain_expr),
        )
