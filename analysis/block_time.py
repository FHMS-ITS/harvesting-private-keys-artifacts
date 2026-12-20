from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

import requests

_ETH_RPC = os.environ.get("BN_ETH_RPC_URL", "http://127.0.0.1:8545")
_BTC_RPC = os.environ.get("BN_BTC_RPC_URL", "http://127.0.0.1:8332")


def _parse_auth(raw: str | None) -> tuple[str, str] | None:
    if not raw:
        return None
    if ":" not in raw:
        raise ValueError("BN_BTC_RPC_AUTH must be 'user:pass'")
    user, _, password = raw.partition(":")
    return (user, password)


_BTC_AUTH = _parse_auth(os.environ.get("BN_BTC_RPC_AUTH", "mempool:mempool"))
_RPC_TIMEOUT_S = 10
_RPC_MAX_WORKERS = 16

DEFAULT_CACHE_PATH = "analysis/.block-time-cache.json"

_BLOCK_TIME_CACHE: dict[tuple[str, int], datetime] = {}


def _rpc_result(url: str, payload: dict, *, auth: tuple[str, str] | None = None):
    try:
        resp = requests.post(url, json=payload, auth=auth, timeout=_RPC_TIMEOUT_S)
        resp.raise_for_status()
        return resp.json().get("result")
    except (requests.RequestException, ValueError):
        return None


def block_to_timestamp_eth(blk: int) -> datetime | None:
    key = ("eth-mainnet", blk)
    if key in _BLOCK_TIME_CACHE:
        return _BLOCK_TIME_CACHE[key]
    result = _rpc_result(
        _ETH_RPC,
        {"jsonrpc": "2.0", "method": "eth_getBlockByNumber", "params": [hex(blk), False], "id": 1},
    )
    if not result or "timestamp" not in result:
        return None
    ts = datetime.fromtimestamp(int(result["timestamp"], 16))
    _BLOCK_TIME_CACHE[key] = ts
    return ts


def block_to_timestamp_btc(blk: int) -> datetime | None:
    key = ("bitcoin", blk)
    if key in _BLOCK_TIME_CACHE:
        return _BLOCK_TIME_CACHE[key]
    blk_hash = _rpc_result(
        _BTC_RPC,
        {"jsonrpc": "1.0", "method": "getblockhash", "params": [blk], "id": 1},
        auth=_BTC_AUTH,
    )
    if not blk_hash:
        return None
    block = _rpc_result(
        _BTC_RPC,
        {"jsonrpc": "1.0", "method": "getblock", "params": [blk_hash], "id": 2},
        auth=_BTC_AUTH,
    )
    if not block or "time" not in block:
        return None
    ts = datetime.fromtimestamp(block["time"])
    _BLOCK_TIME_CACHE[key] = ts
    return ts


_BLOCK_TIME_BY_SOURCE = {
    "bitcoin": block_to_timestamp_btc,
    "eth-mainnet": block_to_timestamp_eth,
}


def block_to_timestamp(source: str, blk: int) -> datetime | None:
    fn = _BLOCK_TIME_BY_SOURCE.get(source)
    if fn is None:
        return None
    return fn(blk)


def block_to_timestamp_many(source: str, heights: Iterable[int]) -> dict[int, datetime]:
    distinct = sorted(set(heights))
    if not distinct:
        return {}
    with ThreadPoolExecutor(max_workers=min(_RPC_MAX_WORKERS, len(distinct))) as pool:
        times = pool.map(lambda h: block_to_timestamp(source, h), distinct)
    return {h: ts for h, ts in zip(distinct, times, strict=True) if ts is not None}


def clear_cache() -> None:
    _BLOCK_TIME_CACHE.clear()


def _cache_path(path: str | None) -> Path:
    return Path(path or os.environ.get("BN_BLOCK_TIME_CACHE", DEFAULT_CACHE_PATH))


def load_cache(path: str | None = None) -> int:
    p = _cache_path(path)
    if not p.exists():
        return 0
    raw = json.loads(p.read_text(encoding="utf-8"))
    loaded = 0
    for src, by_height in raw.items():
        for height_s, unix in by_height.items():
            key = (src, int(height_s))
            if key not in _BLOCK_TIME_CACHE:
                _BLOCK_TIME_CACHE[key] = datetime.fromtimestamp(unix)
                loaded += 1
    return loaded


def save_cache(path: str | None = None) -> int:
    p = _cache_path(path)
    merged: dict[str, dict[str, int]] = (
        json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    )
    for (src, height), ts in _BLOCK_TIME_CACHE.items():
        merged.setdefault(src, {})[str(height)] = int(ts.timestamp())
    p.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        "w", dir=p.parent, prefix=p.name + ".", suffix=".tmp", delete=False, encoding="utf-8"
    ) as tmp:
        json.dump(merged, tmp, separators=(",", ":"), sort_keys=True)
        tmp_path = tmp.name
    os.replace(tmp_path, p)
    return sum(len(v) for v in merged.values())


__all__ = [
    "DEFAULT_CACHE_PATH",
    "block_to_timestamp",
    "block_to_timestamp_btc",
    "block_to_timestamp_eth",
    "block_to_timestamp_many",
    "clear_cache",
    "load_cache",
    "save_cache",
]
