import datetime
import decimal
import hashlib
import json
import logging
import time
from pathlib import Path

import httpx

from analysis.funds.errors import PricingError

_log = logging.getLogger(__name__)

_HTTP_TIMEOUT_SECONDS = 30.0

_CACHE_MISS = object()

_HTTP_NOT_FOUND = 404

_HTTP_TOO_MANY_REQUESTS = 429
_RATE_LIMIT_MAX_RETRIES = 8
_RATE_LIMIT_BASE_BACKOFF_SECONDS = 2.0
_RATE_LIMIT_MAX_BACKOFF_SECONDS = 60.0

NATIVE_COIN_IDS: dict[str, str] = {
    "bitcoin": "bitcoin",
    "ethereum": "ethereum",
    "gnosis": "xdai",
    "polygon": "matic-network",
    "bsc": "binancecoin",
    "solana": "solana",
    "cardano": "cardano",
}

TOKEN_PLATFORM_IDS: dict[str, str] = {
    "ethereum": "ethereum",
    "gnosis": "xdai",
    "polygon": "polygon-pos",
    "bsc": "binance-smart-chain",
}

_RUNES_PLATFORM_ID = "ordinals"

CACHE_DIR_NAME = ".coingecko-cache"


class CoinGeckoClient:
    def __init__(
        self,
        base_url: str,
        *,
        api_key: str | None,
        cache_dir: Path,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._cache_dir = Path(cache_dir)
        self._client = httpx.Client(transport=transport, timeout=_HTTP_TIMEOUT_SECONDS)
        self._used: dict[tuple[str, str, str], decimal.Decimal | None] = {}

    def price(
        self,
        cutoff_date: datetime.date,
        coin_id: str,
    ) -> decimal.Decimal | None:
        key = self._entry_key(cutoff_date, coin_id)
        final = self._is_final(cutoff_date)

        if final:
            cached = self._read_cache(self._cache_path(cutoff_date, coin_id))
            if cached is not _CACHE_MISS:
                self._used[key] = cached
                return cached

        rate = self._fetch_history_usd(cutoff_date, coin_id)

        if not final and rate is None:
            raise PricingError(
                f"CoinGecko returned no price for coin_id {coin_id!r} at "
                f"{cutoff_date.isoformat()}, a date that is not final: the 00:00 UTC "
                "snapshot publishes ~00:35 UTC that day, so this is indistinguishable "
                "from an unlisted asset. Retry after 00:35 UTC, or pass --as-of with a "
                "past date.",
            )

        if final:
            self._write_cache(self._cache_path(cutoff_date, coin_id), rate)
        self._used[key] = rate
        return rate

    @staticmethod
    def _is_final(cutoff_date: datetime.date) -> bool:
        return cutoff_date < datetime.datetime.now(tz=datetime.UTC).date()

    def _entry_key(self, cutoff_date: datetime.date, coin_id: str) -> tuple[str, str, str]:
        return (self._base_url, cutoff_date.isoformat(), coin_id)

    def _base_url_dir(self) -> Path:
        digest = hashlib.sha256(self._base_url.encode()).hexdigest()
        return self._cache_dir / digest

    def _cache_path(self, cutoff_date: datetime.date, coin_id: str) -> Path:
        return self._base_url_dir() / f"{cutoff_date.isoformat()}__{coin_id}.json"

    @staticmethod
    def _read_cache(cache_path: Path) -> "decimal.Decimal | object | None":
        if not cache_path.is_file():
            return _CACHE_MISS
        payload = json.loads(cache_path.read_text(encoding="utf-8"))
        rate = payload["rate"]
        if rate is None:
            return None
        return decimal.Decimal(rate)

    @staticmethod
    def _write_cache(cache_path: Path, rate: "decimal.Decimal | None") -> None:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        rate_repr = None if rate is None else format(rate, "f")
        cache_path.write_text(json.dumps({"rate": rate_repr}), encoding="utf-8")

    def _get_rate_limited(
        self,
        url: str,
        *,
        params: dict | None = None,
        headers: dict | None = None,
    ) -> httpx.Response:
        backoff = _RATE_LIMIT_BASE_BACKOFF_SECONDS
        attempt = 0
        while True:
            response = self._client.get(url, params=params, headers=headers)
            if (
                response.status_code != _HTTP_TOO_MANY_REQUESTS
                or attempt >= _RATE_LIMIT_MAX_RETRIES
            ):
                return response
            wait = self._retry_after_seconds(response, backoff)
            _log.warning(
                "CoinGecko 429 (attempt %d/%d) for %s — backing off %.1fs",
                attempt + 1,
                _RATE_LIMIT_MAX_RETRIES,
                url,
                wait,
            )
            time.sleep(wait)
            backoff = min(backoff * 2, _RATE_LIMIT_MAX_BACKOFF_SECONDS)
            attempt += 1

    @staticmethod
    def _retry_after_seconds(response: httpx.Response, fallback: float) -> float:
        raw = response.headers.get("retry-after")
        wait = fallback
        if raw is not None:
            try:
                wait = float(int(raw))
            except ValueError:
                wait = fallback
        return min(max(wait, 0.0), _RATE_LIMIT_MAX_BACKOFF_SECONDS)

    def _fetch_history_usd(
        self,
        cutoff_date: datetime.date,
        coin_id: str,
    ) -> decimal.Decimal | None:
        date_param = cutoff_date.strftime("%d-%m-%Y")
        url = f"{self._base_url}/coins/{coin_id}/history"
        params = {"date": date_param}
        headers = {}
        if self._api_key is not None:
            headers["x-cg-demo-api-key"] = self._api_key
        try:
            response = self._get_rate_limited(url, params=params, headers=headers)
            response.raise_for_status()
            body = json.loads(response.text, parse_float=decimal.Decimal)
        except (httpx.HTTPError, json.JSONDecodeError) as exc:
            raise PricingError(
                f"CoinGecko history fetch for coin_id {coin_id!r} at {date_param} "
                f"({url}) failed: {exc}",
            ) from exc
        return self._extract_usd(body, coin_id, date_param, url)

    @staticmethod
    def _extract_usd(
        body: object,
        coin_id: str,
        date_param: str,
        url: str,
    ) -> decimal.Decimal | None:
        if not isinstance(body, dict):
            raise PricingError(
                f"CoinGecko history for coin_id {coin_id!r} at {date_param} ({url}) "
                f"returned a non-object body: {type(body).__name__}",
            )

        def malformed(field: str, value: object) -> PricingError:
            return PricingError(
                f"CoinGecko history for coin_id {coin_id!r} at {date_param} ({url}) "
                f"returned a non-object {field}: {type(value).__name__}",
            )

        market_data = body.get("market_data")
        if market_data is None:
            return None
        if not isinstance(market_data, dict):
            raise malformed("market_data", market_data)

        current_price = market_data.get("current_price")
        if current_price is None:
            return None
        if not isinstance(current_price, dict):
            raise malformed("current_price", current_price)

        usd = current_price.get("usd")
        if usd is None:
            return None
        if isinstance(usd, decimal.Decimal):
            return usd
        if isinstance(usd, int) and not isinstance(usd, bool):
            return decimal.Decimal(usd)
        raise PricingError(
            f"CoinGecko history for coin_id {coin_id!r} at {date_param} ({url}) "
            f"returned a non-numeric usd price: {usd!r}",
        )

    def _contract_coin_id(self, platform: str, contract: str, subject: str) -> str | None:
        url = f"{self._base_url}/coins/{platform}/contract/{contract}"
        headers = {}
        if self._api_key is not None:
            headers["x-cg-demo-api-key"] = self._api_key
        try:
            response = self._get_rate_limited(url, headers=headers)
        except httpx.HTTPError as exc:
            raise PricingError(
                f"CoinGecko contract lookup for {subject} ({url}) failed at the transport "
                f"layer: {exc}",
            ) from exc
        if response.status_code == _HTTP_NOT_FOUND:
            return None
        try:
            response.raise_for_status()
            body = json.loads(response.text)
        except (httpx.HTTPError, json.JSONDecodeError) as exc:
            raise PricingError(
                f"CoinGecko contract lookup for {subject} ({url}) failed: {exc}",
            ) from exc
        if not isinstance(body, dict) or not isinstance(body.get("id"), str) or not body["id"]:
            raise PricingError(
                f"CoinGecko contract lookup for {subject} ({url}) returned no usable coin id: "
                f"{body!r}",
            )
        return body["id"]

    def token_coin_id(self, platform: str, contract: str) -> str | None:
        return self._contract_coin_id(
            platform, contract, f"contract {contract!r} on platform {platform!r}"
        )

    def rune_coin_id(self, rune_id: str, spaced_name: str) -> str | None:
        return self._contract_coin_id(
            _RUNES_PLATFORM_ID, rune_id, f"rune {spaced_name!r} ({rune_id})"
        )

    def cache_hash(self) -> str:
        digest = hashlib.sha256()
        for (base_url, date_iso, coin_id), rate in sorted(self._used.items()):
            rate_token = "null" if rate is None else format(rate, "f")
            digest.update(f"{base_url}\t{date_iso}\t{coin_id}\t{rate_token}\n".encode())
        return digest.hexdigest()
