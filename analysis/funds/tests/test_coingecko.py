import datetime
import decimal
import json
import time

import httpx
import pytest

from analysis.funds.coingecko import (
    _RATE_LIMIT_MAX_RETRIES,
    NATIVE_COIN_IDS,
    CoinGeckoClient,
)
from analysis.funds.errors import PricingError


@pytest.fixture(autouse=True)
def _no_real_sleep(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda *_a, **_k: None)


_BASE_URL = "https://api.coingecko.test/api/v3"
_DATE = datetime.date(2026, 5, 30)
_COIN_ID = "bitcoin"


def test_native_coin_ids_are_the_verified_mapping():
    assert NATIVE_COIN_IDS == {
        "bitcoin": "bitcoin",
        "ethereum": "ethereum",
        "gnosis": "xdai",
        "polygon": "matic-network",
        "bsc": "binancecoin",
        "solana": "solana",
        "cardano": "cardano",
    }


def _recording_transport(handler):
    calls: list[httpx.Request] = []

    def recording(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    return httpx.MockTransport(recording), calls


def _sequence_transport(responses):
    seq = list(responses)
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return seq[min(len(calls) - 1, len(seq) - 1)]

    return httpx.MockTransport(handler), calls


def _price_response(usd: str) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "id": _COIN_ID,
            "symbol": "btc",
            "market_data": {"current_price": {"usd": float(usd)}},
        },
    )


def test_cache_miss_with_price_returns_decimal_and_writes_cache(tmp_path):
    transport, calls = _recording_transport(lambda _r: _price_response("65000.12345678"))
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )

    price = client.price(_DATE, _COIN_ID)

    assert price == decimal.Decimal("65000.12345678")
    assert isinstance(price, decimal.Decimal)
    assert len(calls) == 1
    assert any(tmp_path.rglob("*")), "a cache file must have been written for the priced miss"


def _no_call_transport():
    def handler(_request: httpx.Request) -> httpx.Response:  # pragma: no cover
        raise AssertionError("transport must not be called on a cache hit")

    return httpx.MockTransport(handler)


def test_cache_hit_returns_value_with_zero_transport_calls(tmp_path):
    seed_transport, seed_calls = _recording_transport(
        lambda _r: _price_response("65000.12345678"),
    )
    seeder = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=seed_transport,
    )
    assert seeder.price(_DATE, _COIN_ID) == decimal.Decimal("65000.12345678")
    assert len(seed_calls) == 1

    hit_client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=_no_call_transport(),
    )
    assert hit_client.price(_DATE, _COIN_ID) == decimal.Decimal("65000.12345678")


def _no_market_data_response() -> httpx.Response:
    return httpx.Response(200, json={"id": "obscure-token", "symbol": "obs"})


def test_cache_miss_no_price_returns_none_and_caches_none(tmp_path):
    transport, calls = _recording_transport(lambda _r: _no_market_data_response())
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )

    assert client.price(_DATE, "obscure-token") is None
    assert len(calls) == 1

    hit_client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=_no_call_transport(),
    )
    assert hit_client.price(_DATE, "obscure-token") is None


def test_market_data_without_current_price_usd_is_unpriced(tmp_path):
    transport, _ = _recording_transport(
        lambda _r: httpx.Response(200, json={"id": "x", "market_data": {"market_cap": {}}}),
    )
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )
    assert client.price(_DATE, _COIN_ID) is None


@pytest.mark.parametrize(
    "body",
    [
        {"id": "x", "market_data": "not-an-object"},
        {"id": "x", "market_data": {"current_price": "nope"}},
        {"id": "x", "market_data": {"current_price": {"usd": "fiat"}}},
        ["not", "an", "object"],
    ],
)
def test_malformed_history_shape_raises_pricing_error(tmp_path, body):
    transport = httpx.MockTransport(lambda _r: httpx.Response(200, json=body))
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )
    with pytest.raises(PricingError):
        client.price(_DATE, _COIN_ID)
    assert not any(tmp_path.rglob("*.json"))


def _error_status_transport(status: int):
    return httpx.MockTransport(lambda _r: httpx.Response(status, text="upstream error"))


def _transport_raising_connect_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    return httpx.MockTransport(handler)


def _malformed_json_transport():
    return httpx.MockTransport(lambda _r: httpx.Response(200, text="not json at all {"))


@pytest.mark.parametrize(
    "transport",
    [
        _error_status_transport(429),
        _error_status_transport(500),
        _transport_raising_connect_error(),
        _malformed_json_transport(),
    ],
)
def test_fetch_failure_raises_pricing_error_and_writes_no_cache(tmp_path, transport):
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )

    with pytest.raises(PricingError) as exc:
        client.price(_DATE, _COIN_ID)

    msg = str(exc.value)
    assert _COIN_ID in msg
    assert _DATE.strftime("%d-%m-%Y") in msg
    assert not any(tmp_path.rglob("*.json")), "a failed fetch must write NO cache file"


_OTHER_BASE_URL = "https://api.coingecko.pro/api/v3"


def test_cache_is_base_url_keyed_not_served_across_endpoints(tmp_path):
    seed_transport, _ = _recording_transport(lambda _r: _price_response("100.00000001"))
    CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=seed_transport,
    ).price(_DATE, _COIN_ID)

    other_transport, other_calls = _recording_transport(
        lambda _r: _price_response("200.00000002"),
    )
    other = CoinGeckoClient(
        _OTHER_BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=other_transport,
    )
    assert other.price(_DATE, _COIN_ID) == decimal.Decimal("200.00000002")
    assert len(other_calls) == 1, "a different base URL must fetch, not reuse the seeded cache"


def _client_pricing(rate: str, *, cache_dir):
    transport, _ = _recording_transport(lambda _r: _price_response(rate))
    return CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=cache_dir, transport=transport)


def test_cache_hash_is_deterministic_for_same_used_set(tmp_path):
    a = _client_pricing("65000.12345678", cache_dir=tmp_path / "a")
    a.price(_DATE, _COIN_ID)
    a.price(_DATE, "ethereum")

    b = _client_pricing("65000.12345678", cache_dir=tmp_path / "b")
    b.price(_DATE, "ethereum")
    b.price(_DATE, _COIN_ID)

    assert a.cache_hash() == b.cache_hash()


def test_cache_hash_changes_when_a_rate_changes(tmp_path):
    a = _client_pricing("65000.12345678", cache_dir=tmp_path / "a")
    a.price(_DATE, _COIN_ID)

    b = _client_pricing("65000.99999999", cache_dir=tmp_path / "b")
    b.price(_DATE, _COIN_ID)

    assert a.cache_hash() != b.cache_hash()


def test_configured_base_url_and_history_path_are_used(tmp_path):
    transport, calls = _recording_transport(lambda _r: _price_response("1.0"))
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )
    client.price(_DATE, _COIN_ID)

    assert len(calls) == 1
    request_url = str(calls[0].url)
    assert request_url.startswith(_BASE_URL)
    assert f"/coins/{_COIN_ID}/history" in request_url
    assert calls[0].url.params["date"] == _DATE.strftime("%d-%m-%Y")


def test_api_key_sent_as_header_when_configured(tmp_path):
    transport, calls = _recording_transport(lambda _r: _price_response("1.0"))
    client = CoinGeckoClient(
        _BASE_URL,
        api_key="secret-demo-key",
        cache_dir=tmp_path,
        transport=transport,
    )
    client.price(_DATE, _COIN_ID)

    assert calls[0].headers.get("x-cg-demo-api-key") == "secret-demo-key"

    free_transport, free_calls = _recording_transport(lambda _r: _price_response("1.0"))
    CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path / "free",
        transport=free_transport,
    ).price(_DATE, _COIN_ID)
    assert "x-cg-demo-api-key" not in free_calls[0].headers


_PLATFORM = "ethereum"
_USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"


def test_token_coin_id_listed_contract_returns_its_coin_id(tmp_path):
    transport, calls = _recording_transport(
        lambda _r: httpx.Response(200, json={"id": "usd-coin", "symbol": "usdc"}),
    )
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )
    assert client.token_coin_id(_PLATFORM, _USDC) == "usd-coin"

    request_url = str(calls[0].url)
    assert request_url.startswith(_BASE_URL)
    assert f"/coins/{_PLATFORM}/contract/{_USDC}" in request_url


def test_token_coin_id_not_listed_404_returns_none(tmp_path):
    transport = httpx.MockTransport(
        lambda _r: httpx.Response(404, json={"error": "coin not found"}),
    )
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )
    assert client.token_coin_id(_PLATFORM, "0x000000000000000000000000000000000000dead") is None


@pytest.mark.parametrize(
    "transport",
    [
        _error_status_transport(429),
        _error_status_transport(500),
        _transport_raising_connect_error(),
        _malformed_json_transport(),
    ],
)
def test_token_coin_id_error_raises_pricing_error(tmp_path, transport):
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )
    with pytest.raises(PricingError) as exc:
        client.token_coin_id(_PLATFORM, _USDC)
    assert _USDC in str(exc.value)


_DOG_RUNE_ID = "840000:3"


def test_rune_coin_id_listed_returns_coin_id(tmp_path):
    transport, calls = _recording_transport(
        lambda _r: httpx.Response(200, json={"id": "dog-go-to-the-moon-rune", "symbol": "dog"}),
    )
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)
    assert client.rune_coin_id(_DOG_RUNE_ID, "DOG•GO•TO•THE•MOON") == "dog-go-to-the-moon-rune"
    assert f"/coins/ordinals/contract/{_DOG_RUNE_ID}" in str(calls[0].url)


def test_rune_coin_id_not_listed_404_returns_none(tmp_path):
    transport = httpx.MockTransport(
        lambda _r: httpx.Response(404, json={"error": "coin not found"}),
    )
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)
    assert client.rune_coin_id("999999:9999", "GHOST•RUNE") is None


@pytest.mark.parametrize(
    "transport",
    [
        _error_status_transport(429),
        _error_status_transport(500),
        _transport_raising_connect_error(),
        _malformed_json_transport(),
    ],
)
def test_rune_coin_id_error_raises_pricing_error(tmp_path, transport):
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)
    with pytest.raises(PricingError) as exc:
        client.rune_coin_id(_DOG_RUNE_ID, "DOG•GO•TO•THE•MOON")
    assert _DOG_RUNE_ID in str(exc.value)


def test_rune_coin_id_retries_after_429_then_succeeds(tmp_path):
    r429 = httpx.Response(429, text="rate limited")
    r200 = httpx.Response(200, json={"id": "dog-go-to-the-moon-rune"})
    transport, calls = _sequence_transport([r429, r429, r200])
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)
    assert client.rune_coin_id("840000:3", "DOG•GO•TO•THE•MOON") == "dog-go-to-the-moon-rune"
    assert len(calls) == 3


def test_price_history_retries_after_429_then_succeeds(tmp_path):
    transport, calls = _sequence_transport([
        httpx.Response(429, text="slow"),
        _price_response("42.5"),
    ])
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)
    assert client.price(_DATE, _COIN_ID) == decimal.Decimal("42.5")
    assert len(calls) == 2


def test_persistent_429_fails_loud_after_retries(tmp_path):
    transport, calls = _recording_transport(lambda _r: httpx.Response(429, text="rate limited"))
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)
    with pytest.raises(PricingError):
        client.rune_coin_id("840000:3", "DOG•GO•TO•THE•MOON")
    assert len(calls) == _RATE_LIMIT_MAX_RETRIES + 1


def test_retry_after_header_is_honored(tmp_path, monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))
    r429 = httpx.Response(429, headers={"Retry-After": "7"}, text="slow down")
    r200 = httpx.Response(200, json={"id": "uncommon-goods"})
    transport, _calls = _sequence_transport([r429, r200])
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)
    assert client.rune_coin_id("1:0", "UNCOMMON•GOODS") == "uncommon-goods"
    assert slept == [7.0]


_PRECISE_RATE = "1234.56789012"


def test_rate_round_trips_as_decimal_not_float(tmp_path):
    body = f'{{"id": "x", "market_data": {{"current_price": {{"usd": {_PRECISE_RATE}}}}}}}'
    transport = httpx.MockTransport(lambda _r: httpx.Response(200, text=body))
    client = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=transport,
    )

    price = client.price(_DATE, _COIN_ID)

    assert price == decimal.Decimal(_PRECISE_RATE)
    assert price != decimal.Decimal(float(_PRECISE_RATE))
    hit = CoinGeckoClient(
        _BASE_URL,
        api_key=None,
        cache_dir=tmp_path,
        transport=_no_call_transport(),
    )
    assert hit.price(_DATE, _COIN_ID) == decimal.Decimal(_PRECISE_RATE)


def _today() -> datetime.date:
    return datetime.datetime.now(tz=datetime.UTC).date()


def test_missing_market_data_on_a_non_final_date_raises_rather_than_caching_none(tmp_path):
    transport, _calls = _recording_transport(lambda _r: _no_market_data_response())
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)

    with pytest.raises(PricingError, match="not final"):
        client.price(_today(), "obscure-token")

    assert not list(tmp_path.rglob("*.json"))


def test_a_priced_non_final_date_is_returned_but_not_cached(tmp_path):
    transport, calls = _recording_transport(lambda _r: _price_response("64722.05792295125"))
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)

    first = client.price(_today(), _COIN_ID)
    second = client.price(_today(), _COIN_ID)

    assert first == decimal.Decimal("64722.05792295125")
    assert second == first
    assert len(calls) == 2
    assert not list(tmp_path.rglob("*.json"))


def test_a_past_date_still_caches_normally(tmp_path):
    transport, calls = _recording_transport(lambda _r: _price_response("100.5"))
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)

    client.price(_DATE, _COIN_ID)
    client.price(_DATE, _COIN_ID)

    assert len(calls) == 1
    assert list(tmp_path.rglob("*.json"))


def test_a_poisoned_non_final_cache_entry_is_never_served(tmp_path):
    planter = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=None)
    poisoned = planter._cache_path(_today(), _COIN_ID)
    poisoned.parent.mkdir(parents=True, exist_ok=True)
    poisoned.write_text(json.dumps({"rate": None}), encoding="utf-8")

    transport, calls = _recording_transport(lambda _r: _price_response("64000.0"))
    client = CoinGeckoClient(_BASE_URL, api_key=None, cache_dir=tmp_path, transport=transport)

    assert client.price(_today(), _COIN_ID) == decimal.Decimal("64000.0")
    assert len(calls) == 1
