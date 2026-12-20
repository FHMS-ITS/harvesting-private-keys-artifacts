from __future__ import annotations

from datetime import datetime
from unittest.mock import MagicMock, patch

import pytest
import requests

from analysis.block_time import (
    _parse_auth,
    block_to_timestamp,
    block_to_timestamp_btc,
    block_to_timestamp_eth,
    clear_cache,
)


@pytest.fixture(autouse=True)
def _clear_cache():
    clear_cache()
    yield
    clear_cache()


def _mock_resp(result=None):
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.json.return_value = {"result": result} if result is not None else {}
    return resp


def test_dispatch_bitcoin() -> None:
    responses = [
        _mock_resp(result="abc123"),
        _mock_resp(result={"time": 1700000000}),
    ]
    with patch("analysis.block_time.requests.post", side_effect=responses) as mock_post:
        ts = block_to_timestamp("bitcoin", 800_000)
    assert ts == datetime.fromtimestamp(1700000000)
    assert mock_post.call_count == 2


def test_dispatch_eth_mainnet_hyphen() -> None:
    resp = _mock_resp(result={"timestamp": hex(1700000000)})
    with patch("analysis.block_time.requests.post", side_effect=[resp]) as mock_post:
        ts = block_to_timestamp("eth-mainnet", 9_000_000)
    assert ts == datetime.fromtimestamp(1700000000)
    assert mock_post.call_count == 1


def test_dispatch_eth_mainnet_underscore_returns_none() -> None:
    assert block_to_timestamp("eth_mainnet", 9_000_000) is None


def test_dispatch_unknown_source_returns_none() -> None:
    assert block_to_timestamp("solana", 100) is None


def test_btc_rpc_returns_timestamp() -> None:
    responses = [
        _mock_resp(result="abc123"),
        _mock_resp(result={"time": 1700000000}),
    ]
    with patch("analysis.block_time.requests.post", side_effect=responses) as mock_post:
        ts = block_to_timestamp_btc(800_000)
    assert ts == datetime.fromtimestamp(1700000000)
    assert mock_post.call_count == 2


def test_btc_rpc_cached() -> None:
    responses = [
        _mock_resp(result="abc123"),
        _mock_resp(result={"time": 1700000000}),
    ]
    with patch("analysis.block_time.requests.post", side_effect=responses) as mock_post:
        block_to_timestamp_btc(800_000)
        block_to_timestamp_btc(800_000)
    assert mock_post.call_count == 2


def test_btc_rpc_unreachable_returns_none() -> None:
    with patch("analysis.block_time.requests.post", side_effect=requests.ConnectionError("nope")):
        assert block_to_timestamp_btc(800_000) is None


def test_eth_rpc_returns_timestamp() -> None:
    resp = _mock_resp(result={"timestamp": hex(1700000000)})
    with patch("analysis.block_time.requests.post", side_effect=[resp]):
        ts = block_to_timestamp_eth(9_000_000)
    assert ts == datetime.fromtimestamp(1700000000)


def test_eth_rpc_missing_timestamp_returns_none() -> None:
    resp = _mock_resp(result={"number": "0x0"})
    with patch("analysis.block_time.requests.post", side_effect=[resp]):
        assert block_to_timestamp_eth(9_000_000) is None


def test_eth_rpc_unreachable_returns_none() -> None:
    with patch("analysis.block_time.requests.post", side_effect=requests.ConnectionError("nope")):
        assert block_to_timestamp_eth(9_000_000) is None


def test_parse_auth_user_pass() -> None:
    assert _parse_auth("user:pass") == ("user", "pass")


def test_parse_auth_empty_returns_none() -> None:
    assert _parse_auth("") is None
    assert _parse_auth(None) is None


def test_parse_auth_no_colon_raises() -> None:
    with pytest.raises(ValueError, match="user:pass"):
        _parse_auth("nopass")


def test_clear_cache_empties_memo() -> None:
    responses = [
        _mock_resp(result="abc123"),
        _mock_resp(result={"time": 1700000000}),
        _mock_resp(result="abc123"),
        _mock_resp(result={"time": 1700000000}),
    ]
    with patch("analysis.block_time.requests.post", side_effect=responses) as mock_post:
        block_to_timestamp_btc(800_000)
        clear_cache()
        block_to_timestamp_btc(800_000)
    assert mock_post.call_count == 4
