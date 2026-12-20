from __future__ import annotations

import pytest

from analysis.dashboard.addr import (
    DEFAULT_ADDR,
    host_is_loopback_literal,
    resolve_addr,
    split_host_port,
)


def test_default_addr_is_a_loopback_ip_literal() -> None:
    host, port = split_host_port(DEFAULT_ADDR)
    assert host_is_loopback_literal(host), f"default bind {DEFAULT_ADDR!r} is not loopback"
    assert 0 < port < 65536


@pytest.mark.parametrize("host", ["127.0.0.1", "127.5.6.7", "::1"])
def test_loopback_literals_accepted(host: str) -> None:
    assert host_is_loopback_literal(host)


@pytest.mark.parametrize(
    "host", ["0.0.0.0", "10.0.0.1", "8.8.8.8", "::", "localhost", "example.com"]
)
def test_routable_and_hostnames_rejected(host: str) -> None:
    assert not host_is_loopback_literal(host)


def test_split_ipv6_bracketed() -> None:
    assert split_host_port("[::1]:9000") == ("::1", 9000)


@pytest.mark.parametrize("addr", ["127.0.0.1", "127.0.0.1:notaport", "[::1]9000", ":8080"])
def test_split_rejects_malformed(addr: str) -> None:
    with pytest.raises(ValueError):
        split_host_port(addr)


def test_resolve_precedence_flag_over_env_over_default() -> None:
    assert resolve_addr("127.0.0.1:1", "127.0.0.1:2") == ("127.0.0.1", 1)
    assert resolve_addr("  ", "127.0.0.1:2") == ("127.0.0.1", 2)
    assert resolve_addr(None, None) == split_host_port(DEFAULT_ADDR)
