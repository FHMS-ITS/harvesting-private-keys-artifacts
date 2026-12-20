from __future__ import annotations

import ipaddress

DEFAULT_ADDR = "127.0.0.1:8080"
ADDR_ENV = "BN_DASHBOARD_ADDR"


def split_host_port(addr: str) -> tuple[str, int]:
    if addr.startswith("["):
        close = addr.find("]")
        if close == -1 or not addr[close + 1 :].startswith(":"):
            raise ValueError(f"malformed bracketed address {addr!r}")
        host = addr[1:close]
        port_str = addr[close + 2 :]
    else:
        host, sep, port_str = addr.rpartition(":")
        if not sep:
            raise ValueError(f"address {addr!r} is not host:port")
    if not host:
        raise ValueError(f"address {addr!r} has an empty host")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"address {addr!r} has a non-integer port {port_str!r}") from exc
    return host, port


def host_is_loopback_literal(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def resolve_addr(flag: str | None, env: str | None) -> tuple[str, int]:
    for candidate in (flag, env):
        if candidate is not None and candidate.strip():
            return split_host_port(candidate.strip())
    return split_host_port(DEFAULT_ADDR)
