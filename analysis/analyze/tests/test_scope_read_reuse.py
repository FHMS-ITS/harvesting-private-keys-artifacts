from __future__ import annotations

import psycopg
import pytest

from analysis.analyze import build
from analysis.analyze.errors import AnalyzeError


class _FakeConn:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


@pytest.fixture(autouse=True)
def _reset_worker_conn_global():
    build._WORKER_CONN = None
    yield
    build._WORKER_CONN = None


def test_reuses_one_connection_across_scopes(monkeypatch):
    connects = {"n": 0}

    def counting_connect(_url):
        connects["n"] += 1
        return _FakeConn()

    monkeypatch.setattr(build.psycopg, "connect", counting_connect)
    monkeypatch.setattr(build.pg, "read_signatures", lambda _conn, scope: f"sigs-{scope}")

    r1 = build._worker_read_signatures("dsn", "scopeA")
    r2 = build._worker_read_signatures("dsn", "scopeB")
    r3 = build._worker_read_signatures("dsn", "scopeC")

    assert (r1, r2, r3) == ("sigs-scopeA", "sigs-scopeB", "sigs-scopeC")
    assert connects["n"] == 1


def test_reconnects_and_retries_after_a_transient_reset(monkeypatch):
    connects = {"n": 0}

    def counting_connect(_url):
        connects["n"] += 1
        return _FakeConn()

    monkeypatch.setattr(build.psycopg, "connect", counting_connect)
    monkeypatch.setattr(build.time, "sleep", lambda _s: None)

    reads = {"n": 0}

    def flaky_read(_conn, _scope):
        reads["n"] += 1
        if reads["n"] == 1:
            raise psycopg.OperationalError("server closed the connection unexpectedly")
        return "sigs"

    monkeypatch.setattr(build.pg, "read_signatures", flaky_read)

    assert build._worker_read_signatures("dsn", "scopeA") == "sigs"
    assert connects["n"] == 2


def test_fails_loud_after_exhausting_the_retry_budget(monkeypatch):
    monkeypatch.setattr(build.psycopg, "connect", lambda _url: _FakeConn())
    monkeypatch.setattr(build.time, "sleep", lambda _s: None)

    def always_reset(_conn, _scope):
        raise psycopg.OperationalError("server closed the connection unexpectedly")

    monkeypatch.setattr(build.pg, "read_signatures", always_reset)

    with pytest.raises(AnalyzeError, match="attempts"):
        build._worker_read_signatures("dsn", "scopeA")


def test_a_non_connection_error_propagates_immediately(monkeypatch):
    monkeypatch.setattr(build.psycopg, "connect", lambda _url: _FakeConn())
    monkeypatch.setattr(build.time, "sleep", lambda _s: None)

    reads = {"n": 0}

    def boom(_conn, _scope):
        reads["n"] += 1
        raise ValueError("corrupt scope")

    monkeypatch.setattr(build.pg, "read_signatures", boom)

    with pytest.raises(ValueError, match="corrupt scope"):
        build._worker_read_signatures("dsn", "scopeA")
    assert reads["n"] == 1
