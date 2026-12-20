import io
import json
import re
import urllib.error

import pytest
from pot_controller.signals import (
    QUERY_READY,
    QUERY_UNACKED,
    PrometheusClient,
    SignalsError,
    build_query_url,
    parse_scalar,
)

_PROMQL_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
}


def _promql_unescape(body: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(body):
        c = body[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        if i + 1 >= len(body):
            raise ValueError("dangling backslash")
        esc = body[i + 1]
        if esc not in _PROMQL_ESCAPES:
            raise ValueError(f"unknown escape sequence '\\{esc}'")
        out.append(_PROMQL_ESCAPES[esc])
        i += 2
    return "".join(out)


def _shard_matcher_regex(query: str) -> str:
    m = re.search(r'queue=~"((?:[^"\\]|\\.)*)"', query)
    assert m, f"no queue=~ matcher in {query!r}"
    return _promql_unescape(m.group(1))


def test_depth_queries_sum_across_the_sig_ingest_shard_family():
    for q in (QUERY_READY, QUERY_UNACKED):
        assert q.startswith("sum("), q
        assert 'queue="sig.ingest"' not in q, q
        regex = _shard_matcher_regex(q)
        rx = re.compile(regex)
        assert rx.fullmatch("sig.ingest"), regex
        assert rx.fullmatch("sig.ingest.7"), regex
        assert not rx.fullmatch("sigXingest"), regex
        assert not rx.fullmatch("sig.ingestX"), regex
        assert not rx.fullmatch("attack.scheduled"), regex


def _instant(value):
    return json.dumps({
        "status": "success",
        "data": {"resultType": "vector", "result": [{"value": [1.0, str(value)]}]},
    }).encode()


def test_build_query_url_encodes_the_expr():
    url = build_query_url("http://prom:9090", "sum(rate(bn_bundle_ingested_total[1m]))")
    assert url.startswith("http://prom:9090/api/v1/query?")
    assert "query=" in url
    assert " " not in url


def test_parse_scalar_reads_the_single_series_value():
    obj = json.loads(_instant(3858.0).decode())
    assert parse_scalar(obj) == 3858.0


def test_parse_scalar_empty_result_is_a_signals_error():
    obj = {"status": "success", "data": {"resultType": "vector", "result": []}}
    with pytest.raises(SignalsError):
        parse_scalar(obj)


def test_parse_scalar_prometheus_error_status_is_a_signals_error():
    obj = {"status": "error", "errorType": "bad_data", "error": "boom"}
    with pytest.raises(SignalsError):
        parse_scalar(obj)


class _FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
        return False


def test_client_sample_reads_all_three_signals():
    answers = [_instant(1500), _instant(200), _instant(3800)]
    calls = []

    def opener(url, timeout):  # noqa: ARG001
        calls.append(url)
        return _FakeResp(answers[len(calls) - 1])

    client = PrometheusClient("http://prom:9090", prom_range="1m", timeout=0.5, opener=opener)
    s = client.sample()
    assert (s.ready, s.unacked, s.drain) == (1500.0, 200.0, 3800.0)
    assert len(calls) == 3


def test_client_network_error_becomes_a_transient_signals_error():
    def opener(url, timeout):  # noqa: ARG001
        raise urllib.error.URLError("connection refused")

    client = PrometheusClient("http://prom:9090", prom_range="1m", timeout=0.5, opener=opener)
    with pytest.raises(SignalsError):
        client.sample()
