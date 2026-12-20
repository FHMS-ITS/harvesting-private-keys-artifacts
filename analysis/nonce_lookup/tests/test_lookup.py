from __future__ import annotations

import pytest

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER, EDWARDS25519, SECP256K1
from analysis.nonce_lookup import __main__ as cli
from analysis.nonce_lookup import lookup

_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_R_HALF = bytes.fromhex("00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63")
_N = CURVE_ORDER[SECP256K1]


@pytest.mark.parametrize(
    "raw",
    ["3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63", "0x3b78CE563f89a0ed9414f5aa28ad0d96d6795f9c63"],
)
def test_normalize_r_pads_strips_and_lowercases(raw: str) -> None:
    assert lookup.normalize_r_hex(SECP256K1, raw) == _R_HALF


def test_normalize_r_pads_odd_length() -> None:
    assert lookup.normalize_r_hex(SECP256K1, "f") == (15).to_bytes(32, "big")


def test_normalize_r_rejects_non_hex() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.normalize_r_hex(SECP256K1, "zz")


def test_normalize_r_rejects_zero() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.normalize_r_hex(SECP256K1, "0")


def test_normalize_r_rejects_overwidth() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.normalize_r_hex(SECP256K1, "01" + "00" * 32)


def test_normalize_r_accepts_value_at_or_above_order() -> None:
    assert lookup.normalize_r_hex(SECP256K1, hex(_N)) == _N.to_bytes(32, "big")


def test_normalize_r_eddsa_accepts_encoded_point_above_order() -> None:
    width = CURVE_FIELD_BYTES[EDWARDS25519]
    r_enc = b"\xff" * width
    assert lookup.normalize_r_hex(EDWARDS25519, r_enc.hex()) == r_enc


def test_parse_nonce_expr_symbolic_half() -> None:
    assert lookup.parse_nonce_expr("(n-1)/2", _N) == (_N - 1) // 2


def test_parse_nonce_expr_plain_and_hex_and_n() -> None:
    assert lookup.parse_nonce_expr("1", _N) == 1
    assert lookup.parse_nonce_expr("0x10", _N) == 16
    assert lookup.parse_nonce_expr("n-1", _N) == _N - 1


def test_parse_nonce_expr_each_operator() -> None:
    assert lookup.parse_nonce_expr("2**5", _N) == 32
    assert lookup.parse_nonce_expr("n%7 + 1", _N) == (_N % 7) + 1
    assert lookup.parse_nonce_expr("(n-1)//2", _N) == (_N - 1) // 2
    assert lookup.parse_nonce_expr("-1 + 4", _N) == 3


def test_parse_nonce_expr_pow_exponent_guard() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.parse_nonce_expr("2**100000", _N)


def test_parse_nonce_expr_inexact_division_fails_loud() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.parse_nonce_expr("n/2", _N)


def test_parse_nonce_expr_division_by_zero() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.parse_nonce_expr("1/0", _N)


def test_parse_nonce_expr_rejects_out_of_range() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.parse_nonce_expr("0", _N)
    with pytest.raises(lookup.NonceLookupError):
        lookup.parse_nonce_expr("n", _N)


def test_parse_nonce_expr_rejects_unknown_name_and_calls() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.parse_nonce_expr("m+1", _N)
    with pytest.raises(lookup.NonceLookupError):
        lookup.parse_nonce_expr("__import__('os')", _N)


def test_nonce_to_r_generator() -> None:
    assert lookup.nonce_to_r(SECP256K1, 1) == _GX.to_bytes(32, "big")


def test_nonce_to_r_half_order_vector() -> None:
    assert lookup.nonce_to_r(SECP256K1, (_N - 1) // 2) == _R_HALF


def test_nonce_to_r_rejects_eddsa() -> None:
    with pytest.raises(lookup.NonceLookupError):
        lookup.nonce_to_r("edwards25519", 5)


class _FakeCursor:
    def __init__(self, rows: list[tuple]) -> None:
        self._rows = rows

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def fetchall(self):
        return list(self._rows)


class _FakeConn:
    def __init__(self, result_sets: list[list[tuple]]) -> None:
        self.calls: list[tuple[str, tuple]] = []
        self._result_sets = list(result_sets)
        self.read_only: bool | None = None

    def execute(self, sql: str, params=None):
        self.calls.append((sql, params))
        return _FakeCursor(self._result_sets.pop(0))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


_PK = b"\x02" + b"\x11" * 32


def test_scan_hit_passes_padded_r_and_sums_per_key_counts() -> None:
    scan_rows = [(101, 2), (202, 1)]
    resolve_rows = [(101, _PK, 1), (202, b"\x03" + b"\x22" * 32, 1)]
    conn = _FakeConn([scan_rows, resolve_rows])

    res = lookup.scan_signatures(conn, SECP256K1, _R_HALF, details_limit=50)

    scan_sql, scan_params = conn.calls[0]
    assert "bn.signatures" in scan_sql and "group by" in scan_sql.lower()
    assert scan_params == (_R_HALF,)
    _, resolve_params = conn.calls[1]
    assert set(resolve_params[0]) == {101, 202}
    assert res.occurrences == 3
    assert res.distinct_keys == 2
    assert res.cross_curve_keys == 0
    assert res.top_keys[0].key_id == 101
    assert res.top_keys[0].count == 2
    assert res.top_keys[0].pubkey == _PK


def test_scan_excludes_cross_curve_matches() -> None:
    scan_rows = [(101, 3), (999, 5)]
    resolve_rows = [(101, _PK, 1), (999, b"\x02" + b"\x33" * 32, 2)]
    conn = _FakeConn([scan_rows, resolve_rows])
    res = lookup.scan_signatures(conn, SECP256K1, _R_HALF)
    assert res.occurrences == 3
    assert res.distinct_keys == 1
    assert res.cross_curve_keys == 1
    assert res.cross_curve_sigs == 5


def test_scan_zero_matches_skips_resolve() -> None:
    conn = _FakeConn([[]])
    res = lookup.scan_signatures(conn, SECP256K1, _R_HALF)
    assert res.occurrences == 0
    assert res.distinct_keys == 0
    assert len(conn.calls) == 1


def test_scan_missing_pubkey_row_fails_loud() -> None:
    scan_rows = [(101, 1)]
    resolve_rows: list[tuple] = []
    conn = _FakeConn([scan_rows, resolve_rows])
    with pytest.raises(lookup.NonceLookupError):
        lookup.scan_signatures(conn, SECP256K1, _R_HALF)


def test_scan_details_capped_but_counts_exact() -> None:
    scan_rows = [(i, i + 1) for i in range(5)]
    resolve_rows = [(i, _PK, 1) for i in range(5)]
    conn = _FakeConn([scan_rows, resolve_rows])
    res = lookup.scan_signatures(conn, SECP256K1, _R_HALF, details_limit=2)
    assert res.occurrences == 15
    assert res.distinct_keys == 5
    assert len(res.top_keys) == 2
    assert [h.count for h in res.top_keys] == [5, 4]


def _result(**kw):
    base = dict(
        curve_name=SECP256K1,
        curve_code=1,
        r=_R_HALF,
        occurrences=0,
        distinct_keys=0,
        top_keys=(),
        cross_curve_keys=0,
        cross_curve_sigs=0,
    )
    base.update(kw)
    return lookup.ScanResult(**base)


def test_format_scan_zero() -> None:
    out = lookup.format_scan(_result())
    assert "NO stored signature" in out


def test_format_scan_hit_shows_counts_and_recovery_note() -> None:
    h = lookup.KeyHit(101, _PK, 7)
    out = lookup.format_scan(
        _result(occurrences=7, distinct_keys=3, top_keys=(h,)), nonce_note="k=5"
    )
    assert "occurrences  : 7" in out
    assert "distinct keys: 3" in out
    assert "k=5" in out
    assert "d = (s*k - h)" in out
    assert "showing 1 of 3" in out
    assert "count=7" in out


def test_format_scan_cross_curve_line() -> None:
    out = lookup.format_scan(
        _result(occurrences=1, distinct_keys=1, cross_curve_keys=2, cross_curve_sigs=5)
    )
    assert "cross-curve" in out
    assert "5 sig" in out
    assert "2 other-curve" in out


def test_main_hit_reports_and_sets_readonly(monkeypatch, capsys) -> None:
    fake = _FakeConn([[(101, 2)], [(101, _PK, 1)]])
    monkeypatch.setattr(cli.psycopg, "connect", lambda *a, **k: fake)
    rc = cli.main(["--curve", "secp256k1", "--r", "0x2a", "--pg-url", "x"])
    assert rc == 0
    assert fake.read_only is True
    assert "occurrences  : 2" in capsys.readouterr().out


def test_main_bad_curve_exits_clean(monkeypatch) -> None:
    monkeypatch.setattr(
        cli.psycopg, "connect", lambda *a, **k: pytest.fail("should not connect on a bad curve")
    )
    with pytest.raises(SystemExit) as exc:
        cli.main(["--curve", "nope", "--r", "0x2a", "--pg-url", "x"])
    assert isinstance(exc.value.code, str) and "error:" in exc.value.code
