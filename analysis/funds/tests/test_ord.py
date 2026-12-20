from __future__ import annotations

import urllib.parse

import httpx
import pytest

from analysis.funds.errors import OrdError
from analysis.funds.ord import OrdClient, RuneHolding, _decimal_to_base

_BASE = "http://127.0.0.1:80"
_ADDR = "bc1pexamplerunewallet"

_DOG = {"id": "840000:3", "entry": {"block": 840000, "divisibility": 5, "symbol": "🐕"}}
_GOODS = {"id": "1:0", "entry": {"divisibility": 0, "symbol": "⧉"}}
_RUNES = {"DOG•GO•TO•THE•MOON": _DOG, "UNCOMMON•GOODS": _GOODS}


def _client(handler) -> OrdClient:
    return OrdClient(_BASE, transport=httpx.MockTransport(handler))


def _routed(address_body, rune_bodies=None, *, status_body=None, calls=None):
    rune_bodies = {} if rune_bodies is None else rune_bodies

    def handler(request: httpx.Request) -> httpx.Response:
        path = urllib.parse.unquote(request.url.path)
        if calls is not None:
            calls.append(path)
        if path.startswith("/address/"):
            return httpx.Response(200, json=address_body)
        if path.startswith("/rune/"):
            name = path[len("/rune/") :]
            if name not in rune_bodies:
                return httpx.Response(404, text="rune not found")
            return httpx.Response(200, json=rune_bodies[name])
        if path == "/status":
            return httpx.Response(200, json={} if status_body is None else status_body)
        return httpx.Response(404, text=f"unknown path {path}")

    return handler


def test_current_runes_transport_error_raises_ord_error() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    with pytest.raises(OrdError, match="transport/HTTP"):
        _client(handler).current_runes(_ADDR)


def test_current_runes_non_200_raises_ord_error() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="ord is resyncing")

    with pytest.raises(OrdError):
        _client(handler).current_runes(_ADDR)


def test_current_runes_non_json_body_raises_ord_error() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>not json</html>")

    with pytest.raises(OrdError, match="non-JSON|unparseable"):
        _client(handler).current_runes(_ADDR)


def test_current_runes_hits_the_address_endpoint_with_json_accept() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["accept"] = request.headers.get("accept", "")
        return httpx.Response(200, json={"runes_balances": []})

    assert _client(handler).current_runes(_ADDR) == {}
    assert seen["url"].endswith(f"/address/{_ADDR}")
    assert seen["accept"] == "application/json"


def test_current_runes_null_runes_balances_is_empty() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={"outputs": [], "inscriptions": [], "sat_balance": 0, "runes_balances": None}
        )

    assert _client(handler).current_runes(_ADDR) == {}


def test_current_runes_absent_runes_balances_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"sat_balance": 0})

    with pytest.raises(OrdError, match="no runes_balances field"):
        _client(handler).current_runes(_ADDR)


def test_current_runes_parses_populated_address() -> None:
    address_body = {
        "outputs": ["aaaa:0"],
        "inscriptions": [],
        "sat_balance": 546,
        "runes_balances": [
            ["DOG•GO•TO•THE•MOON", "1.23456", "🐕"],
            ["UNCOMMON•GOODS", "349270", "⧉"],
        ],
    }
    result = _client(_routed(address_body, _RUNES)).current_runes(_ADDR)

    assert set(result) == {"840000:3", "1:0"}
    dog = result["840000:3"]
    assert dog.amount_base == 123456
    assert dog.divisibility == 5
    assert dog.spaced_name == "DOG•GO•TO•THE•MOON"
    assert dog.symbol == "🐕"
    goods = result["1:0"]
    assert goods.amount_base == 349270 and goods.divisibility == 0 and goods.symbol == "⧉"


def test_current_runes_symbol_null_is_none() -> None:
    address_body = {"runes_balances": [["UNCOMMON•GOODS", "5", None]]}
    result = _client(_routed(address_body, _RUNES)).current_runes(_ADDR)
    assert result["1:0"].symbol is None


def test_rune_detail_is_resolved_once_and_cached() -> None:
    address_body = {"runes_balances": [["DOG•GO•TO•THE•MOON", "1", "🐕"]]}
    calls: list[str] = []
    client = _client(_routed(address_body, _RUNES, calls=calls))
    client.current_runes(_ADDR)
    client.current_runes(_ADDR)
    assert [p for p in calls if p.startswith("/rune/")] == ["/rune/DOG•GO•TO•THE•MOON"]


def test_current_runes_unresolvable_rune_fails_loud() -> None:
    address_body = {"runes_balances": [["GHOST•RUNE", "1", None]]}
    with pytest.raises(OrdError):
        _client(_routed(address_body, {})).current_runes(_ADDR)


def test_runes_balances_not_a_list_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"runes_balances": {"x": 1}})

    with pytest.raises(OrdError, match="not a list"):
        _client(handler).current_runes(_ADDR)


def test_rune_entry_not_a_triple_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"runes_balances": [["DOG•GO•TO•THE•MOON", "1"]]})

    with pytest.raises(OrdError, match="3-tuple"):
        _client(handler).current_runes(_ADDR)


def test_rune_amount_not_string_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"runes_balances": [["DOG•GO•TO•THE•MOON", 123, "🐕"]]})

    with pytest.raises(OrdError, match="amount is not a string"):
        _client(handler).current_runes(_ADDR)


def test_rune_missing_divisibility_fails_loud() -> None:
    address_body = {"runes_balances": [["DOG•GO•TO•THE•MOON", "1", "🐕"]]}
    bad = {"DOG•GO•TO•THE•MOON": {"id": "840000:3", "entry": {}}}
    with pytest.raises(OrdError, match="divisibility"):
        _client(_routed(address_body, bad)).current_runes(_ADDR)


def test_rune_divisibility_above_max_fails_loud() -> None:
    address_body = {"runes_balances": [["DOG•GO•TO•THE•MOON", "1", "🐕"]]}
    bad = {"DOG•GO•TO•THE•MOON": {"id": "840000:3", "entry": {"divisibility": 39}}}
    with pytest.raises(OrdError, match="divisibility"):
        _client(_routed(address_body, bad)).current_runes(_ADDR)


def test_rune_missing_id_fails_loud() -> None:
    address_body = {"runes_balances": [["DOG•GO•TO•THE•MOON", "1", "🐕"]]}
    bad = {"DOG•GO•TO•THE•MOON": {"entry": {"divisibility": 5}}}
    with pytest.raises(OrdError, match="usable 'id'"):
        _client(_routed(address_body, bad)).current_runes(_ADDR)


def test_rune_symbol_wrong_type_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"runes_balances": [["DOG•GO•TO•THE•MOON", "1", 5]]})

    with pytest.raises(OrdError, match="symbol is not a string"):
        _client(handler).current_runes(_ADDR)


def test_rune_empty_name_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"runes_balances": [["", "1", "🐕"]]})

    with pytest.raises(OrdError, match="name is not a non-empty string"):
        _client(handler).current_runes(_ADDR)


def test_current_runes_duplicate_rune_id_fails_loud() -> None:
    address_body = {"runes_balances": [["DOG•GO•TO•THE•MOON", "1", "🐕"], ["DOG•ALIAS", "2", "🐕"]]}
    runes = {
        "DOG•GO•TO•THE•MOON": _DOG,
        "DOG•ALIAS": {"id": "840000:3", "entry": {"divisibility": 5}},
    }
    with pytest.raises(OrdError, match="more than once"):
        _client(_routed(address_body, runes)).current_runes(_ADDR)


@pytest.mark.parametrize(
    ("amount", "divisibility", "expected"),
    [
        ("349270", 0, 349270),
        ("1.23456", 5, 123456),
        ("800000", 5, 80_000_000_000),
        ("0.5", 5, 50_000),
        ("0", 5, 0),
        (
            "340282366920938463463374607431768211455",
            0,
            340282366920938463463374607431768211455,
        ),
    ],
)
def test_decimal_to_base_exact(amount: str, divisibility: int, expected: int) -> None:
    assert _decimal_to_base(amount, divisibility, "X•RUNE") == expected


def test_decimal_to_base_rejects_excess_precision() -> None:
    with pytest.raises(OrdError, match="fractional precision"):
        _decimal_to_base("1.234567", 5, "X•RUNE")


def test_decimal_to_base_rejects_non_decimal() -> None:
    with pytest.raises(OrdError, match="not a decimal"):
        _decimal_to_base("not-a-number", 5, "X•RUNE")


def test_decimal_to_base_rejects_negative() -> None:
    with pytest.raises(OrdError, match="negative"):
        _decimal_to_base("-1", 0, "X•RUNE")


def test_decimal_to_base_rejects_nonfinite() -> None:
    with pytest.raises(OrdError, match="finite"):
        _decimal_to_base("NaN", 0, "X•RUNE")


def test_indexed_height_parses_status() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/status"
        return httpx.Response(200, json={"height": 971628, "address_index": True})

    assert _client(handler).indexed_height() == 971628


def test_indexed_height_without_height_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"address_index": True})

    with pytest.raises(OrdError, match="no usable integer height"):
        _client(handler).indexed_height()


def test_indexed_height_non_object_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[971628])

    with pytest.raises(OrdError, match="non-object body"):
        _client(handler).indexed_height()


def test_rune_holding_is_a_plain_value() -> None:
    h = RuneHolding(
        rune_id="840000:3",
        amount_base=80_000_000_000,
        divisibility=5,
        spaced_name="DOG•GO•TO•THE•MOON",
        symbol="🐕",
    )
    assert h.rune_id == "840000:3" and h.amount_base == 80_000_000_000 and h.divisibility == 5


def test_current_inscriptions_lists_ids() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"inscriptions": ["aaaai0", "bbbbi0"], "sat_balance": 546})

    assert _client(handler).current_inscriptions(_ADDR) == ["aaaai0", "bbbbi0"]


def test_current_inscriptions_null_is_empty() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"inscriptions": None})

    assert _client(handler).current_inscriptions(_ADDR) == []


def test_current_inscriptions_absent_field_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"sat_balance": 0})

    with pytest.raises(OrdError, match="no inscriptions field"):
        _client(handler).current_inscriptions(_ADDR)


def test_current_inscriptions_non_list_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"inscriptions": {"x": 1}})

    with pytest.raises(OrdError, match="inscriptions is not a list"):
        _client(handler).current_inscriptions(_ADDR)


def test_current_inscriptions_non_string_id_fails_loud() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"inscriptions": ["ok", 123]})

    with pytest.raises(OrdError, match="inscription id is not a non-empty string"):
        _client(handler).current_inscriptions(_ADDR)


def test_require_indexes_passes_when_all_present() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/status"
        return httpx.Response(200, json={"address_index": True, "inscription_index": True})

    _client(handler).require_indexes(address=True, inscriptions=True)


def test_require_indexes_raises_naming_missing_index() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"address_index": True, "inscription_index": False})

    with pytest.raises(OrdError, match="inscription_index"):
        _client(handler).require_indexes(address=True, inscriptions=True)


def test_require_indexes_raises_on_absent_flag() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"address_index": True})

    with pytest.raises(OrdError, match="rune_index"):
        _client(handler).require_indexes(address=True, runes=True)
