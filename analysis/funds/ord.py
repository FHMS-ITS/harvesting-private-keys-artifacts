from __future__ import annotations

import urllib.parse
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

import httpx

from analysis.funds.errors import OrdError

_ORD_TIMEOUT_SECONDS = 120.0

_MAX_RUNE_DIVISIBILITY = 38


@dataclass(frozen=True)
class RuneHolding:
    rune_id: str
    amount_base: int
    divisibility: int
    spaced_name: str
    symbol: str | None


@dataclass(frozen=True)
class _RuneDetail:
    rune_id: str
    divisibility: int


def _decimal_to_base(amount: str, divisibility: int, spaced_name: str) -> int:
    try:
        value = Decimal(amount)
    except InvalidOperation as exc:
        raise OrdError(f"rune {spaced_name!r} amount {amount!r} is not a decimal") from exc
    if not value.is_finite():
        raise OrdError(f"rune {spaced_name!r} amount {amount!r} is not a finite decimal")
    if value < 0:
        raise OrdError(f"rune {spaced_name!r} amount {amount!r} is negative")
    _sign, digits, exponent = value.as_tuple()
    coefficient = int("".join(str(d) for d in digits))
    shift = exponent + divisibility
    if shift < 0:
        raise OrdError(
            f"rune {spaced_name!r} amount {amount!r} has more fractional precision than its "
            f"divisibility {divisibility} admits",
        )
    return coefficient * (10**shift)


class OrdClient:
    def __init__(self, base_url: str, *, transport: httpx.BaseTransport | None = None) -> None:
        self._base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            transport=transport, timeout=_ORD_TIMEOUT_SECONDS, trust_env=False
        )
        self._rune_cache: dict[str, _RuneDetail] = {}

    def current_runes(self, address: str) -> dict[str, RuneHolding]:
        body = self._get_json(f"/address/{address}")
        return self._parse_address_runes(address, body)

    def current_inscriptions(self, address: str) -> list[str]:
        body = self._get_json(f"/address/{address}")
        if not isinstance(body, dict):
            raise OrdError(
                f"ord /address/{address} returned a non-object body: {type(body).__name__}",
            )
        if "inscriptions" not in body:
            raise OrdError(
                f"ord /address/{address} reply has no inscriptions field (unexpected shape)",
            )
        raw = body["inscriptions"]
        if raw is None:
            return []
        if not isinstance(raw, list):
            raise OrdError(
                f"ord /address/{address} inscriptions is not a list: {type(raw).__name__}",
            )
        ids: list[str] = []
        for item in raw:
            if not isinstance(item, str) or not item:
                raise OrdError(
                    f"ord /address/{address} inscription id is not a non-empty string: {item!r}",
                )
            ids.append(item)
        return ids

    def _get_json(self, path: str) -> object:
        url = f"{self._base_url}{path}"
        try:
            response = self._client.get(url, headers={"Accept": "application/json"})
            response.raise_for_status()
            return response.json()
        except httpx.HTTPError as exc:
            raise OrdError(
                f"ord GET {url} failed at the transport/HTTP layer: {exc}",
            ) from exc
        except ValueError as exc:
            raise OrdError(
                f"ord GET {url} returned a non-JSON / unparseable body: {exc}",
            ) from exc

    def indexed_height(self) -> int:
        body = self._get_json("/status")
        if not isinstance(body, dict):
            raise OrdError(f"ord /status returned a non-object body: {type(body).__name__}")
        height = body.get("height")
        if not isinstance(height, int) or isinstance(height, bool) or height < 0:
            raise OrdError(f"ord /status returned no usable integer height: {height!r}")
        return height

    def require_indexes(
        self,
        *,
        address: bool = False,
        inscriptions: bool = False,
        runes: bool = False,
        sats: bool = False,
    ) -> None:
        body = self._get_json("/status")
        if not isinstance(body, dict):
            raise OrdError(f"ord /status returned a non-object body: {type(body).__name__}")
        required = {
            "address_index": address,
            "inscription_index": inscriptions,
            "rune_index": runes,
            "sat_index": sats,
        }
        missing = [flag for flag, need in required.items() if need and body.get(flag) is not True]
        if missing:
            present = {flag: body.get(flag) for flag in required}
            raise OrdError(
                f"ord is missing required index(es) {', '.join(missing)} (status flags: "
                f"{present}) — rebuild ord with them enabled",
            )

    def _parse_address_runes(self, address: str, body: object) -> dict[str, RuneHolding]:
        if not isinstance(body, dict):
            raise OrdError(
                f"ord /address/{address} returned a non-object body: {type(body).__name__}",
            )
        if "runes_balances" not in body:
            raise OrdError(
                f"ord /address/{address} reply has no runes_balances field (unexpected shape)",
            )
        raw = body["runes_balances"]
        if raw is None:
            return {}
        if not isinstance(raw, list):
            raise OrdError(
                f"ord /address/{address} runes_balances is not a list: {type(raw).__name__}",
            )
        holdings: dict[str, RuneHolding] = {}
        for entry in raw:
            if not isinstance(entry, list) or len(entry) != 3:
                raise OrdError(f"ord /address/{address} rune entry is not a 3-tuple: {entry!r}")
            spaced_name, amount, symbol = entry
            if not isinstance(spaced_name, str) or not spaced_name:
                raise OrdError(
                    f"ord /address/{address} rune name is not a non-empty string: {spaced_name!r}",
                )
            if not isinstance(amount, str):
                raise OrdError(
                    f"ord /address/{address} rune {spaced_name!r} amount is not a string: "
                    f"{amount!r}",
                )
            if symbol is not None and not isinstance(symbol, str):
                raise OrdError(
                    f"ord /address/{address} rune {spaced_name!r} symbol is not a string/null: "
                    f"{symbol!r}",
                )
            detail = self._rune_detail(spaced_name)
            amount_base = _decimal_to_base(amount, detail.divisibility, spaced_name)
            if detail.rune_id in holdings:
                raise OrdError(
                    f"ord /address/{address} lists rune id {detail.rune_id} ({spaced_name!r}) "
                    "more than once",
                )
            holdings[detail.rune_id] = RuneHolding(
                rune_id=detail.rune_id,
                amount_base=amount_base,
                divisibility=detail.divisibility,
                spaced_name=spaced_name,
                symbol=symbol,
            )
        return holdings

    def _rune_detail(self, spaced_name: str) -> _RuneDetail:
        cached = self._rune_cache.get(spaced_name)
        if cached is not None:
            return cached
        body = self._get_json(f"/rune/{urllib.parse.quote(spaced_name, safe='')}")
        if not isinstance(body, dict):
            raise OrdError(
                f"ord /rune/{spaced_name} returned a non-object body: {type(body).__name__}",
            )
        rune_id = body.get("id")
        if not isinstance(rune_id, str) or ":" not in rune_id:
            raise OrdError(
                f"ord /rune/{spaced_name} returned no usable 'id' (block:tx): {rune_id!r}",
            )
        entry = body.get("entry")
        if not isinstance(entry, dict):
            raise OrdError(f"ord /rune/{spaced_name} returned a non-object 'entry': {entry!r}")
        divisibility = entry.get("divisibility")
        if (
            not isinstance(divisibility, int)
            or isinstance(divisibility, bool)
            or not 0 <= divisibility <= _MAX_RUNE_DIVISIBILITY
        ):
            raise OrdError(
                f"ord /rune/{spaced_name} entry.divisibility is not an int in the Runes "
                f"range [0, {_MAX_RUNE_DIVISIBILITY}]: {divisibility!r}",
            )
        detail = _RuneDetail(rune_id=rune_id, divisibility=divisibility)
        self._rune_cache[spaced_name] = detail
        return detail
