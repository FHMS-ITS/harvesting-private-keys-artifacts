import datetime
import hashlib

import httpx

from analysis.funds.errors import EsploraError
from analysis.funds.measures import Measures, fold_deltas, reconcile, running_balance_series

_ESPLORA_TIMEOUT_SECONDS = 600.0
_MIN_CONFIRMED_HEIGHT = 1


class EsploraClient:
    def __init__(self, base_url: str, *, transport: httpx.BaseTransport | None = None) -> None:
        self._base_url = base_url.rstrip("/")
        self._client = httpx.Client(
            transport=transport, timeout=_ESPLORA_TIMEOUT_SECONDS, trust_env=False
        )

    @staticmethod
    def scripthash(script_pubkey: bytes) -> str:
        return hashlib.sha256(script_pubkey).digest().hex()

    def _get_json(self, path: str) -> object:
        url = f"{self._base_url}{path}"
        try:
            response = self._client.get(url, headers={"Accept": "application/json"})
            response.raise_for_status()
            return response.json()
        except httpx.HTTPError as exc:
            raise EsploraError(
                f"esplora GET {path} on {self._base_url} failed at the transport/HTTP layer: {exc}",
            ) from exc

    def _get_text(self, path: str) -> str:
        url = f"{self._base_url}{path}"
        try:
            response = self._client.get(url)
            response.raise_for_status()
            return response.text.strip()
        except httpx.HTTPError as exc:
            raise EsploraError(
                f"esplora GET {path} on {self._base_url} failed at the transport/HTTP layer: {exc}",
            ) from exc

    def tip_height(self) -> int:
        height = self._get_json("/blocks/tip/height")
        if not isinstance(height, int) or isinstance(height, bool):
            raise EsploraError(
                f"esplora /blocks/tip/height on {self._base_url} returned a non-int: {height!r}",
            )
        return height

    def block_header(self, height: int) -> dict:
        block_hash = self._get_text(f"/block-height/{height}")
        body = self._get_json(f"/block/{block_hash}")
        timestamp = body.get("timestamp") if isinstance(body, dict) else None
        if not isinstance(timestamp, int) or isinstance(timestamp, bool):
            raise EsploraError(
                f"esplora /block/{block_hash} (height {height}) on {self._base_url} returned no "
                f"integer timestamp: {body!r}",
            )
        return {"timestamp": timestamp}

    def _txs_chain_page(self, scripthash: str, cursor: str) -> list:
        path = f"/scripthash/{scripthash}/txs/chain" + (f"/{cursor}" if cursor else "")
        page = self._get_json(path)
        if not isinstance(page, list):
            raise EsploraError(
                f"esplora {path} on {self._base_url} returned a non-list: {type(page).__name__}",
            )
        return page

    def confirmed_txs(self, scripthash: str) -> list[dict]:
        newest_first: list[dict] = []
        cursor = ""
        while True:
            page = self._txs_chain_page(scripthash, cursor)
            if not page:
                break
            newest_first.extend(page)
            cursor = page[-1]["txid"]
        newest_first.reverse()
        return newest_first

    def get_balance(self, scripthash: str) -> int:
        body = self._get_json(f"/scripthash/{scripthash}")
        if not isinstance(body, dict) or not isinstance(body.get("chain_stats"), dict):
            raise EsploraError(
                f"esplora /scripthash/{scripthash} on {self._base_url} returned no chain_stats: "
                f"{type(body).__name__}",
            )
        cs = body["chain_stats"]
        funded, spent = cs.get("funded_txo_sum"), cs.get("spent_txo_sum")
        if (
            not isinstance(funded, int)
            or isinstance(funded, bool)
            or not isinstance(spent, int)
            or isinstance(spent, bool)
        ):
            raise EsploraError(
                f"esplora /scripthash/{scripthash} on {self._base_url} chain_stats has non-integer "
                f"funded/spent sums: {funded!r}/{spent!r}",
            )
        return funded - spent

    def touched_since(self, scripthash: str, low_height: int, high_height: int) -> bool:
        txs = self._get_json(f"/scripthash/{scripthash}/txs")
        if not isinstance(txs, list):
            raise EsploraError(
                f"esplora /scripthash/{scripthash}/txs on {self._base_url} returned a non-list: "
                f"{type(txs).__name__}",
            )
        heights: list[int] = []
        for tx in txs:
            status = tx.get("status") if isinstance(tx, dict) else None
            if not isinstance(status, dict) or not status.get("confirmed"):
                continue
            height = status.get("block_height")
            if not isinstance(height, int) or isinstance(height, bool):
                raise EsploraError(
                    f"esplora /scripthash/{scripthash}/txs on {self._base_url} returned a "
                    f"confirmed tx with a non-integer block_height: {height!r}",
                )
            heights.append(height)
        if not heights:
            return False
        if any(low_height < h <= high_height for h in heights):
            return True
        return min(heights) > high_height


def _output_spk(output: dict, tx: dict, scripthash: str, base_url: str) -> str:
    spk = output.get("scriptpubkey")
    if not isinstance(spk, str):
        raise EsploraError(
            f"esplora tx {tx.get('txid')!r} on scripthash {scripthash} ({base_url}) has an "
            f"output/prevout with no scriptpubkey: {output!r}",
        )
    return spk


def _output_value(output: dict, tx: dict, scripthash: str, base_url: str) -> int:
    value = output.get("value")
    if not isinstance(value, int) or isinstance(value, bool):
        raise EsploraError(
            f"esplora tx {tx.get('txid')!r} on scripthash {scripthash} ({base_url}) has an "
            f"output/prevout with a non-integer value: {value!r}",
        )
    return value


def _assert_block_topological(txs: list[dict], scripthash: str, base_url: str) -> None:
    by_height: dict[int, list[dict]] = {}
    for tx in txs:
        by_height.setdefault(tx["status"]["block_height"], []).append(tx)
    for height, group in by_height.items():
        block_txids = {tx["txid"] for tx in group}
        seen: set[str] = set()
        for tx in group:
            for vin in tx["vin"]:
                prev_txid = vin.get("txid")
                if prev_txid in block_txids and prev_txid not in seen:
                    raise EsploraError(
                        f"esplora returned a non-topological within-block order on {base_url} "
                        f"(scripthash {scripthash}): block {height} tx {tx['txid']} spends "
                        f"same-block tx {prev_txid} ordered AFTER it — order-sensitive max_balance "
                        f"would be understated; refusing to emit a possibly-wrong measure",
                    )
            seen.add(tx["txid"])


def reconstruct_measures_with_series(
    client: EsploraClient,
    script_pubkey: bytes,
    cutoff_height: int,
) -> tuple[Measures, list[tuple[datetime.date, int]]] | None:
    scripthash = client.scripthash(script_pubkey)
    txs = client.confirmed_txs(scripthash)
    if not txs:
        return None
    spk_hex = script_pubkey.hex()
    rows: list[tuple[int, int, datetime.date]] = []
    for tx in txs:
        status = tx["status"]
        height = status.get("block_height")
        if height is None or height < _MIN_CONFIRMED_HEIGHT:
            raise EsploraError(
                f"esplora tx {tx.get('txid')!r} on scripthash {scripthash} ({client._base_url}) "
                f"has no confirmed block_height ({height!r}) on the /txs/chain endpoint",
            )
        block_time = status.get("block_time")
        if not isinstance(block_time, int) or isinstance(block_time, bool):
            raise EsploraError(
                f"esplora tx {tx.get('txid')!r} on scripthash {scripthash} ({client._base_url}) "
                f"has no integer block_time ({block_time!r})",
            )
        day = datetime.datetime.fromtimestamp(block_time, tz=datetime.UTC).date()
        for vin in tx["vin"]:
            prevout = vin.get("prevout")
            if prevout is None:
                continue
            if _output_spk(prevout, tx, scripthash, client._base_url) == spk_hex:
                rows.append((
                    height,
                    -_output_value(prevout, tx, scripthash, client._base_url),
                    day,
                ))
        for vout in tx["vout"]:
            if _output_spk(vout, tx, scripthash, client._base_url) == spk_hex:
                rows.append((height, _output_value(vout, tx, scripthash, client._base_url), day))
    _assert_block_topological(txs, scripthash, client._base_url)
    rows.sort(key=lambda r: r[0])
    full_balance = fold_deltas([value for _h, value, _d in rows]).balance_at_cutoff
    reconcile(
        full_balance,
        client.get_balance(scripthash),
        context=f"bitcoin scripthash {scripthash} (esplora full confirmed history)",
    )
    at_cutoff = [(h, value, day) for h, value, day in rows if h <= cutoff_height]
    measures = fold_deltas([value for _h, value, _d in at_cutoff])
    series = running_balance_series([(day, value) for _h, value, day in at_cutoff])
    return measures, series
