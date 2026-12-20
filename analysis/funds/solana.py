from __future__ import annotations

import datetime
from collections.abc import Iterator

import httpx

from analysis.funds.errors import SolanaRpcError
from analysis.funds.measures import Measures, fold_deltas, reconcile, running_balance_series

_SYSTEM_PROGRAM = "11111111111111111111111111111111"

_RPC_TIMEOUT_SECONDS = 120.0

_BATCH_CHUNK = 500


class SolanaClient:
    def __init__(self, url: str, *, transport: httpx.BaseTransport | None = None) -> None:
        self._url = url
        self._client = httpx.Client(
            transport=transport, timeout=_RPC_TIMEOUT_SECONDS, trust_env=False
        )

    def _call(self, method: str, params: list[object]) -> object:
        envelope = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        try:
            response = self._client.post(self._url, json=envelope)
            response.raise_for_status()
            body = response.json()
        except httpx.HTTPError as exc:
            raise SolanaRpcError(
                f"JSON-RPC call {method!r} to {self._url} failed at the transport/HTTP "
                f"layer: {exc}",
            ) from exc
        return self._result_or_raise(body, method)

    def _result_or_raise(self, body: dict, method: str) -> object:
        error = body.get("error")
        if error is not None:
            code = error.get("code")
            message = error.get("message")
            raise SolanaRpcError(
                f"JSON-RPC call {method!r} to {self._url} returned an error "
                f"(code={code}): {message}",
                code=code,
            )
        return body.get("result")

    def get_balance(self, pubkey: str) -> int:
        result = self._call("getBalance", [pubkey])
        if not isinstance(result, dict) or result.get("value") is None:
            raise SolanaRpcError(
                f"getBalance returned no value for {pubkey} on {self._url}: refusing "
                f"to treat a missing balance as 0 (result={result!r})",
            )
        return int(result["value"])

    def iter_signatures(self, address: str, *, limit: int = 1000) -> Iterator[dict]:
        accumulated: list[dict] = []
        before: str | None = None
        while True:
            opts: dict[str, object] = {"limit": limit}
            if before is not None:
                opts["before"] = before
            page = self._call("getSignaturesForAddress", [address, opts])
            if page is None:
                raise SolanaRpcError(
                    f"getSignaturesForAddress returned null for {address} on {self._url}: "
                    "refusing to treat a missing page as an empty history",
                )
            accumulated.extend(page)
            if len(page) < limit:
                break
            before = page[-1]["signature"]
        yield from reversed(accumulated)

    def has_signature(self, address: str) -> bool:
        page = self._call("getSignaturesForAddress", [address, {"limit": 1}])
        if page is None:
            raise SolanaRpcError(
                f"getSignaturesForAddress returned null for {address} on {self._url}: "
                "refusing to treat a missing page as no activity",
            )
        return len(page) > 0

    def get_slot(self) -> int:
        result = self._call("getSlot", [{"commitment": "finalized"}])
        if not isinstance(result, int):
            raise SolanaRpcError(
                f"getSlot returned a non-int result on {self._url}: refusing to guess a head "
                f"slot (result={result!r})",
            )
        return result

    def get_first_available_block(self) -> int:
        result = self._call("getFirstAvailableBlock", [])
        if not isinstance(result, int):
            raise SolanaRpcError(
                f"getFirstAvailableBlock returned a non-int result on {self._url}: "
                f"refusing to guess a floor (result={result!r})",
            )
        return result

    def get_blocks(self, start_slot: int, end_slot: int) -> list[int]:
        result = self._call("getBlocks", [start_slot, end_slot])
        if not isinstance(result, list):
            raise SolanaRpcError(
                f"getBlocks({start_slot}, {end_slot}) returned a non-list result on {self._url}: "
                f"refusing to treat a missing page as no blocks (result={result!r})",
            )
        return result

    def get_block_time(self, slot: int) -> int:
        result = self._call("getBlockTime", [slot])
        if not isinstance(result, int):
            raise SolanaRpcError(
                f"getBlockTime({slot}) returned a non-int result on {self._url}: refusing to "
                f"guess a block time (result={result!r})",
            )
        return result

    def _call_batch(self, method: str, params_list: list[list]) -> list:
        results: list = []
        for start in range(0, len(params_list), _BATCH_CHUNK):
            chunk = params_list[start : start + _BATCH_CHUNK]
            envelopes = [
                {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
                for i, params in enumerate(chunk)
            ]
            try:
                response = self._client.post(self._url, json=envelopes)
                response.raise_for_status()
                bodies = response.json()
            except httpx.HTTPError as exc:
                raise SolanaRpcError(
                    f"batch JSON-RPC call {method!r} to {self._url} (chunk of {len(chunk)}) "
                    f"failed at the transport/HTTP layer: {exc}",
                ) from exc
            by_id = {b.get("id"): b for b in bodies} if isinstance(bodies, list) else {}
            for i in range(len(chunk)):
                body = by_id.get(i)
                if body is None:
                    raise SolanaRpcError(
                        f"batch JSON-RPC call {method!r} to {self._url} returned no response "
                        f"for id {i} (partial batch of {len(chunk)}): refusing to drop a call",
                    )
                results.append(self._result_or_raise(body, method))
        return results

    def get_transactions(self, signatures: list[str]) -> list[dict]:
        params_list = [
            [sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}]
            for sig in signatures
        ]
        results = self._call_batch("getTransaction", params_list)
        for sig, result in zip(signatures, results, strict=True):
            if result is None:
                raise SolanaRpcError(
                    f"getTransaction returned null for {sig} on {self._url}: the archive "
                    "is missing a transaction its own signature index returned",
                )
        return results

    def get_account_info(self, pubkey: str, *, encoding: str = "jsonParsed") -> dict | None:
        result = self._call("getAccountInfo", [pubkey, {"encoding": encoding}])
        if not isinstance(result, dict):
            raise SolanaRpcError(
                f"getAccountInfo returned an unexpected shape for {pubkey} on {self._url}: "
                f"{result!r}",
            )
        return result.get("value")

    def _require_system_owned(self, address: str) -> None:
        value = self.get_account_info(address)
        if value is None:
            return
        owner = value.get("owner")
        if owner != _SYSTEM_PROGRAM:
            raise SolanaRpcError(
                f"solana account {address} is owned by {owner!r}, not the System Program "
                f"({_SYSTEM_PROGRAM}): a non-system account can receive rent/inflation "
                "lamport deltas outside a transaction, so the signature-history fold is "
                "incomplete and the reconcile would be invalid — refusing to measure it",
            )

    def native_measures(self, address: str, cutoff_slot: int) -> Measures:
        _txs, ordered = self._native_reconciled(address)
        return fold_deltas([delta for slot, _idx, delta in ordered if slot <= cutoff_slot])

    def _native_reconciled(self, address: str) -> tuple[list[dict], list[tuple[int, int, int]]]:
        self._require_system_owned(address)
        signatures = [entry["signature"] for entry in self.iter_signatures(address)]
        txs = self.get_transactions(signatures)
        ordered = _ordered_lamport_deltas(txs, address)
        full = fold_deltas([delta for _slot, _idx, delta in ordered])
        reconcile(
            full.balance_at_cutoff,
            self.get_balance(address),
            context=f"solana native {address} at head",
        )
        return txs, ordered

    def native_measures_with_series(
        self, address: str, cutoff_slot: int
    ) -> tuple[Measures, list[tuple[datetime.date, int]]]:
        txs, ordered = self._native_reconciled(address)
        at_cutoff = [(slot, delta) for slot, _idx, delta in ordered if slot <= cutoff_slot]
        measures = fold_deltas([delta for _slot, delta in at_cutoff])
        slot_dates = self._slot_dates(txs)
        dated = [(slot_dates[slot], delta) for slot, delta in at_cutoff]
        return measures, running_balance_series(dated)

    def _slot_dates(self, txs: list[dict]) -> dict[int, datetime.date]:
        dates: dict[int, datetime.date] = {}
        for tx in txs:
            slot = tx["slot"]
            block_time = tx.get("blockTime")
            if block_time is None:
                raise SolanaRpcError(
                    f"getTransaction for slot {slot} on {self._url} has no blockTime; "
                    "cannot date the balance series",
                )
            dates[slot] = datetime.datetime.fromtimestamp(block_time, tz=datetime.UTC).date()
        return dates


def _account_index(tx: dict, address: str) -> int:
    keys = tx["transaction"]["message"]["accountKeys"]
    for i, entry in enumerate(keys):
        if entry["pubkey"] == address:
            return i
    raise SolanaRpcError(
        f"account {address} not among the {len(keys)} resolved accountKeys of the "
        f"transaction at slot {tx.get('slot')} — a signature-index inconsistency",
    )


def _ordered_lamport_deltas(
    txs: list[dict], address: str, *, to_slot: int | None = None
) -> list[tuple[int, int, int]]:
    deltas: list[tuple[int, int, int]] = []
    for tx in txs:
        slot = tx["slot"]
        if to_slot is not None and slot > to_slot:
            continue
        idx = _account_index(tx, address)
        meta = tx["meta"]
        deltas.append((
            slot,
            tx["transactionIndex"],
            meta["postBalances"][idx] - meta["preBalances"][idx],
        ))
    deltas.sort(key=lambda t: (t[0], t[1]))
    return deltas
