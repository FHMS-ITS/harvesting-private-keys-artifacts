import datetime
import operator

import httpx

from analysis.funds.errors import NodeRpcError
from analysis.funds.measures import Measures, fold_deltas, reconcile, running_balance_series

METHOD_NOT_FOUND = -32601

EVM_EXECUTION_REVERTED = 3

_RPC_TIMEOUT_SECONDS = 600.0

_RPC_BATCH_SIZE = 100

_SELECTOR_BALANCE_OF = "0x70a08231"
_SELECTOR_DECIMALS = "0x313ce567"
_SELECTOR_SYMBOL = "0x95d89b41"

_TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

_ABI_WORD_BYTES = 32

_ERC20_TRANSFER_TOPIC_COUNT = 3

_OTS_PROBE_METHOD = "ots_getApiLevel"
_NAMESPACE_OTS = "ots"
_NAMESPACE_TRACE = "trace"

_GENESIS_BLOCK = 0

_TRACE_FILTER_PAGE = 10_000

_TRACE_TYPE_CALL = "call"
_TRACE_TYPE_CREATE = "create"
_TRACE_TYPE_SUICIDE = "suicide"
_TRACE_VALUE_TYPES = frozenset({_TRACE_TYPE_CALL, _TRACE_TYPE_CREATE})

_OTS_SEARCH_PAGE = 100

_OTS_OP_TYPES = frozenset({0, 1, 2, 3})


def _decode_hex_bytes(hex_result: str) -> bytes:
    return bytes.fromhex(hex_result.removeprefix("0x"))


def _encode_address_word(address: str) -> str:
    raw = bytes.fromhex(address.removeprefix("0x"))
    return raw.rjust(_ABI_WORD_BYTES, b"\x00").hex()


def _decode_abi_string(data: bytes) -> str:
    two_words = 2 * _ABI_WORD_BYTES
    if len(data) >= two_words:
        offset = int.from_bytes(data[:_ABI_WORD_BYTES], "big")
        if offset == _ABI_WORD_BYTES:
            length = int.from_bytes(data[_ABI_WORD_BYTES:two_words], "big")
            body = data[two_words : two_words + length]
            if len(body) == length:
                return body.decode("utf-8")
    return data.rstrip(b"\x00").decode("utf-8")


def _trace_native_value(trace: dict) -> int:
    trace_type = trace["type"]
    action = trace["action"]
    if trace_type in _TRACE_VALUE_TYPES:
        field = "value"
    elif trace_type == _TRACE_TYPE_SUICIDE:
        field = "balance"
    else:
        return 0
    hex_amount = action.get(field)
    if hex_amount is None:
        raise NodeRpcError(
            f"trace_filter {trace_type} trace at block {trace.get('blockNumber')!r} is "
            f"missing its required {field!r} field: {trace!r} — refusing to treat a "
            "missing value as a 0 move",
            code=None,
        )
    return int(hex_amount, 16)


def _native_transfer_deltas(
    transfer: dict, address_lower: str, block: int
) -> list[tuple[int, int]]:
    value = int(transfer["value"], 16)
    if value == 0:
        return []
    recipient = transfer["to"]
    sender = transfer["from"]
    deltas: list[tuple[int, int]] = []
    if recipient is not None and recipient.lower() == address_lower:
        deltas.append((block, value))
    if sender.lower() == address_lower:
        deltas.append((block, -value))
    return deltas


def _gas_debit_from_receipt(
    receipt: dict | None, address_lower: str, tx_hash: str, url: str
) -> tuple[int, int, int] | None:
    if receipt is None:
        raise NodeRpcError(
            f"eth_getTransactionReceipt returned null for {tx_hash} on {url}",
            code=None,
        )
    if receipt["from"].lower() != address_lower:
        return None
    gas_used = receipt.get("gasUsed")
    effective_gas_price = receipt.get("effectiveGasPrice")
    if gas_used is None or effective_gas_price is None:
        raise NodeRpcError(
            f"eth_getTransactionReceipt for {tx_hash} omits gasUsed/effectiveGasPrice "
            f"on {url}: cannot compute the gas debit",
            code=None,
        )
    gas_cost = int(gas_used, 16) * int(effective_gas_price, 16)
    blob_gas_used = receipt.get("blobGasUsed")
    if blob_gas_used is not None:
        blob_gas_price = receipt.get("blobGasPrice")
        if blob_gas_price is None:
            raise NodeRpcError(
                f"eth_getTransactionReceipt for {tx_hash} has blobGasUsed but no "
                f"blobGasPrice on {url}: cannot compute the blob-gas debit",
                code=None,
            )
        gas_cost += int(blob_gas_used, 16) * int(blob_gas_price, 16)
    if gas_cost == 0:
        return None
    return (int(receipt["blockNumber"], 16), int(receipt["transactionIndex"], 16), -gas_cost)


class ErigonClient:
    def __init__(self, url: str, *, transport: httpx.BaseTransport | None = None) -> None:
        self._url = url
        self._client = httpx.Client(
            transport=transport, timeout=_RPC_TIMEOUT_SECONDS, trust_env=False
        )
        self._block_date_cache: dict[int, datetime.date] = {}

    def _call(self, method: str, params: list[object]) -> object:
        envelope = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        try:
            response = self._client.post(self._url, json=envelope)
            response.raise_for_status()
            body = response.json()
        except httpx.HTTPError as exc:
            raise NodeRpcError(
                f"JSON-RPC call {method!r} to {self._url} failed at the transport/HTTP "
                f"layer: {exc}",
                code=None,
            ) from exc

        error = body.get("error")
        if error is not None:
            code = error.get("code")
            message = error.get("message")
            raise NodeRpcError(
                f"JSON-RPC call {method!r} to {self._url} returned an error "
                f"(code={code}): {message}",
                code=code,
            )
        return body.get("result")

    def _batch_call(self, requests: list[tuple[str, list[object]]]) -> list[object]:
        results: list[object] = []
        for start in range(0, len(requests), _RPC_BATCH_SIZE):
            chunk = requests[start : start + _RPC_BATCH_SIZE]
            envelope = [
                {"jsonrpc": "2.0", "id": i, "method": method, "params": params}
                for i, (method, params) in enumerate(chunk)
            ]
            try:
                response = self._client.post(self._url, json=envelope)
                response.raise_for_status()
                body = response.json()
            except httpx.HTTPError as exc:
                methods = ", ".join(sorted({method for method, _ in chunk}))
                raise NodeRpcError(
                    f"JSON-RPC batch ({methods}) to {self._url} failed at the transport/HTTP "
                    f"layer: {exc}",
                    code=None,
                ) from exc
            if not isinstance(body, list):
                raise NodeRpcError(
                    f"JSON-RPC batch to {self._url} returned a non-array body "
                    f"({type(body).__name__}): cannot align {len(chunk)} responses",
                    code=None,
                )
            if len(body) != len(chunk):
                raise NodeRpcError(
                    f"JSON-RPC batch to {self._url} returned {len(body)} responses for "
                    f"{len(chunk)} requests: cannot align by id",
                    code=None,
                )
            by_id: dict[int, dict] = {}
            for item in body:
                if not isinstance(item, dict):
                    raise NodeRpcError(
                        f"JSON-RPC batch to {self._url} returned a non-object element "
                        f"({type(item).__name__})",
                        code=None,
                    )
                item_id = item.get("id")
                if (
                    not isinstance(item_id, int)
                    or not 0 <= item_id < len(chunk)
                    or item_id in by_id
                ):
                    raise NodeRpcError(
                        f"JSON-RPC batch to {self._url} returned an unusable id {item_id!r} "
                        f"(expected a unique integer in 0..{len(chunk) - 1})",
                        code=None,
                    )
                by_id[item_id] = item
            for i in range(len(chunk)):
                item = by_id[i]
                error = item.get("error")
                if error is not None:
                    method = chunk[i][0]
                    code = error.get("code")
                    raise NodeRpcError(
                        f"JSON-RPC batch call {method!r} to {self._url} returned an error "
                        f"(code={code}): {error.get('message')}",
                        code=code,
                    )
                results.append(item.get("result"))
        return results

    def block_number(self) -> int:
        result = self._call("eth_blockNumber", [])
        return int(result, 16)

    def get_block_by_number(self, n: int) -> dict:
        result = self._call("eth_getBlockByNumber", [hex(n), False])
        if result is None:
            raise NodeRpcError(
                f"eth_getBlockByNumber returned null for block {n} at {self._url}: "
                "the block does not exist, but the query requires it to",
                code=None,
            )
        return result

    def get_balance(self, address: str, block: int) -> int:
        result = self._call("eth_getBalance", [address, hex(block)])
        if result is None:
            raise NodeRpcError(
                f"eth_getBalance returned null for {address} at block {block} on "
                f"{self._url}: refusing to treat a missing balance as 0",
                code=None,
            )
        return int(result, 16)

    def get_transaction_count(self, address: str, block: int) -> int:
        result = self._call("eth_getTransactionCount", [address, hex(block)])
        if result is None:
            raise NodeRpcError(
                f"eth_getTransactionCount returned null for {address} at block {block} on "
                f"{self._url}: refusing to treat a missing nonce as 0",
                code=None,
            )
        return int(result, 16)

    def eth_call(self, to: str, data: str, block: int) -> bytes:
        result = self._call("eth_call", [{"to": to, "data": data}, hex(block)])
        if result is None:
            raise NodeRpcError(
                f"eth_call to {to} at block {block} on {self._url} returned null",
                code=None,
            )
        return _decode_hex_bytes(result)

    def balance_of_or_reverted(self, contract: str, address: str, block: int) -> int | None:
        data = _SELECTOR_BALANCE_OF + _encode_address_word(address)
        try:
            result = self.eth_call(contract, data, block)
        except NodeRpcError as exc:
            if exc.code == EVM_EXECUTION_REVERTED:
                return None
            raise
        if not result:
            return None
        return int.from_bytes(result, "big")

    def token_decimals(self, contract: str, block: int) -> int:
        result = self.eth_call(contract, _SELECTOR_DECIMALS, block)
        if not result:
            raise NodeRpcError(
                f"decimals() on contract {contract} at block {block} ({self._url}) "
                "returned empty (0x): refusing to assume a default of 18",
                code=None,
            )
        decimals = int.from_bytes(result, "big")
        if decimals > 255:
            raise NodeRpcError(
                f"decimals() on contract {contract} at block {block} ({self._url}) "
                f"returned {decimals}, outside the ERC-20 uint8 range (0-255): "
                "refusing to record a non-conforming token",
                code=None,
            )
        return decimals

    def token_symbol(self, contract: str, block: int) -> str:
        result = self.eth_call(contract, _SELECTOR_SYMBOL, block)
        if not result:
            raise NodeRpcError(
                f"symbol() on contract {contract} at block {block} ({self._url}) "
                "returned empty (0x): refusing to emit an empty symbol",
                code=None,
            )
        try:
            symbol = _decode_abi_string(result)
        except UnicodeDecodeError as exc:
            raise NodeRpcError(
                f"symbol() on contract {contract} at block {block} ({self._url}) "
                f"returned non-UTF-8 bytes: {exc}",
                code=None,
            ) from exc
        if not symbol:
            raise NodeRpcError(
                f"symbol() on contract {contract} at block {block} ({self._url}) "
                'decoded to an empty symbol: refusing to emit ""',
                code=None,
            )
        return symbol

    def discover_token_contracts(self, address: str, from_block: int, to_block: int) -> set[str]:
        address_topic = "0x" + _encode_address_word(address)
        from_hex = hex(from_block)
        to_hex = hex(to_block)
        filters = (
            [_TRANSFER_TOPIC0, address_topic, None],
            [_TRANSFER_TOPIC0, None, address_topic],
        )
        contracts: set[str] = set()
        for topics in filters:
            logs = self._call(
                "eth_getLogs",
                [{"fromBlock": from_hex, "toBlock": to_hex, "topics": topics}],
            )
            if logs is None:
                raise NodeRpcError(
                    f"eth_getLogs returned null for {address} over blocks "
                    f"[{from_block}, {to_block}] on {self._url}",
                    code=None,
                )
            for log in logs:
                if len(log["topics"]) == _ERC20_TRANSFER_TOPIC_COUNT:
                    contracts.add(log["address"])
        return contracts

    def native_value_deltas(
        self, address: str, to_block: int, namespace: str
    ) -> list[tuple[int, int]]:
        if namespace == _NAMESPACE_TRACE:
            return self._trace_filter_deltas(address, to_block)
        if namespace == _NAMESPACE_OTS:
            return self._ots_native_deltas(address, to_block)
        raise ValueError(
            f"unknown native value-flow namespace {namespace!r} for {address} on "
            f"{self._url}: expected {_NAMESPACE_TRACE!r} or {_NAMESPACE_OTS!r}",
        )

    def _trace_filter_deltas(self, address: str, to_block: int) -> list[tuple[int, int]]:
        value_rows: list[tuple[int, int, tuple[int, ...], int, str]] = []
        sent_tx_hashes: set[str] = set()
        for direction_key, sign in (("toAddress", 1), ("fromAddress", -1)):
            for trace in self._trace_filter_all(direction_key, address, to_block):
                if direction_key == "fromAddress":
                    sent_tx_hashes.add(trace["transactionHash"])
                if trace.get("error"):
                    continue
                value = _trace_native_value(trace)
                if value == 0:
                    continue
                value_rows.append((
                    trace["blockNumber"],
                    trace["transactionPosition"],
                    (1, *trace["traceAddress"]),
                    sign * value,
                    trace["transactionHash"],
                ))
        receipts = self._receipts_by_hash(sorted({row[4] for row in value_rows} | sent_tx_hashes))
        nonroot_value_txs = {tx_hash for _b, _i, intra, _v, tx_hash in value_rows if len(intra) > 1}
        reverted: set[str] = set()
        for tx_hash in sorted({row[4] for row in value_rows}):
            receipt = receipts[tx_hash]
            if receipt.get("status") is None and tx_hash not in nonroot_value_txs:
                continue
            if self._tx_reverted(tx_hash, receipt):
                reverted.add(tx_hash)
        entries: list[tuple[int, int, tuple[int, ...], int]] = [
            (block, tx_index, intra, value)
            for block, tx_index, intra, value, tx_hash in value_rows
            if tx_hash not in reverted
        ]
        address_lower = address.lower()
        for tx_hash in sorted(sent_tx_hashes):
            debit = _gas_debit_from_receipt(receipts[tx_hash], address_lower, tx_hash, self._url)
            if debit is not None:
                entries.append((debit[0], debit[1], (0,), debit[2]))
        entries.sort(key=lambda e: (e[0], e[1], e[2]))
        return [(block, value) for block, _tx_index, _intra, value in entries]

    def _trace_filter_all(self, direction_key: str, address: str, to_block: int) -> list[dict]:
        traces: list[dict] = []
        after = 0
        while True:
            page = self._call(
                "trace_filter",
                [
                    {
                        "fromBlock": hex(_GENESIS_BLOCK),
                        "toBlock": hex(to_block),
                        direction_key: [address],
                        "after": after,
                        "count": _TRACE_FILTER_PAGE,
                    }
                ],
            )
            if page is None:
                raise NodeRpcError(
                    f"trace_filter returned null for {direction_key}={address} over "
                    f"blocks [{_GENESIS_BLOCK}, {to_block}] (after={after}) on {self._url}",
                    code=None,
                )
            traces.extend(page)
            if len(page) < _TRACE_FILTER_PAGE:
                return traces
            after += _TRACE_FILTER_PAGE

    def _receipts_by_hash(self, tx_hashes: list[str]) -> dict[str, dict]:
        results = self._batch_call([
            ("eth_getTransactionReceipt", [tx_hash]) for tx_hash in tx_hashes
        ])
        receipts: dict[str, dict] = {}
        for tx_hash, receipt in zip(tx_hashes, results, strict=True):
            if receipt is None:
                raise NodeRpcError(
                    f"eth_getTransactionReceipt returned null for {tx_hash} on {self._url}",
                    code=None,
                )
            receipts[tx_hash] = receipt
        return receipts

    def trace_transaction(self, tx_hash: str) -> list[dict]:
        traces = self._call("trace_transaction", [tx_hash])
        if traces is None:
            raise NodeRpcError(
                f"trace_transaction returned null for {tx_hash} on {self._url}",
                code=None,
            )
        return traces

    def _root_trace_errored(self, tx_hash: str) -> bool:
        for trace in self.trace_transaction(tx_hash):
            if trace.get("traceAddress") == []:
                return bool(trace.get("error"))
        raise NodeRpcError(
            f"trace_transaction for {tx_hash} on {self._url} has no root (traceAddress==[]) trace: "
            "cannot determine whether the tx reverted",
            code=None,
        )

    def _tx_reverted(self, tx_hash: str, receipt: dict) -> bool:
        status = receipt.get("status")
        if status is not None:
            return status == "0x0"
        return self._root_trace_errored(tx_hash)

    def _ots_native_deltas(self, address: str, to_block: int) -> list[tuple[int, int]]:
        address_lower = address.lower()
        entries: list[tuple[int, int, tuple[int, ...], int]] = []
        for tx, receipt in self._ots_transactions_before(address, to_block):
            tx_hash = tx["hash"]
            if receipt["transactionHash"] != tx_hash:
                raise NodeRpcError(
                    f"ots receipt {receipt['transactionHash']} does not match tx "
                    f"{tx_hash} (holder {address}) on {self._url}: receipt/tx misaligned",
                    code=None,
                )
            block = int(tx["blockNumber"], 16)
            tx_index = int(receipt["transactionIndex"], 16)
            gas_debit = _gas_debit_from_receipt(receipt, address_lower, tx_hash, self._url)
            if gas_debit is not None:
                entries.append((gas_debit[0], gas_debit[1], (0,), gas_debit[2]))
            if self._tx_reverted(tx_hash, receipt):
                continue
            top_level = {"from": tx["from"], "to": tx.get("to"), "value": tx["value"]}
            for _block, value in _native_transfer_deltas(top_level, address_lower, block):
                entries.append((block, tx_index, (1,), value))
            ops = self._call("ots_getInternalOperations", [tx_hash])
            if ops is None:
                raise NodeRpcError(
                    f"ots_getInternalOperations returned null for tx {tx_hash} "
                    f"(holder {address}) on {self._url}",
                    code=None,
                )
            for op_index, op in enumerate(ops):
                if op["type"] not in _OTS_OP_TYPES:
                    continue
                for _block, value in _native_transfer_deltas(op, address_lower, block):
                    entries.append((block, tx_index, (1, op_index), value))
        entries.sort(key=lambda e: (e[0], e[1], e[2]))
        return [(block, value) for block, _tx_index, _intra, value in entries]

    def _ots_transactions_before(self, address: str, to_block: int) -> list[tuple[dict, dict]]:
        newest_first: list[tuple[dict, dict]] = []
        before_block = to_block + 1
        while True:
            result = self._call(
                "ots_searchTransactionsBefore",
                [address, before_block, _OTS_SEARCH_PAGE],
            )
            if not isinstance(result, dict):
                raise NodeRpcError(
                    f"ots_searchTransactionsBefore returned a non-object result "
                    f"{result!r} for {address} before block {before_block} on {self._url}",
                    code=None,
                )
            page_txs = result["txs"]
            page_receipts = result["receipts"]
            if len(page_receipts) != len(page_txs):
                raise NodeRpcError(
                    f"ots_searchTransactionsBefore returned {len(page_txs)} txs but "
                    f"{len(page_receipts)} receipts for {address} before block "
                    f"{before_block} on {self._url}: cannot pair each tx with its receipt",
                    code=None,
                )
            newest_first.extend(zip(page_txs, page_receipts, strict=True))
            if result["lastPage"]:
                newest_first.reverse()
                return newest_first
            before_block = min(int(tx["blockNumber"], 16) for tx in page_txs)

    def native_measures(
        self, address: str, cutoff_block: int, *, trace_namespace_override: str | None
    ) -> Measures:
        namespace = self.detect_trace_namespace(trace_namespace_override)
        at_cutoff = self._native_deltas_at_cutoff(address, cutoff_block, namespace)
        return fold_deltas([value for _block, value in at_cutoff])

    def _native_deltas_at_cutoff(
        self, address: str, cutoff_block: int, namespace: str
    ) -> list[tuple[int, int]]:
        head_block = self.block_number()
        deltas = self.native_value_deltas(address, to_block=head_block, namespace=namespace)
        ordered = sorted(deltas, key=operator.itemgetter(0))
        full_net = fold_deltas([value for _, value in ordered]).balance_at_cutoff
        reconcile(
            full_net,
            self.get_balance(address, head_block),
            context=(f"native ETH {address} (full history, {namespace} namespace) on {self._url}"),
        )
        return [(block, value) for block, value in ordered if block <= cutoff_block]

    def _block_date(self, block: int) -> datetime.date:
        cached = self._block_date_cache.get(block)
        if cached is not None:
            return cached
        timestamp = int(self.get_block_by_number(block)["timestamp"], 16)
        day = datetime.datetime.fromtimestamp(timestamp, tz=datetime.UTC).date()
        self._block_date_cache[block] = day
        return day

    def native_measures_with_series(
        self, address: str, cutoff_block: int, *, trace_namespace_override: str | None
    ) -> tuple[Measures, list[tuple[datetime.date, int]]]:
        namespace = self.detect_trace_namespace(trace_namespace_override)
        at_cutoff = self._native_deltas_at_cutoff(address, cutoff_block, namespace)
        measures = fold_deltas([value for _block, value in at_cutoff])
        dated = [(self._block_date(block), value) for block, value in at_cutoff]
        return measures, running_balance_series(dated)

    def detect_trace_namespace(self, override: str | None) -> str:
        if override is not None:
            return override
        try:
            self._call(_OTS_PROBE_METHOD, [])
        except NodeRpcError as exc:
            if exc.code == METHOD_NOT_FOUND:
                return _NAMESPACE_TRACE
            raise
        return _NAMESPACE_OTS
