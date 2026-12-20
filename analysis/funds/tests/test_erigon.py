import datetime
import json

import httpx
import pytest

from analysis.correlations import hashes
from analysis.funds import addresses
from analysis.funds.erigon import ErigonClient
from analysis.funds.errors import NodeRpcError, ReconciliationError
from analysis.writeback.tests import _crypto

_URL = "http://localhost:8545"

_TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def _derived_evm_address(seed: int) -> str:
    rng = _crypto.seeded_rng(seed)
    return addresses.evm_address(_crypto.pubkey_sec1(_crypto.gen_privkey(rng))).lower()


def test_erc20_abi_constants_are_keccak_of_signatures():
    keccak256 = hashes.MENU["keccak256"]
    assert "0x" + keccak256(b"Transfer(address,address,uint256)").hex() == _TRANSFER_TOPIC0
    assert "0x" + keccak256(b"balanceOf(address)")[:4].hex() == _BALANCE_OF_SELECTOR
    assert "0x" + keccak256(b"decimals()")[:4].hex() == _DECIMALS_SELECTOR
    assert "0x" + keccak256(b"symbol()")[:4].hex() == _SYMBOL_SELECTOR


def _client_returning(result):
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})

    return ErigonClient(_URL, transport=httpx.MockTransport(handler))


def _client_jsonrpc_error(code: int, message: str = "boom"):
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        error = {"code": code, "message": message}
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": payload["id"], "error": error},
        )

    return ErigonClient(_URL, transport=httpx.MockTransport(handler))


def _client_http_error(status: int = 503):
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, text="upstream down")

    return ErigonClient(_URL, transport=httpx.MockTransport(handler))


def _client_dispatch(by_method, *, record=None):
    def _answer_one(envelope: dict) -> dict:
        method = envelope["method"]
        params = envelope["params"]
        if record is not None:
            record.append((method, params))
        if method not in by_method:
            return {
                "jsonrpc": "2.0",
                "id": envelope["id"],
                "error": {"code": -32601, "message": "the method does not exist"},
            }
        answer = by_method[method]
        result = answer(params) if callable(answer) else answer
        return {"jsonrpc": "2.0", "id": envelope["id"], "result": result}

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        if isinstance(payload, list):
            return httpx.Response(200, json=[_answer_one(env) for env in payload])
        return httpx.Response(200, json=_answer_one(payload))

    return ErigonClient(_URL, transport=httpx.MockTransport(handler))


_HASH_A = "0x" + "aa" * 32
_HASH_B = "0x" + "bb" * 32
_HASH_C = "0x" + "cc" * 32


def _batch_counting_client(responder, counter):
    def handler(request: httpx.Request) -> httpx.Response:
        counter[0] += 1
        payload = json.loads(request.content)
        assert isinstance(payload, list)
        return httpx.Response(200, json=responder(payload))

    return ErigonClient(_URL, transport=httpx.MockTransport(handler))


def test_receipts_by_hash_batches_into_one_post_and_keys_by_hash():
    counter = [0]

    def responder(envelopes):
        return [
            {"jsonrpc": "2.0", "id": e["id"], "result": {"transactionHash": e["params"][0]}}
            for e in envelopes
        ]

    receipts = _batch_counting_client(responder, counter)._receipts_by_hash([
        _HASH_A,
        _HASH_B,
        _HASH_C,
    ])
    assert counter[0] == 1
    assert set(receipts) == {_HASH_A, _HASH_B, _HASH_C}
    assert receipts[_HASH_B]["transactionHash"] == _HASH_B


def test_batch_call_remaps_out_of_order_responses_by_id():
    def responder(envelopes):
        return list(
            reversed([
                {"jsonrpc": "2.0", "id": e["id"], "result": e["params"][0]} for e in envelopes
            ])
        )

    out = _batch_counting_client(responder, [0])._batch_call([
        ("m", ["A"]),
        ("m", ["B"]),
        ("m", ["C"]),
    ])
    assert out == ["A", "B", "C"]


def test_receipts_by_hash_null_receipt_raises_citing_hash():
    def responder(envelopes):
        return [
            {
                "jsonrpc": "2.0",
                "id": e["id"],
                "result": None
                if e["params"][0] == _HASH_B
                else {"transactionHash": e["params"][0]},
            }
            for e in envelopes
        ]

    with pytest.raises(NodeRpcError, match=_HASH_B):
        _batch_counting_client(responder, [0])._receipts_by_hash([_HASH_A, _HASH_B])


def test_batch_call_sub_error_raises_with_code():
    def responder(envelopes):
        return [
            {"jsonrpc": "2.0", "id": e["id"], "error": {"code": -32000, "message": "boom"}}
            if e["params"][0] == "B"
            else {"jsonrpc": "2.0", "id": e["id"], "result": e["params"][0]}
            for e in envelopes
        ]

    with pytest.raises(NodeRpcError) as exc:
        _batch_counting_client(responder, [0])._batch_call([("m", ["A"]), ("m", ["B"])])
    assert exc.value.code == -32000


def test_batch_call_wrong_length_response_raises():
    def responder(envelopes):
        return [{"jsonrpc": "2.0", "id": envelopes[0]["id"], "result": "A"}]

    with pytest.raises(NodeRpcError, match="cannot align"):
        _batch_counting_client(responder, [0])._batch_call([("m", ["A"]), ("m", ["B"])])


def test_batch_call_chunks_over_batch_size(monkeypatch):
    import analysis.funds.erigon as erigon_mod

    monkeypatch.setattr(erigon_mod, "_RPC_BATCH_SIZE", 2)
    counter = [0]

    def responder(envelopes):
        return [{"jsonrpc": "2.0", "id": e["id"], "result": e["params"][0]} for e in envelopes]

    out = _batch_counting_client(responder, counter)._batch_call([
        ("m", [str(i)]) for i in range(5)
    ])
    assert out == ["0", "1", "2", "3", "4"]
    assert counter[0] == 3


def test_batch_call_empty_issues_no_post():
    counter = [0]
    assert _batch_counting_client(lambda _e: [], counter)._batch_call([]) == []
    assert counter[0] == 0


def _hex_word(value: int) -> str:
    return value.to_bytes(32, "big").hex()


def test_http_error_raises_node_rpc_error_with_code_none():
    client = _client_http_error(503)
    with pytest.raises(NodeRpcError) as exc:
        client.block_number()
    assert exc.value.code is None
    msg = str(exc.value)
    assert "eth_blockNumber" in msg
    assert _URL in msg


def test_jsonrpc_error_raises_with_its_code_and_message():
    client = _client_jsonrpc_error(code=-32000, message="execution reverted")
    with pytest.raises(NodeRpcError) as exc:
        client.block_number()
    assert exc.value.code == -32000
    msg = str(exc.value)
    assert "-32000" in msg
    assert "execution reverted" in msg
    assert "eth_blockNumber" in msg


def test_block_number_decodes_hex():
    client = _client_returning("0x10d4f")
    assert client.block_number() == 0x10D4F


def test_get_block_by_number_returns_dict():
    block = {"number": "0x1", "timestamp": "0x5c7"}
    client = _client_returning(block)
    assert client.get_block_by_number(1) == block


def test_get_block_by_number_null_raises():
    client = _client_returning(None)
    with pytest.raises(NodeRpcError) as exc:
        client.get_block_by_number(999_999_999)
    assert "999999999" in str(exc.value)


def test_get_balance_decodes_hex_wei():
    client = _client_returning("0xde0b6b3a7640000")
    assert client.get_balance("0xabc", 18_000_000) == 10**18


def test_get_balance_null_raises_not_zero():
    client = _client_returning(None)
    with pytest.raises(NodeRpcError) as exc:
        client.get_balance("0xabc", 18_000_000)
    assert "0xabc" in str(exc.value)


def test_get_transaction_count_decodes_hex():
    client = _client_returning("0x2a")
    assert client.get_transaction_count("0xabc", 18_000_000) == 42


def test_get_transaction_count_zero_is_zero():
    client = _client_returning("0x0")
    assert client.get_transaction_count("0xabc", 18_000_000) == 0


def test_get_transaction_count_null_raises_not_zero():
    client = _client_returning(None)
    with pytest.raises(NodeRpcError) as exc:
        client.get_transaction_count("0xabc", 18_000_000)
    assert "0xabc" in str(exc.value)


_CONTRACT = "0x1f9840a85d5af5bf1d1762f925bdaddc4201f984"
_HOLDER = _derived_evm_address(0x40_0DE5)

_BALANCE_OF_SELECTOR = "0x70a08231"
_DECIMALS_SELECTOR = "0x313ce567"
_SYMBOL_SELECTOR = "0x95d89b41"


def test_eth_call_decodes_hex_to_bytes():
    client = _client_dispatch({"eth_call": "0x" + _hex_word(7)})
    assert client.eth_call(_CONTRACT, "0xabcdef", 18_000_000) == (7).to_bytes(32, "big")


def test_eth_call_empty_return_is_empty_bytes():
    client = _client_dispatch({"eth_call": "0x"})
    assert client.eth_call(_CONTRACT, "0xabcdef", 18_000_000) == b""


def test_balance_of_or_reverted_decodes_uint256():
    record: list = []

    def answer(params):
        data = params[0]["data"]
        assert data.startswith(_BALANCE_OF_SELECTOR)
        assert data.endswith(_HOLDER[2:].lower())
        return "0x" + _hex_word(12345)

    client = _client_dispatch({"eth_call": answer}, record=record)
    assert client.balance_of_or_reverted(_CONTRACT, _HOLDER, 18_000_000) == 12345


def test_balance_of_or_reverted_empty_return_is_none_not_zero():
    client = _client_dispatch({"eth_call": "0x"})
    assert client.balance_of_or_reverted(_CONTRACT, _HOLDER, 18_000_000) is None


def test_token_decimals_decodes_int():
    record: list = []

    def answer(params):
        assert params[0]["data"] == _DECIMALS_SELECTOR
        return "0x" + _hex_word(6)

    client = _client_dispatch({"eth_call": answer}, record=record)
    assert client.token_decimals(_CONTRACT, 18_000_000) == 6


def test_token_decimals_empty_return_raises_no_default_18():
    client = _client_dispatch({"eth_call": "0x"})
    with pytest.raises(NodeRpcError) as exc:
        client.token_decimals(_CONTRACT, 18_000_000)
    assert _CONTRACT in str(exc.value)


def test_token_decimals_accepts_uint8_max():
    client = _client_dispatch({"eth_call": "0x" + _hex_word(255)})
    assert client.token_decimals(_CONTRACT, 18_000_000) == 255


@pytest.mark.parametrize("bad", [256, 2**64])
def test_token_decimals_out_of_uint8_range_raises(bad: int):
    client = _client_dispatch({"eth_call": "0x" + _hex_word(bad)})
    with pytest.raises(NodeRpcError) as exc:
        client.token_decimals(_CONTRACT, 18_000_000)
    assert _CONTRACT in str(exc.value)
    assert "uint8" in str(exc.value)


def _abi_string(text: str) -> str:
    raw = text.encode("utf-8")
    offset = _hex_word(0x20)
    length = _hex_word(len(raw))
    padded = raw.ljust((len(raw) + 31) // 32 * 32, b"\x00").hex() if raw else ""
    return "0x" + offset + length + padded


def _bytes32_string(text: str) -> str:
    return "0x" + text.encode("utf-8").ljust(32, b"\x00").hex()


def test_token_symbol_decodes_dynamic_string():
    client = _client_dispatch({"eth_call": _abi_string("UNI")})
    assert client.token_symbol(_CONTRACT, 18_000_000) == "UNI"


def test_token_symbol_decodes_legacy_bytes32():
    client = _client_dispatch({"eth_call": _bytes32_string("MKR")})
    assert client.token_symbol(_CONTRACT, 18_000_000) == "MKR"


def test_token_symbol_empty_return_raises_no_empty_string():
    client = _client_dispatch({"eth_call": "0x"})
    with pytest.raises(NodeRpcError) as exc:
        client.token_symbol(_CONTRACT, 18_000_000)
    assert _CONTRACT in str(exc.value)


def test_token_symbol_blank_string_raises():
    client = _client_dispatch({"eth_call": _bytes32_string("")})
    with pytest.raises(NodeRpcError) as exc:
        client.token_symbol(_CONTRACT, 18_000_000)
    assert _CONTRACT in str(exc.value)


_ERC20_OUT = _derived_evm_address(0xE2C20_0)
_ERC20_IN = _derived_evm_address(0xE2C20_1)
_NFT = _derived_evm_address(0x4F7)


def _topic_address(address: str) -> str:
    return "0x" + address.removeprefix("0x").rjust(64, "0")


def _erc20_log(contract: str, sender: str, recipient: str) -> dict:
    return {
        "address": contract,
        "topics": [_TRANSFER_TOPIC0, _topic_address(sender), _topic_address(recipient)],
        "data": "0x" + _hex_word(1000),
    }


def _erc721_log(contract: str, sender: str, recipient: str, token_id: int) -> dict:
    return {
        "address": contract,
        "topics": [
            _TRANSFER_TOPIC0,
            _topic_address(sender),
            _topic_address(recipient),
            _hex_word(token_id),
        ],
        "data": "0x",
    }


def test_discover_token_contracts_unions_both_directions_excludes_nfts():
    record: list = []

    def logs(params):
        flt = params[0]
        topic1, topic2 = flt["topics"][1], flt["topics"][2]
        addr_topic = _topic_address(_HOLDER)
        if topic1 == addr_topic and topic2 is None:
            return [
                _erc20_log(_ERC20_OUT, _HOLDER, _CONTRACT),
                _erc721_log(_NFT, _HOLDER, _CONTRACT, 42),
            ]
        if topic2 == addr_topic and topic1 is None:
            return [_erc20_log(_ERC20_IN, _CONTRACT, _HOLDER)]
        raise AssertionError(f"unexpected getLogs filter topics: {flt['topics']!r}")

    client = _client_dispatch({"eth_getLogs": logs}, record=record)
    found = client.discover_token_contracts(_HOLDER, from_block=0, to_block=18_000_000)

    assert found == {_ERC20_OUT, _ERC20_IN}
    assert _NFT not in found
    methods = [m for m, _ in record]
    assert methods.count("eth_getLogs") == 2


def _no_call_client(record: list):
    def handler(_request: httpx.Request) -> httpx.Response:  # pragma: no cover
        record.append(("CALLED", None))
        raise AssertionError("transport must not be called when an override is set")

    return ErigonClient(_URL, transport=httpx.MockTransport(handler))


def test_detect_trace_namespace_ots_present_returns_ots():
    record: list = []
    client = _client_dispatch({"ots_getApiLevel": 8}, record=record)
    assert client.detect_trace_namespace(None) == "ots"
    assert [m for m, _ in record] == ["ots_getApiLevel"]


def test_detect_trace_namespace_method_not_found_falls_back_to_trace():
    client = _client_dispatch({})
    assert client.detect_trace_namespace(None) == "trace"


def test_detect_trace_namespace_other_error_code_raises_not_trace():
    client = _client_jsonrpc_error(code=-32000, message="server error")
    with pytest.raises(NodeRpcError) as exc:
        client.detect_trace_namespace(None)
    assert exc.value.code == -32000


def test_detect_trace_namespace_transport_error_raises_not_trace():
    client = _client_http_error(502)
    with pytest.raises(NodeRpcError) as exc:
        client.detect_trace_namespace(None)
    assert exc.value.code is None


def test_detect_trace_namespace_override_trace_skips_probe():
    record: list = []
    client = _no_call_client(record)
    assert client.detect_trace_namespace("trace") == "trace"
    assert record == []


def test_detect_trace_namespace_override_ots_skips_probe():
    record: list = []
    client = _no_call_client(record)
    assert client.detect_trace_namespace("ots") == "ots"
    assert record == []


def test_detect_trace_namespace_keys_on_code_not_message():
    client = _client_jsonrpc_error(code=-32601, message="boom")
    assert client.detect_trace_namespace(None) == "trace"


def test_detect_trace_namespace_method_worded_message_wrong_code_raises():
    client = _client_jsonrpc_error(code=-32000, message="the method does not exist")
    with pytest.raises(NodeRpcError) as exc:
        client.detect_trace_namespace(None)
    assert exc.value.code == -32000


_PEER = _derived_evm_address(0x9EE7)


def _call_trace(
    sender: str,
    recipient: str,
    value: int,
    block: int,
    tx_hash: str | None = None,
    tx_position: int = 0,
    trace_address: list[int] | None = None,
) -> dict:
    return {
        "type": "call",
        "blockNumber": block,
        "transactionHash": tx_hash or ("0x" + f"{block:064x}"),
        "transactionPosition": tx_position,
        "traceAddress": trace_address if trace_address is not None else [],
        "action": {"from": sender, "to": recipient, "value": hex(value), "callType": "call"},
    }


def _gas_receipt(
    sender: str,
    gas_used: int,
    effective_gas_price: int,
    block: int,
    *,
    tx_index: int = 0,
    tx_hash: str = "0x00",
    status: str = "0x1",
) -> dict:
    return {
        "from": sender,
        "gasUsed": hex(gas_used),
        "effectiveGasPrice": hex(effective_gas_price),
        "blockNumber": hex(block),
        "transactionIndex": hex(tx_index),
        "transactionHash": tx_hash,
        "status": status,
    }


def _receipts_by_hash(receipts: dict):
    def handler(params):
        return receipts[params[0]]

    return handler


def _zero_gas_receipts(sender: str = _HOLDER):
    def handler(_params):
        return _gas_receipt(sender, 0, 0, block=0)

    return handler


def _zero_gas_receipt(sender: str = _HOLDER, *, tx_hash: str = "0x00", tx_index: int = 0) -> dict:
    return _gas_receipt(sender, 0, 0, block=0, tx_index=tx_index, tx_hash=tx_hash)


def test_native_value_deltas_trace_signs_incoming_and_outgoing():
    def trace_filter(params):
        flt = params[0]
        if flt.get("toAddress") == [_HOLDER]:
            return [_call_trace(_PEER, _HOLDER, 1000, block=100)]
        if flt.get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 400, block=200)]
        raise AssertionError(f"unexpected trace_filter params: {flt!r}")

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _zero_gas_receipts(),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")

    assert (100, 1000) in deltas
    assert (200, -400) in deltas
    assert len(deltas) == 2


def _native_trace_filter(transfers):
    incoming = [t for t in transfers if t[0] == "in"]
    outgoing = [t for t in transfers if t[0] == "out"]

    def trace_filter(params):
        flt = params[0]
        if flt.get("toAddress") == [_HOLDER]:
            return [_call_trace(_PEER, _HOLDER, value, block=blk) for _, value, blk in incoming]
        if flt.get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, value, block=blk) for _, value, blk in outgoing]
        raise AssertionError(f"unexpected trace_filter params: {flt!r}")

    return trace_filter


def test_native_measures_trace_folds_and_reconciles_against_get_balance():
    transfers = [("in", 1000, 100), ("out", 400, 200), ("in", 500, 300)]
    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "trace_filter": _native_trace_filter(transfers),
        "eth_getBalance": "0x" + format(1100, "x"),
        "eth_getTransactionReceipt": _zero_gas_receipts(),
    })

    measures = client.native_measures(_HOLDER, cutoff_block=250, trace_namespace_override=None)

    assert measures.balance_at_cutoff == 600
    assert measures.total_volume == 1000
    assert measures.max_balance == 1000


def test_native_measures_with_series_returns_measures_and_per_day_series():
    transfers = [("in", 1000, 100), ("out", 400, 200), ("in", 500, 300)]
    timestamps = {100: 1_609_459_200, 200: 1_609_545_600}

    def get_block(params):
        block = int(params[0], 16)
        return {"number": params[0], "timestamp": hex(timestamps[block])}

    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "trace_filter": _native_trace_filter(transfers),
        "eth_getBalance": "0x" + format(1100, "x"),
        "eth_getBlockByNumber": get_block,
        "eth_getTransactionReceipt": _zero_gas_receipts(),
    })

    measures, series = client.native_measures_with_series(
        _HOLDER, cutoff_block=250, trace_namespace_override=None
    )

    assert measures.balance_at_cutoff == 600 and measures.total_volume == 1000
    assert series == [
        (datetime.date(2021, 1, 1), 1000),
        (datetime.date(2021, 1, 2), 600),
    ]


def test_block_date_memoises_the_block_fetch():
    record: list = []
    client = _client_dispatch(
        {"eth_getBlockByNumber": lambda p: {"number": p[0], "timestamp": hex(1_609_459_200)}},
        record=record,
    )
    assert client._block_date(100) == datetime.date(2021, 1, 1)
    assert client._block_date(100) == datetime.date(2021, 1, 1)
    block_calls = [method for method, _params in record if method == "eth_getBlockByNumber"]
    assert len(block_calls) == 1


def test_native_measures_reconcile_mismatch_raises():
    transfers = [("in", 1000, 100), ("out", 400, 200)]
    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "trace_filter": _native_trace_filter(transfers),
        "eth_getBalance": "0x" + format(750, "x"),
        "eth_getTransactionReceipt": _zero_gas_receipts(),
    })

    with pytest.raises(ReconciliationError) as exc:
        client.native_measures(_HOLDER, cutoff_block=18_000_000, trace_namespace_override="trace")
    msg = str(exc.value)
    assert "600" in msg
    assert "750" in msg


def test_native_measures_trace_charges_gas_so_a_spent_to_zero_address_reconciles():
    tx = "0x" + "a1" * 32
    credit_tx = "0x" + "c1" * 32
    receipts = {
        tx: _gas_receipt(_HOLDER, gas_used=100, effective_gas_price=10, block=200),
        credit_tx: _gas_receipt(_PEER, 0, 0, block=100, tx_hash=credit_tx),
    }

    def trace_filter(params):
        flt = params[0]
        if flt.get("toAddress") == [_HOLDER]:
            return [_call_trace(_PEER, _HOLDER, 1000, block=100, tx_hash=credit_tx)]
        if flt.get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 0, block=200, tx_hash=tx)]
        raise AssertionError(f"unexpected trace_filter params: {flt!r}")

    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash(receipts),
        "eth_getBalance": "0x0",
    })

    measures = client.native_measures(_HOLDER, cutoff_block=250, trace_namespace_override="trace")
    assert measures.balance_at_cutoff == 0
    assert measures.total_volume == 1000
    assert measures.max_balance == 1000


def test_native_value_deltas_trace_charges_gas_per_sent_tx():
    tx_a, tx_b = "0x" + "a" * 64, "0x" + "b" * 64
    receipts = {
        tx_a: _gas_receipt(_HOLDER, gas_used=21000, effective_gas_price=2, block=100),
        tx_b: _gas_receipt(_HOLDER, gas_used=21000, effective_gas_price=3, block=200),
    }

    def trace_filter(params):
        flt = params[0]
        if flt.get("toAddress") == [_HOLDER]:
            return []
        if flt.get("fromAddress") == [_HOLDER]:
            return [
                _call_trace(_HOLDER, _PEER, 0, block=100, tx_hash=tx_a),
                _call_trace(_HOLDER, _PEER, 0, block=200, tx_hash=tx_b),
            ]
        raise AssertionError(f"unexpected trace_filter params: {flt!r}")

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash(receipts),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert sorted(deltas) == [(100, -42000), (200, -63000)]


def test_native_value_deltas_trace_charges_gas_on_a_reverted_tx():
    tx = "0x" + "f" * 64
    receipts = {tx: _gas_receipt(_HOLDER, 50000, 1, block=100, status="0x0")}

    def trace_filter(params):
        if params[0].get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 0, block=100, tx_hash=tx)]
        return []

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash(receipts),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert deltas == [(100, -50000)]


def test_native_value_deltas_trace_gas_missing_effective_gas_price_raises():
    tx = "0x" + "e" * 64
    receipt = {"from": _HOLDER, "gasUsed": hex(21000), "blockNumber": hex(100), "status": "0x1"}

    def trace_filter(params):
        if params[0].get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 0, block=100, tx_hash=tx)]
        return []

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash({tx: receipt}),
    })
    with pytest.raises(NodeRpcError) as exc:
        client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert tx in str(exc.value)


def test_native_value_deltas_trace_gas_null_receipt_raises():
    tx = "0x" + "0" * 63 + "1"

    def trace_filter(params):
        if params[0].get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 0, block=100, tx_hash=tx)]
        return []

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": lambda _p: None,
    })
    with pytest.raises(NodeRpcError) as exc:
        client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert tx in str(exc.value)


def test_native_value_deltas_trace_gas_not_charged_when_address_is_not_the_sender():
    tx = "0x" + "d" * 64
    receipts = {tx: _gas_receipt(_PEER, 21000, 5, block=100)}

    def trace_filter(params):
        if params[0].get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 0, block=100, tx_hash=tx)]
        return []

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash(receipts),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert deltas == []


def test_native_measures_ots_charges_gas_so_a_spent_to_zero_address_reconciles():
    recv = _ots_tx("0xaa", _PEER, _HOLDER, 1000, block=100)
    spend = _ots_tx("0xbb", _HOLDER, _PEER, 0, block=200)

    def search_before(_params):
        return {
            "txs": [spend, recv],
            "receipts": [
                _gas_receipt(_HOLDER, 100, 10, block=200, tx_hash="0xbb"),
                _zero_gas_receipt(_PEER, tx_hash="0xaa"),
            ],
            "lastPage": True,
        }

    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "ots_searchTransactionsBefore": search_before,
        "ots_getInternalOperations": lambda _p: [],
        "eth_getBalance": "0x0",
    })
    measures = client.native_measures(_HOLDER, cutoff_block=250, trace_namespace_override="ots")
    assert measures.balance_at_cutoff == 0
    assert measures.total_volume == 1000
    assert measures.max_balance == 1000


def test_native_measures_trace_peak_uses_true_tx_order_not_credits_first():
    def trace_filter(params):
        flt = params[0]
        if flt.get("toAddress") == [_HOLDER]:
            return [
                _call_trace(_PEER, _HOLDER, 1000, block=90, tx_hash="0x90", tx_position=0),
                _call_trace(_PEER, _HOLDER, 500, block=100, tx_hash="0x105", tx_position=5),
            ]
        if flt.get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 1000, block=100, tx_hash="0x103", tx_position=3)]
        raise AssertionError(f"unexpected trace_filter params: {flt!r}")

    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _zero_gas_receipts(),
        "eth_getBalance": "0x" + format(500, "x"),
    })
    measures = client.native_measures(_HOLDER, cutoff_block=200, trace_namespace_override="trace")
    assert measures.balance_at_cutoff == 500
    assert measures.total_volume == 1500
    assert measures.max_balance == 1000


def test_native_value_deltas_trace_skips_reverted_call_value_but_charges_gas():
    tx = "0x" + "1e" * 32
    reverted = _call_trace(_HOLDER, _PEER, 1000, block=100, tx_hash=tx)
    reverted["error"] = "Reverted"
    receipts = {tx: _gas_receipt(_HOLDER, 500, 1, block=100, tx_hash=tx)}

    def trace_filter(params):
        if params[0].get("fromAddress") == [_HOLDER]:
            return [reverted]
        return []

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash(receipts),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert deltas == [(100, -500)]


def test_native_value_deltas_trace_skips_fully_reverted_tx_value_but_charges_gas():
    tx = "0x" + "2f" * 32
    root = _call_trace(_PEER, _HOLDER, 0, block=100, tx_hash=tx, trace_address=[])
    root["error"] = "Reverted"
    out_child = _call_trace(_HOLDER, _PEER, 2, block=100, tx_hash=tx, trace_address=[0])
    in_child = _call_trace(_PEER, _HOLDER, 7, block=100, tx_hash=tx, trace_address=[1])
    receipts = {tx: _gas_receipt(_HOLDER, 500, 1, block=100, tx_hash=tx, status="0x0")}

    def trace_filter(params):
        flt = params[0]
        if flt.get("fromAddress") == [_HOLDER]:
            return [out_child]
        if flt.get("toAddress") == [_HOLDER]:
            return [root, in_child]
        return []

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash(receipts),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert deltas == [(100, -500)]


def test_native_value_deltas_trace_prebyzantium_rootonly_transfer_counted_without_status():
    tx = "0x" + "3a" * 32
    receipt = _gas_receipt(_HOLDER, 500, 1, block=100, tx_hash=tx)
    del receipt["status"]

    def trace_filter(params):
        if params[0].get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 1000, block=100, tx_hash=tx)]
        return []

    calls: list = []
    client = _client_dispatch(
        {
            "trace_filter": trace_filter,
            "eth_getTransactionReceipt": _receipts_by_hash({tx: receipt}),
        },
        record=calls,
    )
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert deltas == [(100, -500), (100, -1000)]
    assert not any(method == "trace_transaction" for method, _ in calls)


def test_native_value_deltas_trace_prebyzantium_fully_reverted_nonroot_child_dropped_via_trace():
    tx = "0x" + "4b" * 32
    receipt = _gas_receipt(_HOLDER, 500, 1, block=100, tx_hash=tx)
    del receipt["status"]
    child = _call_trace(_PEER, _HOLDER, 7, block=100, tx_hash=tx, trace_address=[0])
    root = _call_trace(_PEER, _PEER, 0, block=100, tx_hash=tx, trace_address=[])
    root["error"] = "Out of gas"

    def trace_filter(params):
        if params[0].get("toAddress") == [_HOLDER]:
            return [child]
        return []

    def trace_transaction(params):
        assert params == [tx]
        return [root, child]

    calls: list = []
    client = _client_dispatch(
        {
            "trace_filter": trace_filter,
            "eth_getTransactionReceipt": _receipts_by_hash({tx: receipt}),
            "trace_transaction": trace_transaction,
        },
        record=calls,
    )
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert deltas == []
    assert any(method == "trace_transaction" for method, _ in calls)


def test_native_value_deltas_trace_postbyzantium_revert_uses_status_not_trace():
    tx = "0x" + "5c" * 32
    receipt = _gas_receipt(_HOLDER, 500, 1, block=100, tx_hash=tx, status="0x0")
    child = _call_trace(_PEER, _HOLDER, 7, block=100, tx_hash=tx, trace_address=[0])

    def trace_filter(params):
        if params[0].get("toAddress") == [_HOLDER]:
            return [child]
        return []

    calls: list = []
    client = _client_dispatch(
        {
            "trace_filter": trace_filter,
            "eth_getTransactionReceipt": _receipts_by_hash({tx: receipt}),
        },
        record=calls,
    )
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert deltas == []
    assert not any(method == "trace_transaction" for method, _ in calls)


def test_tx_reverted_reads_status_when_present_without_tracing():
    calls: list = []
    client = _client_dispatch({}, record=calls)
    assert client._tx_reverted("0x" + "60" * 32, {"status": "0x0"}) is True
    assert client._tx_reverted("0x" + "60" * 32, {"status": "0x1"}) is False
    assert calls == []


def test_tx_reverted_falls_back_to_root_trace_error_when_status_absent():
    tx = "0x" + "61" * 32
    errored_root = _call_trace(_PEER, _HOLDER, 0, block=100, tx_hash=tx, trace_address=[])
    errored_root["error"] = "Bad instruction"
    child = _call_trace(_PEER, _HOLDER, 1, block=100, tx_hash=tx, trace_address=[0])
    client_err = _client_dispatch({"trace_transaction": lambda _p: [errored_root, child]})
    assert client_err._tx_reverted(tx, {}) is True

    clean_root = _call_trace(_PEER, _HOLDER, 0, block=100, tx_hash=tx, trace_address=[])
    client_ok = _client_dispatch({"trace_transaction": lambda _p: [clean_root]})
    assert client_ok._tx_reverted(tx, {}) is False


def test_root_trace_errored_fails_loud_on_null_and_on_missing_root():
    tx = "0x" + "62" * 32
    with pytest.raises(NodeRpcError, match="returned null"):
        _client_dispatch({"trace_transaction": lambda _p: None})._root_trace_errored(tx)
    child_only = [_call_trace(_PEER, _HOLDER, 1, block=100, tx_hash=tx, trace_address=[0])]
    with pytest.raises(NodeRpcError, match="no root"):
        _client_dispatch({"trace_transaction": lambda _p: child_only})._root_trace_errored(tx)


def test_native_value_deltas_trace_charges_eip4844_blob_gas():
    tx = "0x" + "b1" * 32
    receipt = _gas_receipt(_HOLDER, 21000, 2, block=100, tx_hash=tx)
    receipt["blobGasUsed"] = hex(131072)
    receipt["blobGasPrice"] = hex(3)

    def trace_filter(params):
        if params[0].get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 0, block=100, tx_hash=tx)]
        return []

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash({tx: receipt}),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert deltas == [(100, -(21000 * 2 + 131072 * 3))]


def test_native_value_deltas_trace_blob_gas_used_without_price_raises():
    tx = "0x" + "b2" * 32
    receipt = _gas_receipt(_HOLDER, 21000, 2, block=100, tx_hash=tx)
    receipt["blobGasUsed"] = hex(131072)

    def trace_filter(params):
        if params[0].get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 0, block=100, tx_hash=tx)]
        return []

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash({tx: receipt}),
    })
    with pytest.raises(NodeRpcError) as exc:
        client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")
    assert "blobGasPrice" in str(exc.value)


def test_native_value_deltas_ots_receipt_tx_misalignment_raises():
    tx = _ots_tx("0xaa", _PEER, _HOLDER, 1000, block=100)

    def search_before(_params):
        return {
            "txs": [tx],
            "receipts": [_zero_gas_receipt(tx_hash="0xWRONG")],
            "lastPage": True,
        }

    client = _client_dispatch({"ots_searchTransactionsBefore": search_before})
    with pytest.raises(NodeRpcError) as exc:
        client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="ots")
    assert "misaligned" in str(exc.value)


def test_native_value_deltas_ots_skips_reverted_tx_value_but_charges_gas():
    tx = _ots_tx("0xaa", _HOLDER, _PEER, 1000, block=100)

    def search_before(_params):
        return {
            "txs": [tx],
            "receipts": [_gas_receipt(_HOLDER, 500, 1, block=100, tx_hash="0xaa", status="0x0")],
            "lastPage": True,
        }

    client = _client_dispatch({"ots_searchTransactionsBefore": search_before})
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="ots")
    assert deltas == [(100, -500)]


def test_native_value_deltas_ots_prebyzantium_revert_via_trace():
    tx = _ots_tx("0xaa", _HOLDER, _PEER, 1000, block=100)
    receipt = _gas_receipt(_HOLDER, 500, 1, block=100, tx_hash="0xaa")
    del receipt["status"]
    root = _call_trace(_HOLDER, _PEER, 1000, block=100, tx_hash="0xaa", trace_address=[])
    root["error"] = "Out of gas"

    def search_before(_params):
        return {"txs": [tx], "receipts": [receipt], "lastPage": True}

    client = _client_dispatch({
        "ots_searchTransactionsBefore": search_before,
        "trace_transaction": lambda _p: [root],
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="ots")
    assert deltas == [(100, -500)]


def test_native_measures_trace_gas_charged_before_same_tx_internal_credit():
    gas_tx = "0x" + "d0" * 32

    def trace_filter(params):
        flt = params[0]
        if flt.get("toAddress") == [_HOLDER]:
            return [
                _call_trace(_PEER, _HOLDER, 1000, block=90, tx_hash="0x90", tx_position=0),
                _call_trace(
                    _PEER, _HOLDER, 500, block=100, tx_hash=gas_tx, tx_position=0, trace_address=[0]
                ),
            ]
        if flt.get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 0, block=100, tx_hash=gas_tx, tx_position=0)]
        raise AssertionError(f"unexpected trace_filter params: {flt!r}")

    receipts = {
        gas_tx: _gas_receipt(_HOLDER, 300, 1, block=100, tx_index=0, tx_hash=gas_tx),
        "0x90": _gas_receipt(_PEER, 0, 0, block=90, tx_hash="0x90"),
    }
    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _receipts_by_hash(receipts),
        "eth_getBalance": "0x" + format(1200, "x"),
    })
    measures = client.native_measures(_HOLDER, cutoff_block=200, trace_namespace_override="trace")
    assert measures.balance_at_cutoff == 1200
    assert measures.max_balance == 1200


def test_native_measures_ots_gas_charged_before_same_tx_internal_credit():
    prior = _ots_tx("0x90", _PEER, _HOLDER, 1000, block=90)
    gas_tx = _ots_tx("0x100", _HOLDER, _PEER, 0, block=100)

    def search_before(_params):
        return {
            "txs": [gas_tx, prior],
            "receipts": [
                _gas_receipt(_HOLDER, 300, 1, block=100, tx_hash="0x100", tx_index=0),
                _zero_gas_receipt(_PEER, tx_hash="0x90"),
            ],
            "lastPage": True,
        }

    def internal_ops(params):
        if params[0] == "0x100":
            return [{"type": 0, "from": _PEER, "to": _HOLDER, "value": hex(500)}]
        return []

    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "ots_searchTransactionsBefore": search_before,
        "ots_getInternalOperations": internal_ops,
        "eth_getBalance": "0x" + format(1200, "x"),
    })
    measures = client.native_measures(_HOLDER, cutoff_block=200, trace_namespace_override="ots")
    assert measures.balance_at_cutoff == 1200
    assert measures.max_balance == 1200


def _ots_tx(tx_hash: str, sender: str, recipient: str, value: int, block: int) -> dict:
    return {
        "hash": tx_hash,
        "from": sender,
        "to": recipient,
        "value": hex(value),
        "blockNumber": hex(block),
    }


def test_native_value_deltas_ots_matches_trace_for_equivalent_data():
    incoming_tx = _ots_tx("0xaa", _PEER, _HOLDER, 1000, block=100)
    outgoing_tx = _ots_tx("0xbb", _HOLDER, _PEER, 400, block=200)

    def search_before(_params):
        return {
            "txs": [incoming_tx, outgoing_tx],
            "receipts": [
                _zero_gas_receipt(tx_hash="0xaa"),
                _zero_gas_receipt(tx_hash="0xbb"),
            ],
            "lastPage": True,
        }

    def internal_ops(_params):
        return []

    ots_client = _client_dispatch({
        "ots_searchTransactionsBefore": search_before,
        "ots_getInternalOperations": internal_ops,
    })
    ots_deltas = ots_client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="ots")

    trace_client = _client_dispatch({
        "trace_filter": _native_trace_filter([("in", 1000, 100), ("out", 400, 200)]),
        "eth_getTransactionReceipt": _zero_gas_receipts(),
    })
    trace_deltas = trace_client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")

    assert sorted(ots_deltas) == sorted(trace_deltas) == [(100, 1000), (200, -400)]


def test_native_value_deltas_ots_includes_internal_operations():
    outer = _ots_tx("0xcc", _PEER, _CONTRACT, 0, block=300)

    def search_before(_params):
        return {
            "txs": [outer],
            "receipts": [_zero_gas_receipt(_PEER, tx_hash="0xcc")],
            "lastPage": True,
        }

    def internal_ops(params):
        assert params[0] == "0xcc"
        return [{"type": 0, "from": _CONTRACT, "to": _HOLDER, "value": hex(700)}]

    client = _client_dispatch({
        "ots_searchTransactionsBefore": search_before,
        "ots_getInternalOperations": internal_ops,
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="ots")

    assert deltas == [(300, 700)]


def test_native_value_deltas_trace_create_endowment_and_suicide_refund():
    create = {
        "type": "create",
        "blockNumber": 400,
        "transactionHash": "0x" + f"{400:064x}",
        "transactionPosition": 0,
        "traceAddress": [],
        "action": {"from": _HOLDER, "value": hex(2000), "init": "0x60"},
    }
    suicide = {
        "type": "suicide",
        "blockNumber": 500,
        "transactionHash": "0x" + f"{500:064x}",
        "transactionPosition": 0,
        "traceAddress": [],
        "action": {"address": _PEER, "refundAddress": _HOLDER, "balance": hex(900)},
    }

    def trace_filter(params):
        flt = params[0]
        if flt.get("fromAddress") == [_HOLDER]:
            return [create]
        if flt.get("toAddress") == [_HOLDER]:
            return [suicide]
        raise AssertionError(f"unexpected trace_filter params: {flt!r}")

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _zero_gas_receipts(),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")

    assert sorted(deltas) == [(400, -2000), (500, 900)]


def test_native_measures_null_trace_filter_raises_not_partial():
    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "trace_filter": None,
        "eth_getBalance": "0x0",
    })
    with pytest.raises(NodeRpcError) as exc:
        client.native_measures(_HOLDER, cutoff_block=250, trace_namespace_override="trace")
    assert _HOLDER in str(exc.value)


def test_native_measures_cutoff_boundary_is_inclusive():
    transfers = [("in", 1000, 100), ("out", 400, 200)]
    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "trace_filter": _native_trace_filter(transfers),
        "eth_getBalance": "0x" + format(600, "x"),
        "eth_getTransactionReceipt": _zero_gas_receipts(),
    })

    measures = client.native_measures(_HOLDER, cutoff_block=200, trace_namespace_override="trace")

    assert measures.balance_at_cutoff == 600
    assert measures.total_volume == 1000


def test_native_measures_unknown_namespace_raises():
    client = _client_dispatch({})
    with pytest.raises(ValueError) as exc:
        client.native_value_deltas(_HOLDER, to_block=100, namespace="bogus")
    assert "bogus" in str(exc.value)


def test_native_value_deltas_ots_orders_within_block_chronologically():
    credit_tx = _ots_tx("0xc0", _PEER, _HOLDER, 1000, block=100)
    debit_tx = _ots_tx("0xde", _HOLDER, _PEER, 700, block=100)

    def search_before(_params):
        return {
            "txs": [debit_tx, credit_tx],
            "receipts": [
                _zero_gas_receipt(tx_hash="0xde", tx_index=1),
                _zero_gas_receipt(tx_hash="0xc0", tx_index=0),
            ],
            "lastPage": True,
        }

    def internal_ops(_params):
        return []

    client = _client_dispatch({
        "ots_searchTransactionsBefore": search_before,
        "ots_getInternalOperations": internal_ops,
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="ots")

    assert deltas == [(100, 1000), (100, -700)]


def test_native_measures_ots_same_block_spend_after_credit_no_false_incomplete():
    credit_tx = _ots_tx("0xc0", _PEER, _HOLDER, 1000, block=100)
    debit_tx = _ots_tx("0xde", _HOLDER, _PEER, 700, block=100)

    def search_before(_params):
        return {
            "txs": [debit_tx, credit_tx],
            "receipts": [
                _zero_gas_receipt(tx_hash="0xde", tx_index=1),
                _zero_gas_receipt(tx_hash="0xc0", tx_index=0),
            ],
            "lastPage": True,
        }

    def internal_ops(_params):
        return []

    client = _client_dispatch({
        "eth_blockNumber": hex(999),
        "ots_searchTransactionsBefore": search_before,
        "ots_getInternalOperations": internal_ops,
        "eth_getBalance": "0x" + format(300, "x"),
    })

    measures = client.native_measures(_HOLDER, cutoff_block=200, trace_namespace_override="ots")

    assert measures.balance_at_cutoff == 300
    assert measures.total_volume == 1000
    assert measures.max_balance == 1000


def test_native_value_deltas_trace_orders_within_block_by_transaction_position():
    def trace_filter(params):
        flt = params[0]
        if flt.get("toAddress") == [_HOLDER]:
            return [_call_trace(_PEER, _HOLDER, 1000, block=100, tx_hash="0x102", tx_position=2)]
        if flt.get("fromAddress") == [_HOLDER]:
            return [_call_trace(_HOLDER, _PEER, 700, block=100, tx_hash="0x104", tx_position=4)]
        raise AssertionError(f"unexpected trace_filter params: {flt!r}")

    client = _client_dispatch({
        "trace_filter": trace_filter,
        "eth_getTransactionReceipt": _zero_gas_receipts(),
    })
    deltas = client.native_value_deltas(_HOLDER, to_block=18_000_000, namespace="trace")

    assert deltas == [(100, 1000), (100, -700)]


def test_erigon_local_node_ignores_ambient_http_proxy(monkeypatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:57933")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:57933")
    client = ErigonClient(_URL)
    proxied = [str(pat.pattern) for pat in client._client._mounts if pat.matches(httpx.URL(_URL))]
    assert proxied == [], f"local node call would be routed through a proxy: {proxied}"
