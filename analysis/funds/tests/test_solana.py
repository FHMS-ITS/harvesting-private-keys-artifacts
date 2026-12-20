from __future__ import annotations

import datetime
import json

import httpx
import pytest

from analysis.funds import solana
from analysis.funds.errors import ReconciliationError, SolanaRpcError
from analysis.funds.measures import Measures
from analysis.funds.solana import SolanaClient

_STAKE_PROGRAM = "Stake11111111111111111111111111111111111111"

_URL = "http://127.0.0.1:8899"
_SYS = "11111111111111111111111111111111"


def _client(handler) -> SolanaClient:
    return SolanaClient(_URL, transport=httpx.MockTransport(handler))


def test_get_balance_returns_lamports_value() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert payload["method"] == "getBalance"
        assert payload["params"][0] == _SYS
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {"context": {"slot": 1}, "value": 42},
            },
        )

    assert _client(handler).get_balance(_SYS) == 42


def test_get_balance_null_value_raises_not_zero() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {"context": {"slot": 1}, "value": None},
            },
        )

    with pytest.raises(SolanaRpcError, match="refusing to treat a missing balance as 0"):
        _client(handler).get_balance(_SYS)


def test_rpc_error_object_raises_with_code() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": payload["id"],
                "error": {"code": -32602, "message": "Invalid param: Invalid"},
            },
        )

    with pytest.raises(SolanaRpcError) as exc:
        _client(handler).get_balance("not-a-valid-pubkey")
    assert exc.value.code == -32602


def test_transport_error_raises_with_no_code() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="upstream down")

    with pytest.raises(SolanaRpcError) as exc:
        _client(handler).get_balance(_SYS)
    assert exc.value.code is None


def _sig_entry(signature: str, slot: int, *, err=None) -> dict:
    return {
        "signature": signature,
        "slot": slot,
        "err": err,
        "transactionIndex": 0,
        "blockTime": 1_700_000_000 + slot,
        "confirmationStatus": "finalized",
        "memo": None,
    }


def test_iter_signatures_paginates_and_reverses_to_chronological() -> None:
    pages = {
        None: [_sig_entry("C", 30), _sig_entry("B", 20)],
        "B": [_sig_entry("A", 10, err={"InstructionError": [0, "Custom"]})],
    }
    seen_before: list = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert payload["method"] == "getSignaturesForAddress"
        address, opts = payload["params"]
        assert address == "ADDR" and opts["limit"] == 2
        before = opts.get("before")
        seen_before.append(before)
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": payload["id"], "result": pages[before]}
        )

    entries = list(_client(handler).iter_signatures("ADDR", limit=2))
    assert [e["signature"] for e in entries] == ["A", "B", "C"]
    assert seen_before == [None, "B"]
    assert entries[0]["err"] is not None


def test_has_signature_true_when_a_signature_exists() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert payload["method"] == "getSignaturesForAddress"
        address, opts = payload["params"]
        assert address == "ADDR" and opts["limit"] == 1
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": payload["id"], "result": [_sig_entry("s", 10)]}
        )

    assert _client(handler).has_signature("ADDR") is True


def test_has_signature_false_on_empty_history() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": []})

    assert _client(handler).has_signature("ADDR") is False


def test_has_signature_null_page_fails_loud() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": None})

    with pytest.raises(SolanaRpcError, match="null"):
        _client(handler).has_signature("ADDR")


def _scalar_handler(method: str, result):
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert payload["method"] == method
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})

    return handler


def test_get_slot_returns_finalized_head() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert payload["method"] == "getSlot"
        assert payload["params"] == [{"commitment": "finalized"}]
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": payload["id"], "result": 250_123_456}
        )

    assert _client(handler).get_slot() == 250_123_456


def test_get_slot_null_fails_loud() -> None:
    with pytest.raises(SolanaRpcError, match="getSlot"):
        _client(_scalar_handler("getSlot", None)).get_slot()


def test_get_first_available_block_returns_floor() -> None:
    assert (
        _client(_scalar_handler("getFirstAvailableBlock", 8_000_000)).get_first_available_block()
        == 8_000_000
    )


def test_get_blocks_returns_confirmed_slot_array() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        assert payload["method"] == "getBlocks"
        assert payload["params"] == [100, 105]
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": payload["id"], "result": [100, 102, 105]}
        )

    assert _client(handler).get_blocks(100, 105) == [100, 102, 105]


def test_get_blocks_empty_range_is_empty_list() -> None:
    assert _client(_scalar_handler("getBlocks", [])).get_blocks(100, 105) == []


def test_get_blocks_null_fails_loud() -> None:
    with pytest.raises(SolanaRpcError, match="getBlocks"):
        _client(_scalar_handler("getBlocks", None)).get_blocks(1, 2)


def test_get_block_time_returns_unix_seconds() -> None:
    assert _client(_scalar_handler("getBlockTime", 1_700_000_000)).get_block_time(123) == (
        1_700_000_000
    )


def test_get_block_time_null_fails_loud() -> None:
    with pytest.raises(SolanaRpcError, match="getBlockTime|blockTime"):
        _client(_scalar_handler("getBlockTime", None)).get_block_time(123)


def _batch_handler(batch_sizes: list[int], *, drop_id=None, error_id=None):
    def handler(request: httpx.Request) -> httpx.Response:
        reqs = json.loads(request.content)
        assert isinstance(reqs, list)
        batch_sizes.append(len(reqs))
        responses = []
        for r in reqs:
            assert r["method"] == "getTransaction"
            sig = r["params"][0]
            assert r["params"][1] == {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}
            if r["id"] == drop_id:
                continue
            if r["id"] == error_id:
                responses.append({
                    "jsonrpc": "2.0",
                    "id": r["id"],
                    "error": {"code": -32004, "message": "block not available"},
                })
                continue
            responses.append({
                "jsonrpc": "2.0",
                "id": r["id"],
                "result": {"slot": int(sig[1:]), "transaction": {"signatures": [sig]}},
            })
        return httpx.Response(200, json=responses)

    return handler


def test_get_transactions_batches_at_500_and_preserves_order() -> None:
    sizes: list[int] = []
    sigs = [f"s{i}" for i in range(501)]
    results = _client(_batch_handler(sizes)).get_transactions(sigs)
    assert sizes == [500, 1]
    assert [r["slot"] for r in results] == list(range(501))
    assert [r["transaction"]["signatures"][0] for r in results] == sigs


def test_get_transactions_partial_batch_fails_loud() -> None:
    with pytest.raises(SolanaRpcError, match="missing|partial|id"):
        _client(_batch_handler([], drop_id=2)).get_transactions([f"s{i}" for i in range(4)])


def test_get_transactions_error_entry_in_batch_fails_loud_with_code() -> None:
    with pytest.raises(SolanaRpcError) as exc:
        _client(_batch_handler([], error_id=1)).get_transactions([f"s{i}" for i in range(3)])
    assert exc.value.code == -32004


def _tx(
    slot: int, tx_index: int, account_deltas, *, err=None, source_by_key=None, block_time=None
) -> dict:
    keys, pre, post = [], [], []
    for pubkey, p0, p1 in account_deltas:
        keys.append({
            "pubkey": pubkey,
            "signer": False,
            "source": (source_by_key or {}).get(pubkey, "transaction"),
            "writable": True,
        })
        pre.append(p0)
        post.append(p1)
    return {
        "slot": slot,
        "transactionIndex": tx_index,
        "version": 0,
        "blockTime": block_time if block_time is not None else 1_700_000_000 + slot,
        "meta": {
            "err": err,
            "fee": 5000,
            "preBalances": pre,
            "postBalances": post,
            "preTokenBalances": [],
            "postTokenBalances": [],
            "innerInstructions": [],
        },
        "transaction": {
            "message": {"accountKeys": keys, "recentBlockhash": "x", "instructions": []},
            "signatures": [f"sig{slot}_{tx_index}"],
        },
    }


def test_ordered_lamport_deltas_orders_by_slot_then_txindex() -> None:
    w = "WALLET"
    txs = [
        _tx(30, 1, [(w, 100, 200), ("other", 5, 5)]),
        _tx(20, 5, [("other", 9, 9), (w, 0, 1000)]),
        _tx(30, 0, [(w, 200, 160)]),
    ]
    assert solana._ordered_lamport_deltas(txs, w) == [(20, 5, 1000), (30, 0, -40), (30, 1, 100)]


def test_ordered_lamport_deltas_includes_failed_tx_fee_debit() -> None:
    w = "WALLET"
    txs = [_tx(10, 0, [(w, 100, 95)], err={"InstructionError": [0, "Custom"]})]
    assert solana._ordered_lamport_deltas(txs, w) == [(10, 0, -5)]


def test_ordered_lamport_deltas_resolves_alt_loaded_wallet_index() -> None:
    w = "WALLET"
    txs = [
        _tx(
            15,
            0,
            [("static0", 1, 1), ("static1", 2, 2), (w, 500, 700)],
            source_by_key={w: "lookupTable"},
        )
    ]
    wallet_entry = next(
        k for k in txs[0]["transaction"]["message"]["accountKeys"] if k["pubkey"] == w
    )
    assert wallet_entry["source"] == "lookupTable"
    assert solana._ordered_lamport_deltas(txs, w) == [(15, 0, 200)]


def test_ordered_lamport_deltas_slices_to_cutoff_slot_inclusive() -> None:
    w = "WALLET"
    txs = [
        _tx(10, 0, [(w, 0, 100)]),
        _tx(20, 0, [(w, 100, 150)]),
        _tx(50, 0, [(w, 150, 300)]),
    ]
    assert solana._ordered_lamport_deltas(txs, w, to_slot=20) == [(10, 0, 100), (20, 0, 50)]


def test_ordered_lamport_deltas_wallet_absent_from_account_keys_fails_loud() -> None:
    txs = [_tx(10, 0, [("a", 1, 1), ("b", 2, 2)])]
    with pytest.raises(SolanaRpcError, match="not among|account"):
        solana._ordered_lamport_deltas(txs, "WALLET")


def _history_transport(txs, *, head_balance, owner=_SYS, account_exists=True):
    by_sig = {tx["transaction"]["signatures"][0]: tx for tx in txs}
    newest_first = sorted(txs, key=lambda t: (t["slot"], t["transactionIndex"]), reverse=True)
    entries = [
        {
            "signature": t["transaction"]["signatures"][0],
            "slot": t["slot"],
            "err": t["meta"]["err"],
            "transactionIndex": t["transactionIndex"],
        }
        for t in newest_first
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if isinstance(body, list):
            return httpx.Response(
                200,
                json=[
                    {"jsonrpc": "2.0", "id": r["id"], "result": by_sig[r["params"][0]]}
                    for r in body
                ],
            )
        i, method = body["id"], body["method"]
        if method == "getAccountInfo":
            value = {"owner": owner, "lamports": head_balance} if account_exists else None
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": i,
                    "result": {"context": {"slot": 999}, "value": value},
                },
            )
        if method == "getBalance":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": i,
                    "result": {"context": {"slot": 999}, "value": head_balance},
                },
            )
        if method == "getSignaturesForAddress":
            before = body["params"][1].get("before")
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": i, "result": entries if before is None else []}
            )
        raise AssertionError(f"unexpected method {method}")

    return handler


def test_native_measures_reconciles_at_head_and_slices_to_cutoff() -> None:
    w = "WALLET"
    txs = [
        _tx(5, 0, [(w, 0, 100)]),
        _tx(10, 0, [(w, 100, 60)]),
        _tx(15, 0, [(w, 60, 70)]),
        _tx(20, 0, [(w, 70, 570)]),
    ]
    m = _client(_history_transport(txs, head_balance=570)).native_measures(w, cutoff_slot=15)
    assert m == Measures(balance_at_cutoff=70, total_volume=110, max_balance=100)


def test_native_measures_non_system_owned_account_fails_loud() -> None:
    w = "WALLET"
    txs = [_tx(10, 0, [(w, 0, 100)])]
    client = _client(_history_transport(txs, head_balance=100, owner=_STAKE_PROGRAM))
    with pytest.raises(SolanaRpcError, match="not the System Program"):
        client.native_measures(w, cutoff_slot=999)


def test_native_measures_reconcile_mismatch_raises() -> None:
    w = "WALLET"
    txs = [_tx(10, 0, [(w, 0, 100)])]
    client = _client(_history_transport(txs, head_balance=999))
    with pytest.raises(ReconciliationError):
        client.native_measures(w, cutoff_slot=999)


def test_native_measures_closed_account_at_head_proceeds() -> None:
    w = "WALLET"
    txs = [_tx(10, 0, [(w, 0, 100)]), _tx(20, 0, [(w, 100, 0)])]
    client = _client(_history_transport(txs, head_balance=0, account_exists=False))
    m = client.native_measures(w, cutoff_slot=999)
    assert m == Measures(balance_at_cutoff=0, total_volume=100, max_balance=100)


def test_native_measures_closed_account_nonzero_fold_still_reconciles_loud() -> None:
    w = "WALLET"
    txs = [_tx(10, 0, [(w, 0, 100)])]
    client = _client(_history_transport(txs, head_balance=0, account_exists=False))
    with pytest.raises(ReconciliationError):
        client.native_measures(w, cutoff_slot=999)


def test_native_measures_with_series_dates_by_blocktime():
    w = "WALLET"
    d1, d2 = 1_609_459_200, 1_609_545_600
    txs = [
        _tx(5, 0, [(w, 0, 100)], block_time=d1),
        _tx(10, 0, [(w, 100, 60)], block_time=d1 + 100),
        _tx(15, 0, [(w, 60, 70)], block_time=d2),
        _tx(20, 0, [(w, 70, 570)], block_time=d2 + 100),
    ]
    client = _client(_history_transport(txs, head_balance=570))
    measures, series = client.native_measures_with_series(w, cutoff_slot=15)
    assert measures == Measures(balance_at_cutoff=70, total_volume=110, max_balance=100)
    assert series == [
        (datetime.date(2021, 1, 1), 60),
        (datetime.date(2021, 1, 2), 70),
    ]


def test_native_measures_with_series_missing_blocktime_fails_loud():
    w = "WALLET"
    txs = [_tx(5, 0, [(w, 0, 100)], block_time=None)]
    txs[0]["blockTime"] = None
    client = _client(_history_transport(txs, head_balance=100))
    with pytest.raises(SolanaRpcError, match="no blockTime"):
        client.native_measures_with_series(w, cutoff_slot=999)


def test_solana_local_node_ignores_ambient_http_proxy(monkeypatch) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:57933")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:57933")
    client = SolanaClient(_URL)
    proxied = [str(pat.pattern) for pat in client._client._mounts if pat.matches(httpx.URL(_URL))]
    assert proxied == [], f"local node call would be routed through a proxy: {proxied}"
