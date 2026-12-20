import hashlib

import httpx
import pytest

from analysis.funds.errors import EsploraError, IncompleteHistoryError, ReconciliationError
from analysis.funds.esplora import EsploraClient, reconstruct_measures_with_series

_URL = "http://127.0.0.1:3000"
_SPK = bytes.fromhex("76a914" + "11" * 20 + "88ac")
_SPK_HEX = _SPK.hex()
_OTHER = "76a914" + "22" * 20 + "88ac"
_SH = hashlib.sha256(_SPK).digest().hex()


def _tx(txid, height, vins, vouts, block_time=1_600_000_000):
    return {
        "txid": txid,
        "status": {"confirmed": True, "block_height": height, "block_time": block_time},
        "vin": [
            {"prevout": None if spk is None else {"scriptpubkey": spk, "value": v}}
            for spk, v in vins
        ],
        "vout": [{"scriptpubkey": spk, "value": v} for spk, v in vouts],
    }


def _client(
    newest_first_txs, *, balance=None, page_size=1000, tip=None, headers=None, txs_cap=None
):
    if balance is None:
        balance = 0
        for t in newest_first_txs:
            for vin in t["vin"]:
                po = vin["prevout"]
                if po and po["scriptpubkey"] == _SPK_HEX:
                    balance -= po["value"]
            for vout in t["vout"]:
                if vout["scriptpubkey"] == _SPK_HEX:
                    balance += vout["value"]

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.startswith(f"/scripthash/{_SH}/txs/chain"):
            rest = path[len(f"/scripthash/{_SH}/txs/chain") :].lstrip("/")
            if not rest:
                start = 0
            else:
                ids = [t["txid"] for t in newest_first_txs]
                start = ids.index(rest) + 1
            return httpx.Response(200, json=newest_first_txs[start : start + page_size])
        if path == f"/scripthash/{_SH}/txs":
            return httpx.Response(200, json=newest_first_txs[:txs_cap])
        if path == f"/scripthash/{_SH}":
            return (
                httpx.Response(
                    200,
                    json={"chain_stats": {"funded_txo_sum": max(balance, 0), "spent_txo_sum": 0}},
                )
                if balance >= 0
                else httpx.Response(
                    200, json={"chain_stats": {"funded_txo_sum": 0, "spent_txo_sum": -balance}}
                )
            )
        if path == "/blocks/tip/height":
            return httpx.Response(200, json=tip)
        if path.startswith("/block-height/"):
            return httpx.Response(200, text="deadbeefhash")
        if path == "/block/deadbeefhash":
            return httpx.Response(200, json=(headers or {"timestamp": 1_600_000_000}))
        return httpx.Response(404, text="not found")

    return EsploraClient(_URL, transport=httpx.MockTransport(handler))


def test_scripthash_is_forward_sha256_not_reversed():
    assert EsploraClient.scripthash(_SPK) == hashlib.sha256(_SPK).digest().hex()
    assert EsploraClient.scripthash(_SPK) != hashlib.sha256(_SPK).digest()[::-1].hex()


def test_confirmed_txs_pages_and_returns_oldest_first():
    newest = [
        _tx("C", 3, [], [(_SPK_HEX, 3)]),
        _tx("B", 2, [], [(_SPK_HEX, 2)]),
        _tx("A", 1, [], [(_SPK_HEX, 1)]),
    ]
    got = _client(newest, page_size=1).confirmed_txs(_SH)
    assert [t["txid"] for t in got] == ["A", "B", "C"]


def test_confirmed_txs_empty_history_is_empty_list():
    assert _client([]).confirmed_txs(_SH) == []


def test_confirmed_txs_non_list_page_raises():
    def handler(request):
        return httpx.Response(200, json={"not": "a list"})

    client = EsploraClient(_URL, transport=httpx.MockTransport(handler))
    with pytest.raises(EsploraError, match="non-list"):
        client.confirmed_txs(_SH)


def test_get_balance_is_funded_minus_spent():
    assert _client([], balance=0).get_balance(_SH) == 0

    def handler(request):
        return httpx.Response(200, json={"chain_stats": {"funded_txo_sum": 10, "spent_txo_sum": 3}})

    assert EsploraClient(_URL, transport=httpx.MockTransport(handler)).get_balance(_SH) == 7


def test_get_balance_missing_chain_stats_raises_not_zero():
    def handler(request):
        return httpx.Response(200, json={"no_chain_stats": True})

    with pytest.raises(EsploraError, match="chain_stats"):
        EsploraClient(_URL, transport=httpx.MockTransport(handler)).get_balance(_SH)


def test_transport_error_raises_esplora_error():
    def handler(request):
        return httpx.Response(503, text="down")

    with pytest.raises(EsploraError):
        EsploraClient(_URL, transport=httpx.MockTransport(handler)).get_balance(_SH)


def test_touched_since_true_in_window_false_below():
    newest = [_tx("C", 300, [], [(_SPK_HEX, 1)]), _tx("A", 100, [], [(_SPK_HEX, 1)])]
    c = _client(newest)
    assert c.touched_since(_SH, 200, 400) is True
    assert c.touched_since(_SH, 350, 400) is False


def test_touched_since_no_confirmed_history_is_false():
    assert _client([]).touched_since(_SH, 100, 200) is False


def test_touched_since_mempool_only_tx_is_false():
    mempool = {
        "txid": "M",
        "status": {"confirmed": False},
        "vin": [],
        "vout": [{"scriptpubkey": _SPK_HEX, "value": 5}],
    }
    assert _client([mempool]).touched_since(_SH, 100, 200) is False


def test_touched_since_conservative_when_bounded_page_sits_above_window():
    newest = [
        _tx("E", 500, [], [(_SPK_HEX, 1)]),
        _tx("D", 450, [], [(_SPK_HEX, 1)]),
        _tx("A", 150, [], [(_SPK_HEX, 1)]),
    ]
    c = _client(newest, txs_cap=2)
    assert c.touched_since(_SH, 100, 200) is True
    assert _client(newest).touched_since(_SH, 100, 200) is True


@pytest.mark.parametrize("bad_height", ["300", True])
def test_touched_since_rejects_non_integer_block_height(bad_height):
    bad = {
        "txid": "B",
        "status": {"confirmed": True, "block_height": bad_height},
        "vin": [],
        "vout": [{"scriptpubkey": _SPK_HEX, "value": 1}],
    }
    with pytest.raises(EsploraError, match="non-integer block_height"):
        _client([bad]).touched_since(_SH, 100, 400)


def test_tip_height_and_block_header():
    c = _client([], tip=905123, headers={"timestamp": 1_700_000_000})
    assert c.tip_height() == 905123
    assert c.block_header(42) == {"timestamp": 1_700_000_000}


def test_block_header_missing_timestamp_raises():
    c = _client([], headers={"no": "ts"})
    with pytest.raises(EsploraError, match="timestamp"):
        c.block_header(42)


def test_reconstruct_none_for_unused_address():
    assert reconstruct_measures_with_series(_client([]), _SPK, cutoff_height=1_000) is None


def test_reconstruct_fund_then_partial_spend_measures_and_series():
    newest = [
        _tx("spend", 2, [(_SPK_HEX, 100)], [(_OTHER, 30), (_SPK_HEX, 70)]),
        _tx("recv", 1, [(None, 0)], [(_SPK_HEX, 100)]),
    ]
    measures, series = reconstruct_measures_with_series(_client(newest), _SPK, cutoff_height=10)
    assert measures.balance_at_cutoff == 70
    assert measures.total_volume == 170
    assert measures.max_balance == 100
    assert series[-1][1] == 70


def test_reconstruct_debit_before_credit_bounds_max_balance():
    newest = [
        _tx("t2", 2, [(_SPK_HEX, 100)], [(_SPK_HEX, 90)]),
        _tx("t1", 1, [(None, 0)], [(_SPK_HEX, 100)]),
    ]
    measures, _ = reconstruct_measures_with_series(_client(newest), _SPK, cutoff_height=10)
    assert measures.max_balance == 100
    assert measures.balance_at_cutoff == 90


def test_reconstruct_cutoff_excludes_later_txs_but_reconciles_at_head():
    newest = [
        _tx("late", 5, [(None, 0)], [(_SPK_HEX, 50)]),
        _tx("early", 1, [(None, 0)], [(_SPK_HEX, 100)]),
    ]
    measures, _ = reconstruct_measures_with_series(_client(newest), _SPK, cutoff_height=1)
    assert measures.balance_at_cutoff == 100
    assert measures.total_volume == 100


def test_reconstruct_reconcile_mismatch_raises():
    newest = [_tx("recv", 1, [(None, 0)], [(_SPK_HEX, 100)])]
    with pytest.raises(ReconciliationError):
        reconstruct_measures_with_series(_client(newest, balance=999), _SPK, cutoff_height=10)


def test_reconstruct_coinbase_and_foreign_inputs_are_not_debits():
    newest = [_tx("recv", 1, [(None, 0), (_OTHER, 500)], [(_SPK_HEX, 100), (_OTHER, 400)])]
    measures, _ = reconstruct_measures_with_series(_client(newest), _SPK, cutoff_height=10)
    assert measures.balance_at_cutoff == 100


def test_reconstruct_missing_block_height_raises():
    tx = _tx("bad", 1, [(None, 0)], [(_SPK_HEX, 100)])
    tx["status"]["block_height"] = None
    with pytest.raises(EsploraError, match="block_height"):
        reconstruct_measures_with_series(_client([tx]), _SPK, cutoff_height=10)


def test_reconstruct_incomplete_history_negative_prefix_raises():
    newest = [_tx("spend", 1, [(_SPK_HEX, 50)], [(_OTHER, 50)])]
    with pytest.raises(IncompleteHistoryError):
        reconstruct_measures_with_series(_client(newest, balance=-50), _SPK, cutoff_height=10)


def test_tip_height_rejects_bool():
    def handler(request):
        return httpx.Response(200, json=True)

    with pytest.raises(EsploraError, match="non-int"):
        EsploraClient(_URL, transport=httpx.MockTransport(handler)).tip_height()


def test_block_header_rejects_bool_timestamp():
    with pytest.raises(EsploraError, match="timestamp"):
        _client([], headers={"timestamp": True}).block_header(1)


def test_get_balance_non_integer_sums_raise():
    def handler(request):
        return httpx.Response(
            200, json={"chain_stats": {"funded_txo_sum": "10", "spent_txo_sum": 3}}
        )

    with pytest.raises(EsploraError, match="non-integer"):
        EsploraClient(_URL, transport=httpx.MockTransport(handler)).get_balance(_SH)


def test_reconstruct_missing_block_time_raises():
    tx = _tx("bad", 1, [(None, 0)], [(_SPK_HEX, 100)])
    del tx["status"]["block_time"]
    with pytest.raises(EsploraError, match="block_time"):
        reconstruct_measures_with_series(_client([tx]), _SPK, cutoff_height=10)


def test_reconstruct_output_missing_scriptpubkey_raises():
    tx = _tx("bad", 1, [(None, 0)], [(_SPK_HEX, 100)])
    del tx["vout"][0]["scriptpubkey"]
    with pytest.raises(EsploraError, match="scriptpubkey"):
        reconstruct_measures_with_series(_client([tx], balance=0), _SPK, cutoff_height=10)


def test_reconstruct_output_non_integer_value_raises():
    tx = _tx("bad", 1, [(None, 0)], [(_SPK_HEX, 100)])
    tx["vout"][0]["value"] = "100"
    with pytest.raises(EsploraError, match="non-integer value"):
        reconstruct_measures_with_series(_client([tx], balance=0), _SPK, cutoff_height=10)


def test_reconstruct_non_topological_within_block_order_raises():
    funder = {
        "txid": "F",
        "status": {"confirmed": True, "block_height": 5, "block_time": 1_600_000_000},
        "vin": [{"prevout": None, "txid": "coinbase"}],
        "vout": [{"scriptpubkey": _SPK_HEX, "value": 100}],
    }
    spender = {
        "txid": "S",
        "status": {"confirmed": True, "block_height": 5, "block_time": 1_600_000_000},
        "vin": [{"prevout": {"scriptpubkey": _SPK_HEX, "value": 100}, "txid": "F", "vout": 0}],
        "vout": [{"scriptpubkey": _OTHER, "value": 100}],
    }
    with pytest.raises(EsploraError, match="non-topological"):
        reconstruct_measures_with_series(
            _client([funder, spender], balance=0), _SPK, cutoff_height=10
        )
