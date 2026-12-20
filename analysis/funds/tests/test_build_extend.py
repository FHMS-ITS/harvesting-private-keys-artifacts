from __future__ import annotations

import datetime
import threading
from decimal import Decimal

import pytest

from analysis.funds import addresses, build, report, store
from analysis.funds.errors import NodeRpcError
from analysis.funds.measures import Measures
from analysis.funds.tests.test_report import (
    _D1,
    _D2,
    _ed_pubkey,
    _evm_addr,
    _FakeCardano,
    _FakeCoinGecko,
    _FakeErigon,
    _FakeSolana,
    _pubkeys,
    _seed_key,
)
from analysis.nspace import blob_to_int

_DATE = datetime.date(2026, 6, 30)


def _eth_common(erigon, coingecko, path):
    return dict(
        client=erigon,
        coingecko=coingecko,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )


def _native_balances(db, chain):
    return {
        r["key_id"]: blob_to_int(r["balance_base"])
        for r in db.execute("SELECT key_id, balance_base FROM wallet WHERE asset_kind = 'native'")
    }


def test_extend_evm_carries_unchanged_regathers_changed(conn, tmp_path) -> None:
    pub_a, pub_b = _pubkeys(101, 102)
    ka = _seed_key(conn, pub_a, source="ethereum", recovered=True)
    kb = _seed_key(conn, pub_b, source="ethereum", recovered=True)
    addr_a, addr_b = _evm_addr(pub_a), _evm_addr(pub_b)
    erigon = _FakeErigon(
        wallets={
            addr_a: {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: 5, 200: 5},
                "native": Measures(5, 5, 5),
            },
            addr_b: {
                "nonce_by_block": {100: 1, 200: 2},
                "balance_by_block": {100: 7, 200: 9},
                "native": Measures(7, 7, 7),
            },
        },
        tokens={},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "funds-ethereum.sqlite")
    common = _eth_common(erigon, coingecko, path)

    build.run(conn, "ethereum", cutoff_block=100, **common)
    erigon.wallets[addr_b]["native"] = Measures(9, 9, 9)
    erigon.native_calls.clear()

    summary = build.run(conn, "ethereum", cutoff_block=200, **common)

    assert erigon.native_calls == [addr_b]
    db = store.connect(path)
    bals = _native_balances(db, "ethereum")
    assert bals[ka] == 5
    assert bals[kb] == 9
    assert store.read_build_meta(db).cutoff_block == 200
    assert summary.cutoff_block == 200


def test_extend_evm_refreshes_held_token_and_adds_window_token(conn, tmp_path) -> None:
    (pub,) = _pubkeys(110)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    held, newtok = "0x" + "cc" * 20, "0x" + "dd" * 20
    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: 0, 200: 0},
                "native": Measures(0, 0, 0),
                "token_balances": {held: 250},
            }
        },
        tokens={held: {"decimals": 18, "symbol": "AAA"}, newtok: {"decimals": 6, "symbol": "BBB"}},
    )
    coingecko = _FakeCoinGecko(
        rates={"ethereum": Decimal(3000)}, token_ids={held: None, newtok: None}
    )
    path = str(tmp_path / "funds-ethereum.sqlite")
    common = _eth_common(erigon, coingecko, path)

    build.run(conn, "ethereum", cutoff_block=100, **common)
    erigon.wallets[addr]["token_balances"] = {held: 400, newtok: 90}
    erigon.wallets[addr]["window_tokens"] = {newtok}
    erigon.native_calls.clear()

    build.run(conn, "ethereum", cutoff_block=200, **common)

    assert erigon.native_calls == []
    db = store.connect(path)
    toks = {
        r["asset_id"]: blob_to_int(r["balance_base"])
        for r in db.execute("SELECT asset_id, balance_base FROM wallet WHERE asset_kind = 'erc20'")
    }
    assert toks == {held: 400, newtok: 90}


def test_extend_evm_held_token_metadata_revert_is_dropped(conn, tmp_path) -> None:
    (pub,) = _pubkeys(112)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    held = "0x" + "c1" * 20
    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: 0, 200: 0},
                "native": Measures(0, 0, 0),
                "token_balances": {held: 250},
            }
        },
        tokens={held: {"decimals": 18, "symbol": "AAA"}},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={held: None})
    path = str(tmp_path / "f.sqlite")
    common = _eth_common(erigon, coingecko, path)
    build.run(conn, "ethereum", cutoff_block=100, **common)
    erigon.tokens[held]["symbol"] = NodeRpcError("symbol() reverted", code=3)
    erigon.native_calls.clear()

    build.run(conn, "ethereum", cutoff_block=200, **common)

    db = store.connect(path)
    assert (
        db.execute("SELECT COUNT(*) AS c FROM wallet WHERE asset_kind = 'erc20'").fetchone()["c"]
        == 0
    )


def test_extend_evm_reorg_below_cutoff_fails_loud(conn, tmp_path) -> None:
    (pub,) = _pubkeys(120)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: 5, 200: 5},
                "native": Measures(5, 5, 5),
            }
        },
        tokens={},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "funds-ethereum.sqlite")
    common = _eth_common(erigon, coingecko, path)

    build.run(conn, "ethereum", cutoff_block=100, **common)
    erigon.wallets[addr]["balance_by_block"][100] = 4
    with pytest.raises(ValueError, match="reorg below B_old|corrupt artifact"):
        build.run(conn, "ethereum", cutoff_block=200, **common)


def test_extend_evm_inactive_key_activates_via_windowed_discovery(conn, tmp_path) -> None:
    (pub,) = _pubkeys(220)
    kid = _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    tok = "0x" + "ee" * 20
    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce_by_block": {100: 0, 200: 0},
                "balance_by_block": {100: 0, 200: 0},
                "native": Measures(0, 0, 0),
            }
        },
        tokens={tok: {"decimals": 18, "symbol": "NEW"}},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={tok: None})
    path = str(tmp_path / "f.sqlite")
    common = _eth_common(erigon, coingecko, path)

    build.run(conn, "ethereum", cutoff_block=100, **common)
    assert store.done_key_ids(store.connect(path)) == {kid}
    assert store.connect(path).execute("SELECT count(*) AS c FROM wallet").fetchone()["c"] == 0
    erigon.wallets[addr]["token_balances"] = {tok: 100}
    erigon.wallets[addr]["window_tokens"] = {tok}
    erigon.discover_calls.clear()

    build.run(conn, "ethereum", cutoff_block=200, **common)

    db = store.connect(path)
    toks = {
        r["asset_id"]: blob_to_int(r["balance_base"])
        for r in db.execute("SELECT asset_id, balance_base FROM wallet WHERE asset_kind = 'erc20'")
    }
    assert toks == {tok: 100}
    assert (addr, 101, 200) in erigon.discover_calls
    assert all(from_block != 0 for _a, from_block, _to in erigon.discover_calls)


class _FakeEsploraProbe:
    def __init__(self, touched=None, balances=None):
        self._touched = touched or {}
        self._balances = balances or {}

    @staticmethod
    def scripthash(script_pubkey):
        return script_pubkey.hex()

    def touched_since(self, scripthash, low_height, high_height):
        return self._touched.get(scripthash, False)

    def get_balance(self, scripthash):
        return self._balances.get(scripthash, 0)


def test_extend_bitcoin_carries_untouched_regathers_on_second_script_type(
    conn, tmp_path, monkeypatch
) -> None:
    pub_carry, pub_touch = _pubkeys(130, 131)
    k_carry = _seed_key(conn, pub_carry, source="bitcoin", recovered=True)
    k_touch = _seed_key(conn, pub_touch, source="bitcoin", recovered=True)
    spk_carry = addresses.bitcoin_script_pubkeys(pub_carry)
    spk_touch = addresses.bitcoin_script_pubkeys(pub_touch)
    active_scripts = {spk_carry["p2wpkh"], spk_touch["p2wpkh"]}
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda e, s, h: (Measures(50, 50, 50), []) if s in active_scripts else None,
    )
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(60000)}, token_ids={})
    path = str(tmp_path / "funds-bitcoin.sqlite")
    client = _FakeEsploraProbe(
        touched={spk_touch["p2sh-p2wpkh"].hex(): True},
        balances={spk_carry["p2wpkh"].hex(): 50, spk_touch["p2wpkh"].hex(): 50},
    )
    common = dict(
        coingecko=coingecko, cutoff_date=_DATE, as_of=None, sqlite_path=path, built_at="t"
    )

    build.run(conn, "bitcoin", client=None, cutoff_block=800_000, **common)

    calls: list = []
    orig = lambda e, s, h: (Measures(70, 70, 70), []) if s in active_scripts else None  # noqa: E731
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda e, s, h: (calls.append(s), orig(e, s, h))[1],
    )
    build.run(conn, "bitcoin", client=client, cutoff_block=900_000, **common)

    db = store.connect(path)
    bals = _native_balances(db, "bitcoin")
    assert bals[k_carry] == 50
    assert bals[k_touch] == 70
    assert all(s in {spk_touch[t] for t in spk_touch} for s in calls)


def test_extend_cardano_carries_payment_always_regathers_stake(conn, tmp_path) -> None:
    ed_pub = _ed_pubkey(140)
    _seed_key(conn, ed_pub, curve=8, algo=3, source="cardano", recovered=True)
    client = _FakeCardano(
        payment=[(5, 0, _D1, 200)],
        unspent=200,
        stake_row={"id": 7, "view": "stake1abc"},
        rewards=[(_D2, 50)],
        reward_bal=50,
        payment_touched=False,
    )
    coingecko = _FakeCoinGecko(rates={"cardano": Decimal("0.5")}, token_ids={})
    path = str(tmp_path / "funds-cardano.sqlite")
    common = dict(
        client=client,
        coingecko=coingecko,
        cutoff_date=_D2,
        as_of=None,
        sqlite_path=path,
        built_at="t",
        schema_provenance="13.2.3",
    )

    build.run(conn, "cardano", cutoff_block=999, **common)
    folds_after_initial = client.payment_deltas_calls
    client._rewards = [(_D2, 50), (_D2, 30)]
    client._reward_bal = 80

    build.run(conn, "cardano", cutoff_block=1500, **common)

    assert client.payment_deltas_calls == folds_after_initial
    db = store.connect(path)
    rows = {
        r["address_type"]: blob_to_int(r["balance_base"])
        for r in db.execute("SELECT address_type, balance_base FROM wallet")
    }
    assert rows["payment"] == 200
    assert rows["reward"] == 80
    assert store.read_build_meta(db).cutoff_block == 1500


def test_extend_backward_cutoff_fails_loud(conn, tmp_path) -> None:
    (pub,) = _pubkeys(150)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(wallets={addr: {"nonce": 1, "native": Measures(5, 5, 5)}}, tokens={})
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = _eth_common(erigon, coingecko, path)
    build.run(conn, "ethereum", cutoff_block=200, **common)
    with pytest.raises(ValueError, match="cannot extend backward"):
        build.run(conn, "ethereum", cutoff_block=100, **common)


def test_extend_chain_mismatch_fails_loud(conn, tmp_path) -> None:
    (pub,) = _pubkeys(151)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(wallets={addr: {"nonce": 1, "native": Measures(5, 5, 5)}}, tokens={})
    coingecko = _FakeCoinGecko(
        rates={"ethereum": Decimal(3000), "gnosis": Decimal(1)}, token_ids={}
    )
    path = str(tmp_path / "f.sqlite")
    build.run(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )
    with pytest.raises(ValueError, match="was built for chain"):
        build.run(
            conn,
            "gnosis",
            client=erigon,
            coingecko=coingecko,
            cutoff_block=200,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=path,
            built_at="t",
        )


def test_extend_coverage_provenance_change_fails_loud(conn, tmp_path, monkeypatch) -> None:
    (pub,) = _pubkeys(153)
    _seed_key(conn, pub, source="bitcoin", recovered=True)
    monkeypatch.setattr(report, "reconstruct_measures_with_series", lambda *a, **k: None)
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={})
    path = str(tmp_path / "funds-bitcoin.sqlite")
    common = dict(
        client=None,
        coingecko=coingecko,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )
    build.run(conn, "bitcoin", cutoff_block=800_000, schema_provenance="btc-scripts/v1", **common)
    with pytest.raises(ValueError, match="coverage/schema provenance"):
        build.run(
            conn, "bitcoin", cutoff_block=900_000, schema_provenance="btc-scripts/v2", **common
        )


def test_same_cutoff_rerun_carries_all_without_client(conn, tmp_path, monkeypatch) -> None:
    (pub,) = _pubkeys(152)
    kid = _seed_key(conn, pub, source="bitcoin", recovered=True)
    active = addresses.bitcoin_script_pubkeys(pub)["p2pkh"]
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda e, s, h: (Measures(11, 11, 11), []) if s == active else None,
    )
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = dict(
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )
    build.run(conn, "bitcoin", client=None, **common)
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("re-gathered on a same-cutoff re-run")
        ),
    )
    summary = build.run(conn, "bitcoin", client=None, **common)
    assert summary.n_wallets == 1
    assert _native_balances(store.connect(path), "bitcoin")[kid] == 11


def test_extend_prunes_shrunk_population(conn, tmp_path) -> None:
    pub_keep, pub_drop = _pubkeys(160, 161)
    k_keep = _seed_key(conn, pub_keep, source="ethereum", recovered=True)
    _seed_key(conn, pub_drop, source="ethereum", recovered=True)
    addr_keep, addr_drop = _evm_addr(pub_keep), _evm_addr(pub_drop)
    erigon = _FakeErigon(
        wallets={
            addr_keep: {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: 5, 200: 5},
                "native": Measures(5, 5, 5),
            },
            addr_drop: {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: 8, 200: 8},
                "native": Measures(8, 8, 8),
            },
        },
        tokens={},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = _eth_common(erigon, coingecko, path)
    build.run(conn, "ethereum", cutoff_block=100, **common)
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE bn.keys SET recovered_private_key = NULL WHERE pubkey = %s", (pub_drop,)
        )
    conn.commit()
    build.run(conn, "ethereum", cutoff_block=200, **common)
    db = store.connect(path)
    key_ids = {r["key_id"] for r in db.execute("SELECT DISTINCT key_id FROM wallet")}
    assert key_ids == {k_keep}
    assert store.done_key_ids(db) == {k_keep}


def test_extend_gathers_newly_recovered_key(conn, tmp_path) -> None:
    (pub_old,) = _pubkeys(170)
    k_old = _seed_key(conn, pub_old, source="ethereum", recovered=True)
    addr_old = _evm_addr(pub_old)
    erigon = _FakeErigon(
        wallets={
            addr_old: {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: 5, 200: 5},
                "native": Measures(5, 5, 5),
            }
        },
        tokens={},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = _eth_common(erigon, coingecko, path)
    build.run(conn, "ethereum", cutoff_block=100, **common)

    (pub_new,) = _pubkeys(171)
    k_new = _seed_key(conn, pub_new, source="ethereum", recovered=True)
    addr_new = _evm_addr(pub_new)
    erigon.wallets[addr_new] = {
        "nonce_by_block": {100: 1, 200: 1},
        "balance_by_block": {100: 3, 200: 3},
        "native": Measures(3, 3, 3),
    }
    build.run(conn, "ethereum", cutoff_block=200, **common)

    db = store.connect(path)
    bals = _native_balances(db, "ethereum")
    assert bals == {k_old: 5, k_new: 3}
    assert store.read_build_meta(db).n_recovered_keys == 2


def test_extend_cardano_payment_touched_regathers(conn, tmp_path) -> None:
    ed_pub = _ed_pubkey(180)
    _seed_key(conn, ed_pub, curve=8, algo=3, source="cardano", recovered=True)
    client = _FakeCardano(
        payment=[(5, 0, _D1, 200)], unspent=200, stake_row=None, payment_touched=True
    )
    coingecko = _FakeCoinGecko(rates={"cardano": Decimal("0.5")}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = dict(
        client=client,
        coingecko=coingecko,
        cutoff_date=_D2,
        as_of=None,
        sqlite_path=path,
        built_at="t",
        schema_provenance="13.2.3",
    )
    build.run(conn, "cardano", cutoff_block=999, **common)
    folds_after_initial = client.payment_deltas_calls
    client._payment = [(5, 0, _D1, 200), (1200, 0, _D2, -50)]
    client._unspent = 150

    build.run(conn, "cardano", cutoff_block=1500, **common)

    assert client.payment_deltas_calls == folds_after_initial + 1
    rows = {
        r["address_type"]: blob_to_int(r["balance_base"])
        for r in store.connect(path).execute("SELECT address_type, balance_base FROM wallet")
    }
    assert rows["payment"] == 150


def test_extend_solana_head_advance_fails_loud(conn, tmp_path) -> None:
    ed_pub = _ed_pubkey(190)
    _seed_key(conn, ed_pub, curve=8, algo=3, source="solana", recovered=True)
    address = addresses.solana_address(ed_pub)
    client = _FakeSolana({address: {"active": True, "native": Measures(4, 9, 6), "series": []}})
    coingecko = _FakeCoinGecko(rates={"solana": Decimal(150)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = dict(
        client=client,
        coingecko=coingecko,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )
    build.run(conn, "solana", cutoff_block=250_000_000, **common)
    with pytest.raises(ValueError, match="point-in-time"):
        build.run(conn, "solana", cutoff_block=260_000_000, **common)


def test_extend_reprices_carried_rows_on_date_change_only(conn, tmp_path) -> None:
    (pub,) = _pubkeys(200)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    wallets = {
        addr: {
            "nonce_by_block": {100: 1, 200: 1, 300: 1},
            "balance_by_block": {100: 5, 200: 5, 300: 5},
            "native": Measures(5, 5, 5),
        }
    }
    erigon = _FakeErigon(wallets=wallets, tokens={})
    path = str(tmp_path / "f.sqlite")

    def _run(block, date, rate):
        build.run(
            conn,
            "ethereum",
            client=erigon,
            coingecko=_FakeCoinGecko(rates={"ethereum": Decimal(rate)}, token_ids={}),
            cutoff_block=block,
            cutoff_date=date,
            as_of=None,
            sqlite_path=path,
            built_at="t",
        )

    d0, d1 = datetime.date(2026, 6, 30), datetime.date(2026, 7, 1)
    _run(100, d0, 3000)
    _run(200, d0, 9999)
    assert _native_usd_rate(store.connect(path)) == Decimal(3000)
    _run(300, d1, 3500)
    assert _native_usd_rate(store.connect(path)) == Decimal(3500)


def _native_usd_rate(db):
    return Decimal(
        db.execute("SELECT usd_rate FROM wallet WHERE asset_kind = 'native'").fetchone()[0]
    )


def test_same_block_date_change_reprices_native_and_nulls_unpriceable_token(conn, tmp_path) -> None:
    from analysis.funds.coingecko import NATIVE_COIN_IDS
    from analysis.funds.errors import PricingError

    (pub,) = _pubkeys(230)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    held = "0x" + "f0" * 20
    erigon = _FakeErigon(
        wallets={addr: {"nonce": 1, "native": Measures(5, 5, 5), "token_balances": {held: 100}}},
        tokens={held: {"decimals": 18, "symbol": "HHH"}},
    )
    path = str(tmp_path / "f.sqlite")
    d0, d1 = datetime.date(2026, 6, 30), datetime.date(2026, 7, 1)
    build.run(
        conn,
        "ethereum",
        client=erigon,
        coingecko=_FakeCoinGecko(
            rates={NATIVE_COIN_IDS["ethereum"]: Decimal(3000), "hcoin": Decimal(2)},
            token_ids={held: "hcoin"},
        ),
        cutoff_block=100,
        cutoff_date=d0,
        as_of=None,
        sqlite_path=path,
        built_at="t",
        price_tokens=True,
    )
    db0 = store.connect(path)
    assert (
        db0.execute("SELECT usd_rate FROM wallet WHERE asset_kind = 'erc20'").fetchone()[0]
        is not None
    )

    class _RepriceCG:
        def price(self, cutoff_date, coin_id):
            if coin_id == NATIVE_COIN_IDS["ethereum"]:
                return Decimal(3500)
            raise PricingError("429 on token re-price")

        def token_coin_id(self, platform, contract):
            return "hcoin"

        def cache_hash(self):
            return "h"

    build.run(
        conn,
        "ethereum",
        client=erigon,
        coingecko=_RepriceCG(),
        cutoff_block=100,
        cutoff_date=d1,
        as_of=None,
        sqlite_path=path,
        built_at="t",
        price_tokens=True,
    )
    db = store.connect(path)
    assert _native_usd_rate(db) == Decimal(3500)
    token_rate = db.execute("SELECT usd_rate FROM wallet WHERE asset_kind = 'erc20'").fetchone()[0]
    assert token_rate is None


def test_extend_atomic_leaves_build_meta_at_b_old_on_error(conn, tmp_path) -> None:
    pub_carry, pub_boom = _pubkeys(210, 211)
    _seed_key(conn, pub_carry, source="ethereum", recovered=True)
    _seed_key(conn, pub_boom, source="ethereum", recovered=True)
    addr_carry, addr_boom = _evm_addr(pub_carry), _evm_addr(pub_boom)
    erigon = _FakeErigon(
        wallets={
            addr_carry: {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: 5, 200: 5},
                "native": Measures(5, 5, 5),
            },
            addr_boom: {
                "nonce_by_block": {100: 1, 200: 2},
                "balance_by_block": {100: 7, 200: 9},
                "native": Measures(7, 7, 7),
            },
        },
        tokens={},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = _eth_common(erigon, coingecko, path)
    build.run(conn, "ethereum", cutoff_block=100, **common)
    erigon.wallets[addr_boom]["native"] = RuntimeError("node exploded mid-extend")

    with pytest.raises(RuntimeError, match="node exploded"):
        build.run(conn, "ethereum", cutoff_block=200, **common)

    db = store.connect(path)
    assert store.read_build_meta(db).cutoff_block == 100
    assert sorted(_native_balances(db, "ethereum").values()) == [5, 7]


def _extend_wallets(path: str):
    db = store.connect(path)
    return [
        (r["key_id"], r["asset_id"], blob_to_int(r["balance_base"]))
        for r in db.execute(
            "SELECT key_id, asset_id, balance_base FROM wallet ORDER BY key_id, asset_id"
        ).fetchall()
    ]


def test_extend_parallel_matches_serial(conn, tmp_path) -> None:
    jobs = 4
    n_keys = 2 * jobs + 5
    pubs = _pubkeys(*range(500, 500 + n_keys))
    key_ids = [_seed_key(conn, p, source="ethereum", recovered=True) for p in pubs]
    addrs = [_evm_addr(p) for p in pubs]

    wallets: dict = {}
    for i, addr in enumerate(addrs):
        b = (i + 1) * 1000
        if i % 3 == 0:
            wallets[addr] = {
                "nonce_by_block": {100: 1, 200: 1},
                "balance_by_block": {100: b, 200: b},
                "native": Measures(b, b, b),
            }
        elif i % 3 == 1:
            wallets[addr] = {
                "nonce_by_block": {100: 1, 200: 2},
                "balance_by_block": {100: b, 200: b + 7},
                "native": Measures(b, b, b),
            }
        else:
            wallets[addr] = {
                "nonce_by_block": {100: 0, 200: 0},
                "balance_by_block": {100: 0, 200: 0},
                "native": Measures(0, 0, 0),
            }
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})

    def build_initial_and_extend(path: str, extend_jobs: int, factory):
        build.run(
            conn,
            "ethereum",
            client=_FakeErigon(wallets=wallets, tokens={}),
            coingecko=coingecko,
            cutoff_block=100,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=path,
            built_at="t",
        )
        build.run(
            conn,
            "ethereum",
            client=_FakeErigon(wallets=wallets, tokens={}),
            client_factory=factory,
            jobs=extend_jobs,
            coingecko=coingecko,
            cutoff_block=200,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=path,
            built_at="t",
        )

    serial_path = str(tmp_path / "serial.sqlite")
    parallel_path = str(tmp_path / "parallel.sqlite")

    build.run(
        conn,
        "ethereum",
        client=_FakeErigon(wallets=wallets, tokens={}),
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=serial_path,
        built_at="t",
    )
    build.run(
        conn,
        "ethereum",
        client=_FakeErigon(wallets=wallets, tokens={}),
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=parallel_path,
        built_at="t",
    )

    for i, addr in enumerate(addrs):
        if i % 3 == 1:
            b = (i + 1) * 1000
            wallets[addr]["native"] = Measures(b + 7, b + 7, b + 7)
    new_pub = _pubkeys(900)[0]
    new_key_id = _seed_key(conn, new_pub, source="ethereum", recovered=True)
    new_addr = _evm_addr(new_pub)
    wallets[new_addr] = {"nonce": 5, "balance": 99_999, "native": Measures(99_999, 99_999, 99_999)}

    build.run(
        conn,
        "ethereum",
        client=_FakeErigon(wallets=wallets, tokens={}),
        coingecko=coingecko,
        cutoff_block=200,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=serial_path,
        built_at="t",
    )

    made: list[object] = []
    made_lock = threading.Lock()

    def factory() -> object:
        with made_lock:
            client = _FakeErigon(wallets=wallets, tokens={})
            made.append(client)
            return client

    build.run(
        conn,
        "ethereum",
        client=None,
        client_factory=factory,
        jobs=jobs,
        coingecko=coingecko,
        cutoff_block=200,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=parallel_path,
        built_at="t",
    )

    serial_wallets = _extend_wallets(serial_path)
    parallel_wallets = _extend_wallets(parallel_path)
    assert parallel_wallets == serial_wallets
    assert (
        store.done_key_ids(store.connect(parallel_path))
        == store.done_key_ids(store.connect(serial_path))
        == set(key_ids) | {new_key_id}
    )
    n_active = sum(1 for i in range(n_keys) if i % 3 != 2) + 1
    assert len(serial_wallets) == n_active
    assert 0 < len(made) <= jobs


def test_extend_parallel_requires_client_factory(conn, tmp_path) -> None:
    (pub,) = _pubkeys(170)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce_by_block": {100: 1, 200: 2},
                "balance_by_block": {100: 5, 200: 9},
                "native": Measures(5, 5, 5),
            }
        },
        tokens={},
    )
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = _eth_common(erigon, coingecko, path)
    build.run(conn, "ethereum", cutoff_block=100, **common)
    with pytest.raises(ValueError, match="requires client_factory"):
        build.run(conn, "ethereum", cutoff_block=200, jobs=4, **common)


def test_extend_parallel_worker_error_aborts_loud(conn, tmp_path) -> None:
    pubs = _pubkeys(600, 601, 602, 603, 604, 605)
    for p in pubs:
        _seed_key(conn, p, source="ethereum", recovered=True)
    addrs = [_evm_addr(p) for p in pubs]
    wallets = {
        a: {
            "nonce_by_block": {100: 1, 200: 2},
            "balance_by_block": {100: 5, 200: 9},
            "native": Measures(5, 5, 5),
        }
        for a in addrs
    }
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    build.run(
        conn,
        "ethereum",
        client=_FakeErigon(wallets=wallets, tokens={}),
        coingecko=coingecko,
        cutoff_block=100,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )
    wallets[addrs[3]]["native"] = RuntimeError("node exploded mid-extend")

    with pytest.raises(RuntimeError, match="node exploded"):
        build.run(
            conn,
            "ethereum",
            client=None,
            client_factory=lambda: _FakeErigon(wallets=wallets, tokens={}),
            jobs=4,
            coingecko=coingecko,
            cutoff_block=200,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=path,
            built_at="t",
        )
    db = store.connect(path)
    assert store.read_build_meta(db).cutoff_block == 100
