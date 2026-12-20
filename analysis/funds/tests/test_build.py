from __future__ import annotations

import datetime
import threading
from decimal import Decimal

import psycopg
import pytest

from analysis.funds import addresses, build, report, store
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


def test_build_writes_wallets_build_meta_and_key_done(conn, tmp_path, monkeypatch) -> None:
    pub_active, pub_inactive = _pubkeys(1, 2)
    k_active = _seed_key(conn, pub_active, source="bitcoin", recovered=True)
    k_inactive = _seed_key(conn, pub_inactive, source="bitcoin", recovered=True)
    active_script = addresses.bitcoin_script_pubkeys(pub_active)["p2wpkh"]

    def fake_reconstruct(client, script_pubkey, cutoff_height):
        if script_pubkey == active_script:
            return (Measures(50_000_000, 120_000_000, 90_000_000), [])
        return None

    monkeypatch.setattr(report, "reconstruct_measures_with_series", fake_reconstruct)
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(60000)}, token_ids={})
    path = str(tmp_path / "funds-bitcoin.sqlite")

    summary = build.run(
        conn,
        "bitcoin",
        client=None,
        coingecko=coingecko,
        cutoff_block=800_000,
        cutoff_date=_DATE,
        as_of="2026-06-30",
        sqlite_path=path,
        built_at="2026-06-30T00:00:00Z",
    )

    assert summary.n_recovered_keys == 2 and summary.n_wallets == 1
    db = store.connect(path)
    wallets = db.execute("SELECT key_id, address_type, symbol FROM wallet").fetchall()
    assert len(wallets) == 1
    assert wallets[0]["key_id"] == k_active and wallets[0]["address_type"] == "p2wpkh"
    assert wallets[0]["symbol"] == "btc"
    meta = store.read_build_meta(db)
    assert meta.chain == "bitcoin" and meta.cutoff_block == 800_000 and meta.as_of == "2026-06-30"
    assert meta.n_recovered_keys == 2
    assert store.done_key_ids(db) == {k_active, k_inactive}


def test_build_ethereum_native_row(conn, tmp_path) -> None:
    (pub,) = _pubkeys(10)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    erigon = _FakeErigon(wallets={addr: {"nonce": 1, "native": Measures(5, 5, 5)}}, tokens={})
    coingecko = _FakeCoinGecko(rates={"ethereum": Decimal(3000)}, token_ids={})
    path = str(tmp_path / "funds-ethereum.sqlite")

    build.run(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )

    db = store.connect(path)
    wallets = db.execute("SELECT symbol, asset_kind, asset_id, balance_base FROM wallet").fetchall()
    assert len(wallets) == 1
    assert wallets[0]["symbol"] == "eth" and wallets[0]["asset_kind"] == "native"
    assert blob_to_int(wallets[0]["balance_base"]) == 5
    assert store.read_build_meta(db).as_of is None


def test_build_ethereum_tokens_stored_current_balance_only(conn, tmp_path) -> None:
    (pub,) = _pubkeys(11)
    _seed_key(conn, pub, source="ethereum", recovered=True)
    addr = _evm_addr(pub)
    held, empty = "0x" + "ba" * 20, "0x" + "9d" * 20
    erigon = _FakeErigon(
        wallets={
            addr: {
                "nonce": 1,
                "native": Measures(0, 0, 0),
                "token_balances": {held: 250, empty: 0},
            }
        },
        tokens={held: {"decimals": 18, "symbol": "WBNB"}, empty: {"decimals": 6, "symbol": "USDC"}},
    )
    coingecko = _FakeCoinGecko(
        rates={"ethereum": Decimal(3000)}, token_ids={held: None, empty: None}
    )
    path = str(tmp_path / "funds-ethereum.sqlite")

    build.run(
        conn,
        "ethereum",
        client=erigon,
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )

    db = store.connect(path)
    rows = {
        r["asset_id"]: r
        for r in db.execute(
            "SELECT asset_id, measures_complete, balance_base, volume_base, max_base "
            "FROM wallet WHERE asset_kind = 'erc20'"
        ).fetchall()
    }
    assert empty not in rows
    assert rows[held]["measures_complete"] == 0
    bal, vol, peak = (
        int.from_bytes(rows[held][c], "big") for c in ("balance_base", "volume_base", "max_base")
    )
    assert bal == vol == peak == 250


def test_build_solana_native_row_and_series(conn, tmp_path) -> None:
    ed_pub = _ed_pubkey(30)
    _seed_key(conn, ed_pub, curve=8, algo=3, source="solana", recovered=True)
    address = addresses.solana_address(ed_pub)
    d1, d2 = datetime.date(2024, 1, 1), datetime.date(2024, 1, 2)
    client = _FakeSolana({
        address: {
            "active": True,
            "native": Measures(4 * 10**9, 9 * 10**9, 6 * 10**9),
            "series": [(d1, 4 * 10**9), (d2, 4 * 10**9)],
        }
    })
    coingecko = _FakeCoinGecko(rates={"solana": Decimal(150)}, token_ids={})
    path = str(tmp_path / "funds-solana.sqlite")

    build.run(
        conn,
        "solana",
        client=client,
        coingecko=coingecko,
        cutoff_block=250_000_000,
        cutoff_date=d2,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )

    db = store.connect(path)
    wallets = db.execute(
        "SELECT symbol, asset_kind, asset_id, decimals, balance_base, max_base FROM wallet"
    ).fetchall()
    assert len(wallets) == 1
    assert wallets[0]["symbol"] == "sol" and wallets[0]["asset_kind"] == "native"
    assert wallets[0]["decimals"] == 9
    assert blob_to_int(wallets[0]["balance_base"]) == 4 * 10**9
    assert blob_to_int(wallets[0]["max_base"]) == 6 * 10**9
    series = db.execute(
        "SELECT s.day, s.balance_base FROM wallet_balance_series s "
        "JOIN wallet w ON w.wallet_id = s.wallet_id ORDER BY s.day"
    ).fetchall()
    assert [(r["day"], blob_to_int(r["balance_base"])) for r in series] == [
        ("2024-01-01", 4 * 10**9),
        ("2024-01-02", 4 * 10**9),
    ]
    assert store.read_build_meta(db).chain == "solana"


def test_build_solana_snapshot_current_only_row(conn, tmp_path) -> None:
    from analysis.funds.solana_snapshot import SolanaSnapshotBalances
    from analysis.funds.tests.test_solana_snapshot import _SYSTEM, _make_artifact

    ed_pub = _ed_pubkey(31)
    _seed_key(conn, ed_pub, curve=8, algo=3, source="solana", recovered=True)
    address = addresses.solana_address(ed_pub)
    artifact = _make_artifact(
        tmp_path, {address: (4_000_000_000, _SYSTEM)}, slot=250_000_000, as_of_date="2026-08-13"
    )
    client = SolanaSnapshotBalances(artifact)
    coingecko = _FakeCoinGecko(rates={"solana": Decimal(150)}, token_ids={})
    path = str(tmp_path / "funds-solana-current.sqlite")

    build.run(
        conn,
        "solana",
        client=client,
        coingecko=coingecko,
        cutoff_block=250_000_000,
        cutoff_date=datetime.date(2026, 8, 13),
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )

    db = store.connect(path)
    rows = db.execute(
        "SELECT symbol, asset_kind, asset_id, balance_base, volume_base, max_base, "
        "measures_complete FROM wallet"
    ).fetchall()
    assert len(rows) == 1
    r = rows[0]
    assert r["symbol"] == "sol" and r["asset_kind"] == "native" and r["asset_id"] is None
    assert blob_to_int(r["balance_base"]) == 4_000_000_000
    assert blob_to_int(r["volume_base"]) == 4_000_000_000
    assert blob_to_int(r["max_base"]) == 4_000_000_000
    assert r["measures_complete"] == 0
    assert db.execute("SELECT COUNT(*) AS c FROM wallet_balance_series").fetchone()["c"] == 0


def test_build_cardano_payment_and_reward_rows(conn, tmp_path) -> None:
    ed_pub = _ed_pubkey(60)
    _seed_key(conn, ed_pub, curve=8, algo=3, source="cardano", recovered=True)
    client = _FakeCardano(
        payment=[(5, 0, _D1, 200)],
        unspent=200,
        stake_row={"id": 7, "view": "stake1abc"},
        rewards=[(_D2, 50)],
        reward_bal=50,
    )
    coingecko = _FakeCoinGecko(rates={"cardano": Decimal("0.5")}, token_ids={})
    path = str(tmp_path / "funds-cardano.sqlite")

    build.run(
        conn,
        "cardano",
        client=client,
        coingecko=coingecko,
        cutoff_block=999,
        cutoff_date=_D2,
        as_of=None,
        sqlite_path=path,
        built_at="t",
        schema_provenance="13.2.3",
    )

    db = store.connect(path)
    rows = db.execute(
        "SELECT address_type, symbol, decimals, balance_base FROM wallet ORDER BY address_type"
    ).fetchall()
    assert [r["address_type"] for r in rows] == ["payment", "reward"]
    assert all(r["symbol"] == "ada" and r["decimals"] == 6 for r in rows)
    assert blob_to_int(rows[0]["balance_base"]) == 200
    assert blob_to_int(rows[1]["balance_base"]) == 50
    assert store.read_build_meta(db).schema_provenance == "13.2.3"


def test_build_resume_skips_done_keys(conn, tmp_path, monkeypatch) -> None:
    (pub,) = _pubkeys(3)
    _seed_key(conn, pub, source="bitcoin", recovered=True)
    p2pkh_script = addresses.bitcoin_script_pubkeys(pub)["p2pkh"]
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda e, s, h: (Measures(1, 1, 1), []) if s == p2pkh_script else None,
    )
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = dict(
        client=None,
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )

    first = build.run(conn, "bitcoin", **common)
    assert first.n_wallets == 1

    def _boom(*_args, **_kwargs):
        raise AssertionError("re-gathered a key already marked done")

    monkeypatch.setattr(report, "reconstruct_measures_with_series", _boom)
    second = build.run(conn, "bitcoin", **common)
    assert second.n_wallets == 1


def test_build_records_pubkey_to_key_id_map_incl_done_keys(conn, tmp_path, monkeypatch) -> None:
    pub_active, pub_inactive = _pubkeys(70, 71)
    k_active = _seed_key(conn, pub_active, source="bitcoin", recovered=True)
    k_inactive = _seed_key(conn, pub_inactive, source="bitcoin", recovered=True)
    active = addresses.bitcoin_script_pubkeys(pub_active)["p2pkh"]
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda e, s, h: (Measures(1, 1, 1), []) if s == active else None,
    )
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = dict(
        client=None,
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )

    build.run(conn, "bitcoin", **common)
    db = store.connect(path)
    assert store.key_id_by_pubkey(db) == {pub_active: k_active, pub_inactive: k_inactive}
    db.execute("DELETE FROM recovered_key")
    db.commit()
    assert store.key_id_by_pubkey(db) == {}
    db.close()

    def _boom(*_a, **_k):
        raise AssertionError("re-gathered a done key")

    monkeypatch.setattr(report, "reconstruct_measures_with_series", _boom)
    build.run(conn, "bitcoin", **common)
    db2 = store.connect(path)
    assert store.key_id_by_pubkey(db2) == {pub_active: k_active, pub_inactive: k_inactive}


def test_build_rebuild_unlinks_and_rebuilds(conn, tmp_path, monkeypatch) -> None:
    (pub,) = _pubkeys(4)
    _seed_key(conn, pub, source="bitcoin", recovered=True)
    active = addresses.bitcoin_script_pubkeys(pub)["p2pkh"]
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda e, s, h: (Measures(9, 9, 9), []) if s == active else None,
    )
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = dict(
        client=None,
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )

    assert build.run(conn, "bitcoin", **common).n_wallets == 1
    monkeypatch.setattr(report, "reconstruct_measures_with_series", lambda e, s, h: None)
    rebuilt = build.run(conn, "bitcoin", rebuild=True, **common)
    assert rebuilt.n_wallets == 0
    assert store.connect(path).execute("SELECT count(*) c FROM wallet").fetchone()["c"] == 0


def test_build_refuses_pre_series_sqlite(conn: psycopg.Connection, tmp_path) -> None:
    path = str(tmp_path / "old.sqlite")
    old = store.connect(path)
    old.executescript("CREATE TABLE wallet (wallet_id INTEGER PRIMARY KEY, key_id INTEGER)")
    old.commit()
    old.close()
    with pytest.raises(ValueError, match="predates the wallet_balance_series table"):
        build.run(
            conn,
            "bitcoin",
            client=None,
            coingecko=_FakeCoinGecko(rates={}, token_ids={}),
            cutoff_block=1,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=path,
            built_at="t",
        )


def test_build_refuses_pre_uniform_sqlite(conn: psycopg.Connection, tmp_path) -> None:
    path = str(tmp_path / "pre_uniform.sqlite")
    old = store.connect(path)
    old.executescript(
        "CREATE TABLE wallet (wallet_id INTEGER PRIMARY KEY, key_id INTEGER, contract TEXT);"
        "CREATE TABLE wallet_balance_series (wallet_id INTEGER, day TEXT, balance_base BLOB);"
    )
    old.commit()
    old.close()
    with pytest.raises(ValueError, match="asset_kind") as excinfo:
        build.run(
            conn,
            "bitcoin",
            client=None,
            coingecko=_FakeCoinGecko(rates={}, token_ids={}),
            cutoff_block=1,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=path,
            built_at="t",
        )
    assert "wallet_balance_series" not in str(excinfo.value)


def test_build_resume_skips_zero_wallet_keys_too(conn, tmp_path, monkeypatch) -> None:
    pub_active, pub_inactive = _pubkeys(20, 21)
    _seed_key(conn, pub_active, source="bitcoin", recovered=True)
    _seed_key(conn, pub_inactive, source="bitcoin", recovered=True)
    active = addresses.bitcoin_script_pubkeys(pub_active)["p2pkh"]
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda e, s, h: (Measures(1, 1, 1), []) if s == active else None,
    )
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    common = dict(
        client=None,
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )

    build.run(conn, "bitcoin", **common)

    def _boom(*_a, **_k):
        raise AssertionError("re-gathered a done key (including the zero-wallet one)")

    monkeypatch.setattr(report, "reconstruct_measures_with_series", _boom)
    second = build.run(conn, "bitcoin", **common)
    assert second.n_wallets == 1


def test_build_parallel_matches_serial(conn, tmp_path, monkeypatch) -> None:
    jobs = 4
    n_keys = 2 * jobs + 5
    pubs = _pubkeys(*range(200, 200 + n_keys))
    key_ids = [_seed_key(conn, p, source="bitcoin", recovered=True) for p in pubs]
    active_scripts = {
        addresses.bitcoin_script_pubkeys(pubs[i])["p2wpkh"]: (i + 1) for i in range(0, n_keys, 2)
    }
    n_active = len(active_scripts)

    def fake_reconstruct(client, script_pubkey, cutoff_height):
        amt = active_scripts.get(script_pubkey)
        return None if amt is None else (Measures(amt, amt, amt), [])

    monkeypatch.setattr(report, "reconstruct_measures_with_series", fake_reconstruct)
    monkeypatch.setattr(build, "_COMMIT_BATCH", 2)
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(60000)}, token_ids={})

    made: list[object] = []
    made_lock = threading.Lock()

    def factory() -> object:
        with made_lock:
            client = object()
            made.append(client)
            return client

    def build_to(path, jobs_):
        build.run(
            conn,
            "bitcoin",
            client=None,
            client_factory=factory if jobs_ > 1 else None,
            jobs=jobs_,
            coingecko=coingecko,
            cutoff_block=800_000,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=path,
            built_at="t",
            rebuild=True,
        )
        db = store.connect(path)
        wallets = [
            (r["key_id"], r["address_type"], blob_to_int(r["balance_base"]))
            for r in db.execute(
                "SELECT key_id, address_type, balance_base FROM wallet "
                "ORDER BY key_id, address_type"
            ).fetchall()
        ]
        return wallets, store.done_key_ids(db)

    serial_wallets, serial_done = build_to(str(tmp_path / "serial.sqlite"), 1)
    made.clear()
    parallel_wallets, parallel_done = build_to(str(tmp_path / "parallel.sqlite"), jobs)

    assert parallel_wallets == serial_wallets
    assert parallel_done == serial_done == set(key_ids)
    assert len(serial_wallets) == n_active
    assert 0 < len(made) <= jobs


def test_build_parallel_requires_client_factory(conn, tmp_path) -> None:
    (pub,) = _pubkeys(210)
    _seed_key(conn, pub, source="bitcoin", recovered=True)
    with pytest.raises(ValueError, match="requires client_factory"):
        build.run(
            conn,
            "bitcoin",
            client=None,
            jobs=4,
            coingecko=_FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={}),
            cutoff_block=1,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=str(tmp_path / "f.sqlite"),
            built_at="t",
        )


def test_build_parallel_worker_error_aborts_loud(conn, tmp_path, monkeypatch) -> None:
    pubs = _pubkeys(300, 301, 302, 303, 304, 305)
    for p in pubs:
        _seed_key(conn, p, source="bitcoin", recovered=True)
    boom_script = addresses.bitcoin_script_pubkeys(pubs[3])["p2wpkh"]

    def exploding_reconstruct(client, script_pubkey, cutoff_height):
        if script_pubkey == boom_script:
            raise RuntimeError("simulated archive failure")
        return None

    monkeypatch.setattr(report, "reconstruct_measures_with_series", exploding_reconstruct)
    with pytest.raises(RuntimeError, match="simulated archive failure"):
        build.run(
            conn,
            "bitcoin",
            client=None,
            client_factory=lambda: None,
            jobs=4,
            coingecko=_FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={}),
            cutoff_block=1,
            cutoff_date=_DATE,
            as_of=None,
            sqlite_path=str(tmp_path / "f.sqlite"),
            built_at="t",
            rebuild=True,
        )


def test_build_persists_the_per_day_series(conn, tmp_path, monkeypatch) -> None:
    (pub,) = _pubkeys(55)
    _seed_key(conn, pub, source="bitcoin", recovered=True)
    active = addresses.bitcoin_script_pubkeys(pub)["p2pkh"]
    d1, d2 = datetime.date(2021, 1, 1), datetime.date(2021, 1, 2)
    monkeypatch.setattr(
        report,
        "reconstruct_measures_with_series",
        lambda e, s, h: (Measures(60, 100, 100), [(d1, 100), (d2, 60)]) if s == active else None,
    )
    coingecko = _FakeCoinGecko(rates={"bitcoin": Decimal(1)}, token_ids={})
    path = str(tmp_path / "f.sqlite")
    build.run(
        conn,
        "bitcoin",
        client=None,
        coingecko=coingecko,
        cutoff_block=1,
        cutoff_date=_DATE,
        as_of=None,
        sqlite_path=path,
        built_at="t",
    )
    db = store.connect(path)
    rows = db.execute(
        "SELECT s.day, s.balance_base FROM wallet_balance_series s "
        "JOIN wallet w ON w.wallet_id = s.wallet_id ORDER BY s.day"
    ).fetchall()
    assert [(r["day"], blob_to_int(r["balance_base"])) for r in rows] == [
        ("2021-01-01", 100),
        ("2021-01-02", 60),
    ]
