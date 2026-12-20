from __future__ import annotations

import datetime
from decimal import Decimal

import pytest

from analysis.funds import store
from analysis.funds.report import RecoveredKey, WalletRow
from analysis.nspace import blob_to_int


def _mem(chain: str) -> store.sqlite3.Connection:
    conn = store.connect(":memory:")
    store.ensure_schema(conn, chain)
    return conn


def _btc_row(key_id: int = 1, address_type: str = "p2wpkh", **over) -> WalletRow:
    fields = {
        "key_id": key_id,
        "chain": "bitcoin",
        "address": "bc1qexampleaddress",
        "address_type": address_type,
        "symbol": "btc",
        "asset_kind": "native",
        "asset_id": None,
        "decimals": 8,
        "balance_base": 10**27,
        "volume_base": 2 * 10**27,
        "max_base": 3 * 10**27,
        "usd_rate": Decimal("1.5"),
    }
    fields.update(over)
    return WalletRow(**fields)


_ALL_CHAINS = ("bitcoin", "ethereum", "solana", "cardano", "bitcoin-runes", "bitcoin-inscriptions")


@pytest.mark.parametrize("chain", _ALL_CHAINS)
def test_ensure_schema_uniform_across_chains(chain) -> None:
    cols = {r["name"] for r in _mem(chain).execute("PRAGMA table_info(wallet)")}
    assert {"address_type", "asset_kind", "asset_id"} <= cols
    assert not ({"contract", "credential_type", "rune_id"} & cols)


def test_ensure_schema_unknown_chain_fails_loud() -> None:
    with pytest.raises(ValueError, match="unknown funds chain"):
        store.ensure_schema(store.connect(":memory:"), "dogecoin")


def _rkey(key_id: int, pubkey: bytes) -> RecoveredKey:
    return RecoveredKey(key_id=key_id, pubkey=pubkey, curve="secp256k1", algo="ecdsa")


def test_upsert_keys_maps_pubkey_to_key_id() -> None:
    conn = _mem("bitcoin")
    pk7, pk9 = b"\x02" + b"\xaa" * 32, b"\x03" + b"\xbb" * 32
    store.upsert_keys(conn, [_rkey(7, pk7), _rkey(9, pk9)])
    conn.commit()
    assert store.key_id_by_pubkey(conn) == {pk7: 7, pk9: 9}


def test_upsert_keys_is_idempotent() -> None:
    conn = _mem("bitcoin")
    pk = b"\x02" + b"\xcc" * 32
    store.upsert_keys(conn, [_rkey(1, pk)])
    store.upsert_keys(conn, [_rkey(1, pk)])
    conn.commit()
    assert store.key_id_by_pubkey(conn) == {pk: 1}


def test_insert_wallet_and_series_round_trip_above_2_64() -> None:
    conn = _mem("bitcoin")
    d1, d2 = datetime.date(2021, 1, 1), datetime.date(2021, 1, 2)
    wid = store.insert_wallet(conn, _btc_row(), [(d1, 10**27), (d2, 5 * 10**26)])
    conn.commit()
    w = conn.execute("SELECT * FROM wallet WHERE wallet_id = ?", (wid,)).fetchone()
    assert w["address_type"] == "p2wpkh" and w["symbol"] == "btc" and w["decimals"] == 8
    assert w["asset_kind"] == "native" and w["asset_id"] is None
    assert blob_to_int(w["balance_base"]) == 10**27
    assert blob_to_int(w["volume_base"]) == 2 * 10**27
    assert blob_to_int(w["max_base"]) == 3 * 10**27
    assert w["usd_rate"] == "1.5" and w["measures_complete"] == 1
    series = conn.execute(
        "SELECT day, balance_base FROM wallet_balance_series WHERE wallet_id = ? ORDER BY day",
        (wid,),
    ).fetchall()
    assert [(r["day"], blob_to_int(r["balance_base"])) for r in series] == [
        ("2021-01-01", 10**27),
        ("2021-01-02", 5 * 10**26),
    ]


def test_insert_wallet_maps_cardano_credential_to_address_type() -> None:
    conn = _mem("cardano")
    row = WalletRow(
        key_id=1,
        chain="cardano",
        address="addr1qexample",
        address_type="payment",
        symbol="ada",
        asset_kind="native",
        asset_id=None,
        decimals=6,
        balance_base=100,
        volume_base=100,
        max_base=100,
        usd_rate=None,
    )
    wid = store.insert_wallet(conn, row, [])
    conn.commit()
    got = conn.execute(
        "SELECT address_type, asset_kind FROM wallet WHERE wallet_id = ?", (wid,)
    ).fetchone()
    assert got["address_type"] == "payment" and got["asset_kind"] == "native"


def test_insert_wallet_evm_native_is_asset_kind_native_null_id() -> None:
    conn = _mem("ethereum")
    row = WalletRow(
        key_id=1,
        chain="ethereum",
        address="0xabc",
        address_type=None,
        symbol="eth",
        asset_kind="native",
        asset_id=None,
        decimals=18,
        balance_base=5,
        volume_base=5,
        max_base=5,
        usd_rate=None,
    )
    wid = store.insert_wallet(conn, row, [])
    conn.commit()
    got = conn.execute(
        "SELECT asset_kind, asset_id FROM wallet WHERE wallet_id = ?", (wid,)
    ).fetchone()
    assert got["asset_kind"] == "native" and got["asset_id"] is None


def test_insert_wallet_rejects_unknown_asset_kind() -> None:
    conn = _mem("bitcoin")
    with pytest.raises(ValueError, match="unknown asset_kind"):
        store.insert_wallet(conn, _btc_row(asset_kind="bogus"), [])


def test_insert_wallet_token_kind_requires_asset_id() -> None:
    conn = _mem("ethereum")
    with pytest.raises(ValueError, match="requires a non-empty asset_id"):
        bad = _btc_row(asset_kind="erc20", asset_id=None, address_type=None)
        store.insert_wallet(conn, bad, [])


def test_insert_wallet_native_kind_rejects_asset_id() -> None:
    conn = _mem("bitcoin")
    with pytest.raises(ValueError, match="takes no asset_id"):
        store.insert_wallet(conn, _btc_row(asset_id="0xnope"), [])


def test_read_path_unknown_asset_kind_fails_loud() -> None:
    conn = _mem("bitcoin")
    conn.execute(
        "INSERT INTO wallet (key_id, address, symbol, decimals, balance_base, volume_base, "
        "max_base, usd_rate, measures_complete, address_type, asset_kind, asset_id) "
        "VALUES (1, 'x', 'btc', 8, x'01', x'01', x'01', NULL, 1, 'p2wpkh', 'bogus', NULL)"
    )
    conn.commit()
    with pytest.raises(ValueError, match="unknown asset_kind"):
        store.wallet_rows_for_key(conn, "bitcoin", 1)


def _rune_row(key_id: int = 1, address_type: str = "p2tr", rune_id: str = "840000:3", **over):
    fields = {
        "key_id": key_id,
        "chain": "bitcoin-runes",
        "address": "bc1pexamplerunewallet",
        "address_type": address_type,
        "symbol": "DOG•GO•TO•THE•MOON",
        "asset_kind": "rune",
        "asset_id": rune_id,
        "decimals": 5,
        "balance_base": 80_000_000_000,
        "volume_base": 80_000_000_000,
        "max_base": 80_000_000_000,
        "usd_rate": None,
        "measures_complete": False,
    }
    fields.update(over)
    return WalletRow(**fields)


def test_insert_wallet_bitcoin_runes_round_trips_asset_axis() -> None:
    conn = _mem("bitcoin-runes")
    store.insert_wallet(conn, _rune_row(), [], measures_complete=False)
    conn.commit()
    raw = conn.execute("SELECT * FROM wallet").fetchone()
    assert raw["address_type"] == "p2tr" and raw["asset_kind"] == "rune"
    assert raw["asset_id"] == "840000:3"
    assert raw["symbol"] == "DOG•GO•TO•THE•MOON" and raw["decimals"] == 5
    assert raw["measures_complete"] == 0
    ((row, series),) = store.wallet_rows_for_key(conn, "bitcoin-runes", 1)
    assert row.address_type == "p2tr" and row.asset_kind == "rune" and row.asset_id == "840000:3"
    assert row.balance_base == 80_000_000_000 and row.measures_complete is False
    assert series == []


def test_insert_wallet_bitcoin_runes_same_rune_two_scripts_both_stored() -> None:
    conn = _mem("bitcoin-runes")
    store.insert_wallet(conn, _rune_row(address_type="p2tr"), [])
    store.insert_wallet(conn, _rune_row(address_type="p2wpkh"), [])
    conn.commit()
    assert conn.execute("SELECT COUNT(*) FROM wallet").fetchone()[0] == 2


def test_insert_wallet_bitcoin_runes_duplicate_identity_violates_unique() -> None:
    conn = _mem("bitcoin-runes")
    store.insert_wallet(conn, _rune_row(), [])
    conn.commit()
    with pytest.raises(store.sqlite3.IntegrityError):
        store.insert_wallet(conn, _rune_row(), [])


def _insc_row(key_id: int = 1, address_type: str = "p2tr", inscription_id: str = "abcdi0", **over):
    fields = {
        "key_id": key_id,
        "chain": "bitcoin-inscriptions",
        "address": "bc1pexampleinscription",
        "address_type": address_type,
        "symbol": None,
        "asset_kind": "inscription",
        "asset_id": inscription_id,
        "decimals": 0,
        "balance_base": 1,
        "volume_base": 1,
        "max_base": 1,
        "usd_rate": None,
        "measures_complete": False,
    }
    fields.update(over)
    return WalletRow(**fields)


def test_insert_wallet_bitcoin_inscriptions_round_trips() -> None:
    conn = _mem("bitcoin-inscriptions")
    store.insert_wallet(conn, _insc_row(), [], measures_complete=False)
    conn.commit()
    raw = conn.execute("SELECT * FROM wallet").fetchone()
    assert raw["asset_kind"] == "inscription" and raw["asset_id"] == "abcdi0"
    assert raw["address_type"] == "p2tr" and raw["decimals"] == 0
    assert raw["symbol"] is None and raw["usd_rate"] is None
    ((row, series),) = store.wallet_rows_for_key(conn, "bitcoin-inscriptions", 1)
    assert row.asset_kind == "inscription" and row.asset_id == "abcdi0"
    assert row.balance_base == 1 and row.measures_complete is False and series == []


def test_insert_wallet_bitcoin_inscriptions_duplicate_identity_violates_unique() -> None:
    conn = _mem("bitcoin-inscriptions")
    store.insert_wallet(conn, _insc_row(), [])
    conn.commit()
    with pytest.raises(store.sqlite3.IntegrityError):
        store.insert_wallet(conn, _insc_row(), [])


def test_insert_wallet_duplicate_native_identity_violates_unique() -> None:
    conn = _mem("bitcoin")
    store.insert_wallet(conn, _btc_row(), [])
    conn.commit()
    with pytest.raises(store.sqlite3.IntegrityError):
        store.insert_wallet(conn, _btc_row(), [])


def test_insert_wallet_duplicate_native_identity_evm_null_address_type() -> None:
    conn = _mem("ethereum")
    row = WalletRow(
        key_id=1,
        chain="ethereum",
        address="0xabc",
        address_type=None,
        symbol="eth",
        asset_kind="native",
        asset_id=None,
        decimals=18,
        balance_base=5,
        volume_base=5,
        max_base=5,
        usd_rate=None,
    )
    store.insert_wallet(conn, row, [])
    conn.commit()
    with pytest.raises(store.sqlite3.IntegrityError):
        store.insert_wallet(conn, row, [])


def test_insert_wallet_measures_complete_false_stored_as_zero() -> None:
    conn = _mem("solana")
    row = WalletRow(
        key_id=1,
        chain="solana",
        address="SoLaNaAddr",
        address_type=None,
        symbol="sol",
        asset_kind="native",
        asset_id=None,
        decimals=9,
        balance_base=1,
        volume_base=1,
        max_base=1,
        usd_rate=None,
    )
    wid = store.insert_wallet(conn, row, [], measures_complete=False)
    conn.commit()
    assert (
        conn.execute("SELECT measures_complete FROM wallet WHERE wallet_id = ?", (wid,)).fetchone()[
            "measures_complete"
        ]
        == 0
    )


def test_delete_key_cascades_series_and_clears_key_done() -> None:
    conn = _mem("bitcoin")
    wid = store.insert_wallet(conn, _btc_row(key_id=7), [(datetime.date(2021, 1, 1), 100)])
    store.mark_key_done(conn, 7, 1)
    conn.commit()
    store.delete_key(conn, 7)
    conn.commit()
    assert conn.execute("SELECT count(*) c FROM wallet WHERE key_id = 7").fetchone()["c"] == 0
    assert (
        conn.execute(
            "SELECT count(*) c FROM wallet_balance_series WHERE wallet_id = ?", (wid,)
        ).fetchone()["c"]
        == 0
    )
    assert 7 not in store.done_key_ids(conn)


def test_key_done_records_zero_wallet_keys() -> None:
    conn = _mem("bitcoin")
    store.mark_key_done(conn, 3, 0)
    store.mark_key_done(conn, 4, 2)
    conn.commit()
    assert store.done_key_ids(conn) == {3, 4}


def test_build_meta_write_read_and_singleton_upsert() -> None:
    conn = _mem("bitcoin")
    meta = store.BuildMeta(
        chain="bitcoin",
        built_at="2026-06-30T00:00:00Z",
        as_of="2026-06-30",
        cutoff_block=800_000,
        cutoff_date="2026-06-30",
        n_recovered_keys=5,
        coingecko_cache_hash="abc",
    )
    store.write_build_meta(conn, meta)
    conn.commit()
    assert store.read_build_meta(conn) == meta
    meta2 = store.BuildMeta(
        chain="bitcoin",
        built_at="2026-07-01T00:00:00Z",
        as_of=None,
        cutoff_block=800_100,
        cutoff_date="2026-07-01",
        n_recovered_keys=6,
        coingecko_cache_hash="def",
    )
    store.write_build_meta(conn, meta2)
    conn.commit()
    assert store.read_build_meta(conn) == meta2
    assert conn.execute("SELECT count(*) c FROM build_meta").fetchone()["c"] == 1


def test_read_build_meta_none_before_first_write() -> None:
    assert store.read_build_meta(_mem("bitcoin")) is None


def test_needs_rebuild_fresh_and_full_schema_none() -> None:
    conn = store.connect(":memory:")
    assert store.needs_rebuild(conn) is None
    store.ensure_schema(conn, "bitcoin")
    assert store.needs_rebuild(conn) is None


def test_needs_rebuild_names_missing_series_table() -> None:
    conn = store.connect(":memory:")
    conn.executescript("CREATE TABLE wallet (wallet_id INTEGER PRIMARY KEY, key_id INTEGER)")
    reason = store.needs_rebuild(conn)
    assert reason is not None and "wallet_balance_series" in reason


def test_needs_rebuild_names_pre_uniform_schema() -> None:
    conn = store.connect(":memory:")
    conn.executescript(
        "CREATE TABLE wallet (wallet_id INTEGER PRIMARY KEY, key_id INTEGER, contract TEXT);"
        "CREATE TABLE wallet_balance_series (wallet_id INTEGER, day TEXT, balance_base BLOB);"
    )
    reason = store.needs_rebuild(conn)
    assert reason is not None and "asset_kind" in reason
    assert "wallet_balance_series" not in reason


def test_native_stats_aggregates_in_python_not_lexicographic_blob_order() -> None:
    conn = _mem("bitcoin")
    store.insert_wallet(
        conn, _btc_row(key_id=1, balance_base=65535, volume_base=65535, max_base=65535), []
    )
    store.insert_wallet(
        conn, _btc_row(key_id=2, balance_base=65536, volume_base=65536, max_base=65536), []
    )
    conn.commit()
    s = store.native_stats(conn, funded_only=False)["btc"]
    assert s.count == 2
    assert s.minimum == 65535
    assert s.maximum == 65536
    assert s.total == 131071
    assert s.average == Decimal(131071) / 2


def test_native_stats_funded_only_excludes_zero_balance() -> None:
    conn = _mem("bitcoin")
    store.insert_wallet(conn, _btc_row(key_id=1, balance_base=100), [])
    store.insert_wallet(conn, _btc_row(key_id=2, balance_base=0), [])
    conn.commit()
    everything = store.native_stats(conn, funded_only=False)["btc"]
    funded = store.native_stats(conn, funded_only=True)["btc"]
    assert everything.count == 2 and everything.total == 100
    assert funded.count == 1 and funded.minimum == funded.maximum == 100


def test_native_stats_empty_when_no_wallets() -> None:
    assert store.native_stats(_mem("bitcoin"), funded_only=False) == {}


def test_native_stats_empty_for_snapshot_only_artifact() -> None:
    runes = _mem("bitcoin-runes")
    store.insert_wallet(runes, _rune_row(rune_id="840000:3"), [], measures_complete=False)
    store.insert_wallet(runes, _rune_row(rune_id="840000:9"), [], measures_complete=False)
    runes.commit()
    assert store.native_stats(runes, funded_only=False) == {}
    assert store.native_stats(runes, funded_only=True) == {}

    insc = _mem("bitcoin-inscriptions")
    store.insert_wallet(insc, _insc_row(inscription_id="aaaai0"), [], measures_complete=False)
    insc.commit()
    assert store.native_stats(insc, funded_only=False) == {}


def test_native_stats_excludes_token_rows() -> None:
    conn = _mem("ethereum")
    native = WalletRow(
        key_id=1,
        chain="ethereum",
        address="0x1",
        address_type=None,
        symbol="eth",
        asset_kind="native",
        asset_id=None,
        decimals=18,
        balance_base=100,
        volume_base=100,
        max_base=100,
        usd_rate=None,
    )
    token = WalletRow(
        key_id=1,
        chain="ethereum",
        address="0x1",
        address_type=None,
        symbol="TOK",
        asset_kind="erc20",
        asset_id="0xtoken",
        decimals=6,
        balance_base=999,
        volume_base=999,
        max_base=999,
        usd_rate=None,
    )
    store.insert_wallet(conn, native, [])
    store.insert_wallet(conn, token, [])
    conn.commit()
    stats = store.native_stats(conn, funded_only=False)
    assert set(stats) == {"eth"}
    assert stats["eth"].total == 100


def _meta(chain: str, **over) -> store.BuildMeta:
    fields = {
        "chain": chain,
        "built_at": "2026-06-30T00:00:00Z",
        "as_of": "2026-06-30",
        "cutoff_block": 800_000,
        "cutoff_date": "2026-06-30",
        "n_recovered_keys": 3,
        "coingecko_cache_hash": "",
    }
    fields.update(over)
    return store.BuildMeta(**fields)


def test_read_report_hydrates_report_from_sqlite() -> None:
    conn = _mem("bitcoin")
    store.write_build_meta(conn, _meta("bitcoin"))
    store.insert_wallet(conn, _btc_row(key_id=5, balance_base=50, volume_base=120, max_base=90), [])
    conn.commit()
    rep = store.read_report(conn)
    assert rep.chain == "bitcoin" and rep.cutoff_block == 800_000 and rep.n_recovered_keys == 3
    assert rep.cutoff_date == datetime.date(2026, 6, 30)
    assert len(rep.rows) == 1
    row = rep.rows[0]
    assert row.key_id == 5 and row.address_type == "p2wpkh"
    assert row.asset_kind == "native" and row.asset_id is None
    assert row.balance_base == 50 and row.volume_base == 120 and row.max_base == 90
    assert row.symbol == "btc" and row.usd_rate == Decimal("1.5")


def test_read_report_maps_erc20_asset_slot() -> None:
    conn = _mem("ethereum")
    store.write_build_meta(conn, _meta("ethereum", as_of=None))
    store.insert_wallet(
        conn,
        WalletRow(
            key_id=1,
            chain="ethereum",
            address="0x1",
            address_type=None,
            symbol="TOK",
            asset_kind="erc20",
            asset_id="0xtoken",
            decimals=6,
            balance_base=5,
            volume_base=5,
            max_base=5,
            usd_rate=None,
        ),
        [],
    )
    conn.commit()
    row = store.read_report(conn).rows[0]
    assert row.asset_kind == "erc20" and row.asset_id == "0xtoken"
    assert row.address_type is None and row.symbol == "TOK"


def test_read_report_maps_cardano_credential_to_address_type() -> None:
    conn = _mem("cardano")
    store.write_build_meta(conn, _meta("cardano", as_of=None))
    store.insert_wallet(
        conn,
        WalletRow(
            key_id=1,
            chain="cardano",
            address="stake1example",
            address_type="reward",
            symbol="ada",
            asset_kind="native",
            asset_id=None,
            decimals=6,
            balance_base=100,
            volume_base=100,
            max_base=100,
            usd_rate=None,
        ),
        [],
    )
    conn.commit()
    row = store.read_report(conn).rows[0]
    assert row.address_type == "reward" and row.asset_kind == "native" and row.asset_id is None


def test_read_report_without_build_meta_fails_loud() -> None:
    with pytest.raises(ValueError, match="no build_meta"):
        store.read_report(_mem("bitcoin"))


def test_native_stats_carries_symbol_decimals() -> None:
    conn = _mem("bitcoin")
    store.insert_wallet(conn, _btc_row(balance_base=100), [])
    conn.commit()
    assert store.native_stats(conn, funded_only=False)["btc"].decimals == 8


def test_render_stats_formats_both_populations_in_whole_coin() -> None:
    from analysis.funds import emit

    conn = _mem("bitcoin")
    store.insert_wallet(conn, _btc_row(key_id=1, balance_base=150_000_000), [])
    store.insert_wallet(conn, _btc_row(key_id=2, balance_base=0), [])
    conn.commit()
    out = emit.render_stats(
        store.native_stats(conn, funded_only=False), store.native_stats(conn, funded_only=True)
    )
    assert "all ever-active" in out and "currently funded" in out
    assert "btc: n=2" in out
    assert "btc: n=1" in out
    assert "1.50000000" in out
