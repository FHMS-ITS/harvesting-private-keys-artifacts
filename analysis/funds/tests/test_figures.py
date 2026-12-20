from __future__ import annotations

import datetime

import pytest

from analysis.funds import figures, store
from analysis.funds.report import WalletRow

_D1 = datetime.date(2021, 1, 1)
_D2 = datetime.date(2021, 1, 2)


def _ws(wallet_id: int, peak: int, *, symbol: str = "btc", points=None) -> figures.WalletSeries:
    return figures.WalletSeries(
        wallet_id=wallet_id,
        symbol=symbol,
        decimals=8,
        peak_base=peak,
        points=points if points is not None else [(_D1, peak)],
    )


def test_tail_cut_keeps_top_peaks_covering_the_share_and_drops_dust() -> None:
    series = {1: _ws(1, 90), 2: _ws(2, 9), 3: _ws(3, 1)}
    assert figures.tail_cut(series, 0.99) == {1, 2}


def test_tail_cut_ranks_by_all_time_high_peak_not_current_balance() -> None:
    big_past = _ws(1, 100, points=[(_D1, 100), (_D2, 0)])
    small_now = _ws(2, 5, points=[(_D1, 5)])
    assert figures.tail_cut({1: big_past, 2: small_now}, 0.9) == {1}


def test_tail_cut_total_peak_zero_keeps_nothing() -> None:
    assert figures.tail_cut({1: _ws(1, 0), 2: _ws(2, 0)}) == set()


def test_tail_cut_empty_is_empty() -> None:
    assert figures.tail_cut({}) == set()


def test_tail_cut_asserts_single_symbol() -> None:
    with pytest.raises(AssertionError, match="single symbol"):
        figures.tail_cut({1: _ws(1, 10, symbol="btc"), 2: _ws(2, 10, symbol="eth")})


def _built_store(wallets) -> store.sqlite3.Connection:
    conn = store.connect(":memory:")
    store.ensure_schema(conn, "bitcoin")
    store.write_build_meta(
        conn,
        store.BuildMeta(
            chain="bitcoin",
            built_at="t",
            as_of=None,
            cutoff_block=1,
            cutoff_date="2026-06-30",
            n_recovered_keys=len(wallets),
            coingecko_cache_hash="",
        ),
    )
    for key_id, address_type, max_base, series in wallets:
        balance = series[-1][1] if series else 0
        store.insert_wallet(
            conn,
            WalletRow(
                key_id=key_id,
                chain="bitcoin",
                address="bc1qexample",
                address_type=address_type,
                symbol="btc",
                asset_kind="native",
                asset_id=None,
                decimals=8,
                balance_base=balance,
                volume_base=max_base,
                max_base=max_base,
                usd_rate=None,
            ),
            series,
        )
    conn.commit()
    return conn


def test_native_wallet_series_reads_points_and_peak() -> None:
    conn = _built_store([(1, "p2pkh", 100, [(_D1, 50), (_D2, 100)])])
    series = figures.native_wallet_series(conn)
    assert len(series) == 1
    ws = next(iter(series.values()))
    assert ws.peak_base == 100 and ws.symbol == "btc" and ws.decimals == 8
    assert ws.points == [(_D1, 50), (_D2, 100)]


def test_render_funds_figures_writes_both_native_figures(tmp_path) -> None:
    conn = _built_store([
        (1, "p2pkh", 100_000_000, [(_D1, 50_000_000), (_D2, 100_000_000)]),
        (2, "p2wpkh", 1, [(_D1, 1)]),
    ])
    written = figures.render_funds_figures(conn, tmp_path, tail_share=0.99)
    names = {p.name for p in written}
    assert {"funds-over-time-all.png", "funds-over-time-all.pdf"} <= names
    assert {"funds-over-time-nontrivial.png", "funds-over-time-nontrivial.pdf"} <= names
    for path in written:
        assert path.exists() and path.stat().st_size > 0


def test_render_funds_figures_empty_store_writes_nothing(tmp_path) -> None:
    conn = store.connect(":memory:")
    store.ensure_schema(conn, "bitcoin")
    store.write_build_meta(
        conn,
        store.BuildMeta(
            chain="bitcoin",
            built_at="t",
            as_of=None,
            cutoff_block=1,
            cutoff_date="2026-06-30",
            n_recovered_keys=0,
            coingecko_cache_hash="",
        ),
    )
    conn.commit()
    assert figures.render_funds_figures(conn, tmp_path) == []
    assert list(tmp_path.iterdir()) == []


def test_native_wallet_series_excludes_token_rows_on_evm() -> None:
    conn = store.connect(":memory:")
    store.ensure_schema(conn, "ethereum")
    store.write_build_meta(
        conn,
        store.BuildMeta(
            chain="ethereum",
            built_at="t",
            as_of=None,
            cutoff_block=1,
            cutoff_date="2026-06-30",
            n_recovered_keys=1,
            coingecko_cache_hash="",
        ),
    )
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
    store.insert_wallet(conn, native, [(_D1, 100)])
    store.insert_wallet(conn, token, [(_D1, 999)])
    conn.commit()
    series = figures.native_wallet_series(conn)
    assert len(series) == 1
    assert next(iter(series.values())).symbol == "eth"


def test_figures_main_renders_from_a_built_sqlite(tmp_path) -> None:
    path = str(tmp_path / "funds-bitcoin.sqlite")
    conn = store.connect(path)
    store.ensure_schema(conn, "bitcoin")
    store.write_build_meta(
        conn,
        store.BuildMeta(
            chain="bitcoin",
            built_at="t",
            as_of=None,
            cutoff_block=1,
            cutoff_date="2026-06-30",
            n_recovered_keys=1,
            coingecko_cache_hash="",
        ),
    )
    store.insert_wallet(
        conn,
        WalletRow(
            key_id=1,
            chain="bitcoin",
            address="bc1qexample",
            address_type="p2pkh",
            symbol="btc",
            asset_kind="native",
            asset_id=None,
            decimals=8,
            balance_base=100,
            volume_base=100,
            max_base=100,
            usd_rate=None,
        ),
        [(_D1, 100)],
    )
    conn.commit()
    conn.close()
    out = tmp_path / "figs"
    assert figures.main(["--sqlite", path, "--out-dir", str(out), "--tail-share", "0.99"]) == 0
    assert (out / "funds-over-time-all.png").exists()
    assert (out / "funds-over-time-all.pdf").exists()


def test_figures_main_rejects_tail_share_out_of_range() -> None:
    with pytest.raises(SystemExit, match="tail-share"):
        figures.main(["--sqlite", "does-not-exist.sqlite", "--tail-share", "1.5"])
