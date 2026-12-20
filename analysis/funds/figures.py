from __future__ import annotations

import argparse
import datetime
import pathlib
import sqlite3
import sys
from dataclasses import dataclass

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from analysis.funds import store  # noqa: E402
from analysis.nspace import blob_to_int  # noqa: E402

_ALL_STEM = "funds-over-time-all"
_NONTRIVIAL_STEM = "funds-over-time-nontrivial"


@dataclass(frozen=True)
class WalletSeries:
    wallet_id: int
    symbol: str | None
    decimals: int
    peak_base: int
    points: list[tuple[datetime.date, int]]


def native_wallet_series(conn) -> dict[int, WalletSeries]:
    series: dict[int, WalletSeries] = {}
    for row in conn.execute(
        "SELECT wallet_id, symbol, decimals, max_base FROM wallet WHERE asset_kind = 'native'"
    ).fetchall():
        points = [
            (datetime.date.fromisoformat(s["day"]), blob_to_int(s["balance_base"]))
            for s in conn.execute(
                "SELECT day, balance_base FROM wallet_balance_series WHERE wallet_id = ? "
                "ORDER BY day",
                (row["wallet_id"],),
            )
        ]
        series[row["wallet_id"]] = WalletSeries(
            wallet_id=row["wallet_id"],
            symbol=row["symbol"],
            decimals=row["decimals"],
            peak_base=blob_to_int(row["max_base"]),
            points=points,
        )
    return series


def tail_cut(series: dict[int, WalletSeries], tail_share: float = 0.99) -> set[int]:
    if not series:
        return set()
    symbols = {w.symbol for w in series.values()}
    assert len(symbols) == 1, f"tail_cut requires a single symbol, got {symbols}"
    total_peak = sum(w.peak_base for w in series.values())
    if total_peak == 0:
        return set()
    threshold = tail_share * total_peak
    kept: set[int] = set()
    cumulative = 0
    for wallet in sorted(series.values(), key=lambda w: (-w.peak_base, w.wallet_id)):
        kept.add(wallet.wallet_id)
        cumulative += wallet.peak_base
        if cumulative >= threshold:
            break
    return kept


def render_funds_over_time(
    series: dict[int, WalletSeries],
    keep_ids: set[int],
    out_dir: pathlib.Path,
    *,
    symbol: str | None,
    stem: str,
    title: str,
    formats: tuple[str, ...] = ("png", "pdf"),
) -> list[pathlib.Path]:
    kept = [series[i] for i in sorted(keep_ids) if i in series and series[i].points]
    if not kept:
        return []
    fig, ax = plt.subplots(figsize=(11, 6), constrained_layout=True)
    for wallet in kept:
        scale = 10**wallet.decimals
        xs = [day for day, _ in wallet.points]
        ys = [balance / scale for _, balance in wallet.points]
        ax.plot(xs, ys, linewidth=0.8)
    ax.set_title(title, fontweight="bold")
    ax.set_xlabel("date")
    ax.set_ylabel(f"{symbol or 'native'} balance")
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[pathlib.Path] = []
    for fmt in formats:
        path = out_dir / f"{stem}.{fmt}"
        fig.savefig(path, dpi=150)
        written.append(path)
    plt.close(fig)
    return written


def render_funds_figures(
    conn,
    out_dir: pathlib.Path,
    *,
    tail_share: float = 0.99,
    formats: tuple[str, ...] = ("png", "pdf"),
) -> list[pathlib.Path]:
    meta = store.read_build_meta(conn)
    chain = meta.chain if meta is not None else "?"
    series = native_wallet_series(conn)
    if not series:
        return []
    symbol = next(iter(series.values())).symbol
    written = render_funds_over_time(
        series,
        set(series),
        out_dir,
        symbol=symbol,
        stem=_ALL_STEM,
        title=f"{chain}: {symbol or 'native'} balance over time — all active wallets",
        formats=formats,
    )
    written += render_funds_over_time(
        series,
        tail_cut(series, tail_share),
        out_dir,
        symbol=symbol,
        stem=_NONTRIVIAL_STEM,
        title=(
            f"{chain}: {symbol or 'native'} balance over time — "
            f"top wallets by all-time-high peak (≥{tail_share:.0%} of total)"
        ),
        formats=formats,
    )
    return written


def _connect_ro(sqlite_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m analysis.funds.figures",
        description="Render the funds-over-time figures from a funds-<chain>.sqlite.",
    )
    parser.add_argument("--sqlite", required=True, help="the funds-<chain>.sqlite to render from")
    parser.add_argument(
        "--out-dir",
        type=pathlib.Path,
        default=pathlib.Path("analysis"),
        help="output directory for the PNG/PDF figures (default: analysis/)",
    )
    parser.add_argument(
        "--tail-share",
        type=float,
        default=0.99,
        help="value-share tail cut for the non-trivial figure, in (0, 1] (default: 0.99)",
    )
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if not 0 < args.tail_share <= 1:
        raise SystemExit(f"error: --tail-share must be in (0, 1], got {args.tail_share}")
    conn = _connect_ro(args.sqlite)
    written = render_funds_figures(conn, args.out_dir, tail_share=args.tail_share)
    for path in written:
        sys.stdout.write(f"{path}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
