from decimal import Decimal

from analysis.funds.report import Report, WalletRow

_CARDANO_CAVEAT = (
    "\nNOTE (cardano): balances are reconstructed from cardano-db-sync and reconciled WITHIN\n"
    "that single indexer (no independent cardano-node cross-check in this build),\n"
    "a materially weaker guard than the external-oracle reconcile the other chains use. The\n"
    "payment total EXCLUDES Byron-era outputs (a bare ed25519 vkey cannot reconstruct a Byron\n"
    "address), so it is a Shelley-era lower bound.\n"
)


def render_cardano_caveat() -> str:
    return _CARDANO_CAVEAT


def render_solana_caveat(
    slot: int,
    as_of_date: object,
    skipped_count: int,
    skipped_lamports: int,
    *,
    decimals: int = 9,
) -> str:
    skipped = (
        f"{skipped_count} non-System-owned account(s) holding "
        f"{_fmt_native(skipped_lamports, decimals)} SOL total are EXCLUDED (a stake or program\n"
        "account at a key's address is not movable by a plain keypair transfer). Conversely, a\n"
        "durable-nonce account IS System-owned and is COUNTED, though withdrawing it needs the\n"
        "nonce authority — a possible slight over-count in the emitted total.\n"
        if skipped_count
        else "No non-System-owned accounts were excluded.\n"
    )
    return (
        f"\nNOTE (solana): CURRENT balance only, as of snapshot slot {slot} ({as_of_date}). This\n"
        "is a point-in-time account-state read from an offline validator snapshot, NOT a\n"
        "reconstructed history — the peak/volume figures EQUAL the current balance (lower\n"
        "bounds) and there are no funds-over-time figures. "
        f"{skipped}"
        "Drained/closed accounts (absent from the snapshot) hold nothing now and are not shown.\n"
    )


def _fmt_native(base: int | Decimal, decimals: int) -> str:
    return f"{Decimal(base) / (Decimal(10) ** decimals):.{decimals}f}"


def _fmt_usd(value: Decimal | None) -> str:
    return "—" if value is None else f"${value:,.2f}"


def _sum_usd(rows: list[WalletRow], attr: str) -> Decimal:
    total = Decimal(0)
    for row in rows:
        value = getattr(row, attr)
        if value is not None:
            total += value
    return total


def render_summary(report: Report) -> str:
    rows = report.rows
    n_keys_with_funds = len({row.key_id for row in rows})
    n_unpriced = sum(1 for row in rows if row.usd_rate is None)

    lines = [
        f"{report.chain} — {len(rows)} active wallets across "
        f"{report.n_recovered_keys} recovered keys "
        f"({n_keys_with_funds} with funds) as of {report.cutoff_date.isoformat()} "
        f"(block {report.cutoff_block:,})",
        f"  totals (priced): balance {_fmt_usd(_sum_usd(rows, 'usd_balance'))}  "
        f"volume {_fmt_usd(_sum_usd(rows, 'usd_volume'))}  "
        f"peak {_fmt_usd(_sum_usd(rows, 'usd_max'))}"
        + (f"  ({n_unpriced} unpriced wallet(s))" if n_unpriced else ""),
    ]
    ordered = sorted(
        rows,
        key=lambda r: (r.usd_balance is not None, r.usd_balance or Decimal(0), r.balance_base),
        reverse=True,
    )
    for row in ordered:
        label = row.address_type or row.symbol
        lines.append(
            f"  key {row.key_id}  {label}  "
            f"{_fmt_native(row.balance_base, row.decimals)} {row.symbol}  "
            f"{_fmt_usd(row.usd_balance)}  {row.address}"
        )
    return "\n".join(lines) + "\n"


def render_stats(all_stats: dict, funded_stats: dict) -> str:
    lines = ["  stats (current balance, native units):"]
    for label, stats in (("all ever-active", all_stats), ("currently funded", funded_stats)):
        lines.append(f"    {label}:")
        if not stats:
            lines.append("      (none)")
            continue
        for symbol in sorted(stats, key=lambda s: (s is None, s or "")):
            st = stats[symbol]
            lines.append(
                f"      {symbol or '?'}: n={st.count}  "
                f"min {_fmt_native(st.minimum, st.decimals)}  "
                f"max {_fmt_native(st.maximum, st.decimals)}  "
                f"avg {_fmt_native(st.average, st.decimals)}  "
                f"total {_fmt_native(st.total, st.decimals)}"
            )
    return "\n".join(lines) + "\n"
