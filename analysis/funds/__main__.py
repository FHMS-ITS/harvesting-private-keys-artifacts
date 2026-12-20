"""CLI for the on-demand vulnerable-funds report.

    python -m analysis.funds <chain> [--as-of DATE] [--sqlite PATH] [--rebuild]
    # e.g. via pixi:  pixi run -e analysis-writeback report-funds bitcoin --as-of 2026-06-30

Reads the recovered keys of ``<chain>``'s curve family from ``--pg-url`` — secp256k1
(ECDSA + Schnorr) for bitcoin/EVM, edwards25519 (EdDSA) for solana — derives each key's
wallet(s) on ``<chain>``, keeps only the wallets with transaction activity,
reconstructs their balance/volume/peak from the operator's local archive, prices
them in USD at ``--as-of``, and builds/resumes ``funds-<chain>.sqlite`` — the
canonical artifact — then prints a summary + native per-symbol stats (both
populations) rendered FROM the SQLite. ``--as-of`` pins the cutoff + pricing date so
a re-run reproduces the numbers; omitted, the run measures the **chain head** and
reports the head block's own date (so a lagging node surfaces as an older as-of,
never as stale funds stamped with today's date). ``--rebuild`` discards an existing
SQLite (else the run resumes an interrupted build).

Solana has TWO sources: the default RPC full-history archive (``--solana-rpc-url``), or —
when ``--solana-snapshot <artifact>`` is given — a CURRENT-BALANCE-ONLY mode that reads each
key's lamports+owner from an offline validator-snapshot artifact (no live RPC, no history;
the snapshot's own slot is the as-of, so ``--as-of`` is rejected). The current-only reduction
is surfaced inline in the report caveat.

Every endpoint is a flag, so a run against an all-in-one host needs no environment
at all; each flag layers **flag > ``BN_*`` env var > documented default**.
Bitcoin dials ``--esplora-url``; an EVM chain dials ``--erigon-url``, the one endpoint
with no default (each chain's archive listens on its own port), which fails loud when
neither the flag nor ``BN_ERIGON_<CHAIN>_URL`` supplies it.
"""

import argparse
import datetime
import logging
import sys
from pathlib import Path

import psycopg

from analysis.funds import addresses, build, report, store
from analysis.funds.cardano import CardanoDbSyncClient
from analysis.funds.coingecko import CACHE_DIR_NAME, CoinGeckoClient
from analysis.funds.config import (
    CARDANO_DBSYNC_URL_ENV,
    COINGECKO_BASE_URL_ENV,
    DEFAULT_COINGECKO_BASE_URL,
    DEFAULT_ESPLORA_URL,
    DEFAULT_ORD_URL,
    DEFAULT_PG_URL,
    DEFAULT_SOLANA_RPC_URL,
    ESPLORA_URL_ENV,
    ORD_URL_ENV,
    PG_URL_ENV,
    SOLANA_RPC_URL_ENV,
    SOLANA_SNAPSHOT_ENV,
    FundsConfig,
    env_default,
)
from analysis.funds.cutoff_blocks import (
    resolve_block_date,
    resolve_block_date_bitcoin,
    resolve_block_date_solana,
    resolve_cutoff_height,
    resolve_cutoff_height_bitcoin,
    resolve_cutoff_slot,
    resolve_head_block,
    resolve_head_block_bitcoin,
    resolve_head_slot,
)
from analysis.funds.emit import (
    render_cardano_caveat,
    render_solana_caveat,
    render_stats,
    render_summary,
)
from analysis.funds.erigon import ErigonClient
from analysis.funds.esplora import EsploraClient
from analysis.funds.figures import render_funds_figures
from analysis.funds.ord import OrdClient
from analysis.funds.solana import _SYSTEM_PROGRAM, SolanaClient
from analysis.funds.solana_snapshot import SolanaSnapshotBalances

log = logging.getLogger("analysis.funds")


def _today_utc() -> datetime.date:
    return datetime.datetime.now(tz=datetime.UTC).date()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.funds", description=__doc__)
    parser.add_argument("chain", choices=report.BUILDABLE_CHAINS, help="the chain to report on")
    parser.add_argument(
        "--pg-url",
        default=env_default(PG_URL_ENV, DEFAULT_PG_URL),
        help=f"PostgreSQL DSN (default: ${PG_URL_ENV}, else the compose stack's {DEFAULT_PG_URL})",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=1,
        help=(
            "concurrent per-key gather workers, each with its own archive/db connection "
            "(default 1 = serial). Parallelises the I/O-bound per-key round-trips on a fresh "
            "build; the per-key computation is identical at any value. Size it to the archive's "
            "connection budget (e.g. cardano-db-sync's max_connections), not the CPU count"
        ),
    )
    parser.add_argument(
        "--coingecko-url",
        default=env_default(COINGECKO_BASE_URL_ENV, DEFAULT_COINGECKO_BASE_URL),
        help=(
            f"CoinGecko REST base URL (default: ${COINGECKO_BASE_URL_ENV}, "
            f"else {DEFAULT_COINGECKO_BASE_URL})"
        ),
    )
    parser.add_argument(
        "--erigon-url",
        default=None,
        help=(
            "Erigon archive JSON-RPC URL, EVM chains only (default: "
            "$BN_ERIGON_<CHAIN>_URL). No baked-in default: each chain's archive "
            "listens on its own port, so an unset endpoint fails loud"
        ),
    )
    parser.add_argument(
        "--solana-rpc-url",
        default=env_default(SOLANA_RPC_URL_ENV, DEFAULT_SOLANA_RPC_URL),
        help=(
            f"Solana archive JSON-RPC URL, Solana only — the operator's OWN archive, "
            f"never a public RPC (default: ${SOLANA_RPC_URL_ENV}, else {DEFAULT_SOLANA_RPC_URL})"
        ),
    )
    parser.add_argument(
        "--solana-snapshot",
        default=None,
        help=(
            "Path to an offline Solana account-snapshot artifact "
            "(solana-balances-<slot>.sqlite from scripts/solana-snapshot-balances.py), Solana "
            "only. When set, runs the CURRENT-BALANCE-ONLY snapshot mode (no live RPC, no "
            f"history) instead of --solana-rpc-url (default: ${SOLANA_SNAPSHOT_ENV}, else the "
            "RPC full-history mode)"
        ),
    )
    parser.add_argument(
        "--cardano-dbsync-url",
        default=None,
        help=(
            "cardano-db-sync PostgreSQL DSN, Cardano only (default: "
            f"${CARDANO_DBSYNC_URL_ENV}). No baked-in default: it is a private DB with "
            "credentials, so an unset endpoint fails loud. Requires a FULL (non-pruned, "
            "non-bootstrap) db-sync with the per-key columns indexed"
        ),
    )
    cutoff_group = parser.add_mutually_exclusive_group()
    cutoff_group.add_argument(
        "--as-of",
        type=datetime.date.fromisoformat,
        default=None,
        help=(
            "cutoff date YYYY-MM-DD for balances + USD pricing, pinning the run so a "
            "re-run reproduces it (default: the chain head, reported as the head "
            "block's own date)"
        ),
    )
    cutoff_group.add_argument(
        "--cutoff-block",
        type=int,
        default=None,
        help=(
            "cutoff block height / slot for balances + USD pricing — a PRECISE pin (the "
            "block IS the cutoff; no snap-up/snap-down). Per-chain meaning: Bitcoin=height, "
            "EVM=height, Solana=slot, Cardano=slot_no (NOT db-sync's internal block.id). "
            "The block's own timestamp drives USD pricing + the report's as-of stamp, so "
            "the run is fully reproducible without --as-of. Mutually exclusive with --as-of"
        ),
    )
    parser.add_argument(
        "--sqlite",
        default=None,
        help="output funds SQLite path (default: analysis/funds-<chain>.sqlite)",
    )
    parser.add_argument(
        "--rebuild",
        action="store_true",
        help="discard any existing SQLite and build fresh (else resume/extend it)",
    )
    parser.add_argument(
        "--price-tokens",
        action="store_true",
        help=(
            "also price held ERC-20 tokens in USD via CoinGecko (EVM chains only; opt-in, "
            "off by default). Each held token costs a CoinGecko contract-resolution + history "
            "call, so without this tokens are left UNPRICED (usd_rate NULL, excluded from USD "
            "totals). The native coin is ALWAYS priced regardless"
        ),
    )
    parser.add_argument(
        "--runes-snapshot",
        action="store_true",
        help=(
            "Bitcoin only: build the Runes CURRENT-HOLDINGS snapshot (the Runes analogue of "
            "--solana-snapshot) from a local ord server instead of the native-BTC report. "
            "Head-only / point-in-time (--as-of / --cutoff-block are rejected); writes its OWN "
            "artifact analysis/funds-bitcoin-runes.sqlite (never the native funds-bitcoin.sqlite). "
            "Needs ord with --index-addresses --index-runes at --ord-url"
        ),
    )
    parser.add_argument(
        "--ord-url",
        default=env_default(ORD_URL_ENV, DEFAULT_ORD_URL),
        help=(
            f"local ord server base URL for --runes-snapshot, the operator's OWN node "
            f"(default: ${ORD_URL_ENV}, else {DEFAULT_ORD_URL})"
        ),
    )
    parser.add_argument(
        "--esplora-url",
        default=env_default(ESPLORA_URL_ENV, DEFAULT_ESPLORA_URL),
        help=(
            f"local esplora/electrs REST base URL for the Bitcoin history gather, the operator's "
            f"OWN node (default: ${ESPLORA_URL_ENV}, else {DEFAULT_ESPLORA_URL})"
        ),
    )
    parser.add_argument(
        "--price-runes",
        action="store_true",
        help=(
            "also price held runes in USD via CoinGecko (--runes-snapshot only; opt-in, off by "
            "default). Without this runes are left UNPRICED (usd_rate NULL, excluded from USD "
            "totals) — the accepted DOG-dominated-/-rest-NULL lower bound"
        ),
    )
    parser.add_argument(
        "--inscriptions-snapshot",
        action="store_true",
        help=(
            "Bitcoin only: build the Inscriptions CURRENT-HOLDINGS snapshot from a local ord "
            "server (like --runes-snapshot, but COUNT-only — inscriptions have no on-chain price, "
            "so usd_rate is always NULL). Head-only / point-in-time (--as-of / --cutoff-block "
            "rejected); writes its OWN artifact analysis/funds-bitcoin-inscriptions.sqlite. "
            "Mutually exclusive with --runes-snapshot. Needs ord with "
            "--index-addresses --index-inscriptions at --ord-url"
        ),
    )
    parser.add_argument(
        "--figures-dir",
        default=None,
        help="output dir for the funds-over-time figures (default: analysis/funds-<chain>-figures)",
    )
    parser.add_argument(
        "--tail-share",
        type=float,
        default=0.99,
        help="value-share tail cut for the non-trivial figure, in (0, 1] (default: 0.99)",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path("analysis") / CACHE_DIR_NAME,
        help="CoinGecko price cache directory (default: analysis/.coingecko-cache)",
    )
    return parser


def _cutoff_epoch(as_of: datetime.date) -> int:
    end_of_day = datetime.datetime(
        as_of.year, as_of.month, as_of.day, 23, 59, 59, tzinfo=datetime.UTC
    )
    return int(end_of_day.timestamp())


def resolve_cutoff(
    client: EsploraClient
    | ErigonClient
    | SolanaClient
    | SolanaSnapshotBalances
    | CardanoDbSyncClient,
    chain: str,
    as_of: datetime.date | None,
) -> tuple[int, datetime.date]:
    if chain == report.CARDANO:
        return client.resolve_cutoff(as_of)
    if chain == report.BITCOIN:
        head_fn, cutoff_fn = resolve_head_block_bitcoin, resolve_cutoff_height_bitcoin
    elif chain == report.SOLANA:
        head_fn, cutoff_fn = resolve_head_slot, resolve_cutoff_slot
    else:
        head_fn, cutoff_fn = resolve_head_block, resolve_cutoff_height
    if as_of is None:
        head_block, head_ts = head_fn(client)
        return head_block, datetime.datetime.fromtimestamp(head_ts, tz=datetime.UTC).date()
    return cutoff_fn(client, _cutoff_epoch(as_of)), as_of


def resolve_cutoff_block(
    client: EsploraClient | ErigonClient | SolanaClient | CardanoDbSyncClient,
    chain: str,
    block: int,
) -> tuple[int, datetime.date]:
    if chain == report.CARDANO:
        return client.resolve_block_date(block)
    if chain == report.BITCOIN:
        return block, resolve_block_date_bitcoin(client, block)
    if chain == report.SOLANA:
        return block, resolve_block_date_solana(client, block)
    return block, resolve_block_date(client, block)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    for _noisy in ("httpx", "httpcore"):
        logging.getLogger(_noisy).setLevel(logging.WARNING)
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)

    if not args.pg_url.strip():
        raise SystemExit("error: --pg-url was given but is blank")

    if args.as_of is not None and args.as_of > _today_utc():
        raise SystemExit(f"error: --as-of {args.as_of.isoformat()} is in the future")

    if not 0 < args.tail_share <= 1:
        raise SystemExit(f"error: --tail-share must be in (0, 1], got {args.tail_share}")

    cfg = FundsConfig.from_args(args)
    coingecko = CoinGeckoClient(
        cfg.coingecko_base_url, api_key=cfg.coingecko_api_key, cache_dir=args.cache_dir
    )

    solana_snapshot_mode = args.chain == report.SOLANA and cfg.solana_snapshot_path is not None
    if solana_snapshot_mode:
        if args.as_of is not None:
            raise SystemExit(
                "error: --as-of is not supported with --solana-snapshot "
                "(the snapshot's own slot IS the as-of)"
            )
        if args.cutoff_block is not None:
            raise SystemExit(
                "error: --cutoff-block is not supported with --solana-snapshot "
                "(the snapshot's own slot IS the cutoff)"
            )

    runes_snapshot_mode = args.runes_snapshot
    inscriptions_snapshot_mode = args.inscriptions_snapshot
    ord_snapshot_mode = runes_snapshot_mode or inscriptions_snapshot_mode
    if runes_snapshot_mode and inscriptions_snapshot_mode:
        raise SystemExit(
            "error: --runes-snapshot and --inscriptions-snapshot are mutually exclusive"
        )
    if ord_snapshot_mode and args.chain != report.BITCOIN:
        flag = "--runes-snapshot" if runes_snapshot_mode else "--inscriptions-snapshot"
        raise SystemExit(f"error: {flag} is Bitcoin only (got chain {args.chain!r})")
    if args.price_runes and not runes_snapshot_mode:
        raise SystemExit("error: --price-runes requires --runes-snapshot")
    if ord_snapshot_mode:
        mode_flag = "--runes-snapshot" if runes_snapshot_mode else "--inscriptions-snapshot"
        if args.as_of is not None:
            raise SystemExit(
                f"error: --as-of is not supported with {mode_flag} (head-only / point-in-time)"
            )
        if args.cutoff_block is not None:
            raise SystemExit(
                f"error: --cutoff-block is not supported with {mode_flag} "
                "(head-only / point-in-time)"
            )
    if runes_snapshot_mode:
        build_chain = report.BITCOIN_RUNES
    elif inscriptions_snapshot_mode:
        build_chain = report.BITCOIN_INSCRIPTIONS
    else:
        build_chain = args.chain

    if args.jobs < 1:
        raise SystemExit(f"error: --jobs must be >= 1 (got {args.jobs})")

    def make_client() -> object:
        if ord_snapshot_mode:
            return OrdClient(cfg.ord_url)
        if args.chain == report.BITCOIN:
            return EsploraClient(cfg.esplora_url)
        if args.chain == report.SOLANA:
            return (
                SolanaSnapshotBalances(cfg.solana_snapshot_path)
                if solana_snapshot_mode
                else SolanaClient(cfg.solana_rpc_url)
            )
        if args.chain == report.CARDANO:
            return CardanoDbSyncClient(cfg.cardano_dbsync_url())
        return ErigonClient(cfg.erigon_url_for(args.chain))

    client = make_client()
    if runes_snapshot_mode:
        client.require_indexes(address=True, runes=True)
    elif inscriptions_snapshot_mode:
        client.require_indexes(address=True, inscriptions=True)
    gather_jobs = 1 if solana_snapshot_mode else args.jobs

    if runes_snapshot_mode:
        cutoff_block = client.indexed_height()
        cutoff_date = _today_utc() - datetime.timedelta(days=1)
    elif inscriptions_snapshot_mode:
        cutoff_block = client.indexed_height()
        cutoff_date = _today_utc()
    elif solana_snapshot_mode:
        cutoff_block, cutoff_date = client.as_of()
    elif args.cutoff_block is not None:
        cutoff_block, cutoff_date = resolve_cutoff_block(client, args.chain, args.cutoff_block)
    else:
        cutoff_block, cutoff_date = resolve_cutoff(client, args.chain, args.as_of)

    if runes_snapshot_mode:
        schema_provenance: str | None = "bitcoin-runes/v1 (ord 0.29.0 +runes+addresses)"
    elif inscriptions_snapshot_mode:
        schema_provenance = "bitcoin-inscriptions/v1 (ord 0.29.0 +inscriptions+addresses)"
    elif args.chain == report.CARDANO:
        schema_provenance = client.schema_version()
    elif args.chain == report.BITCOIN:
        schema_provenance = addresses.BITCOIN_SCRIPT_COVERAGE
    else:
        schema_provenance = None

    if runes_snapshot_mode:
        default_sqlite = "analysis/funds-bitcoin-runes.sqlite"
    elif inscriptions_snapshot_mode:
        default_sqlite = "analysis/funds-bitcoin-inscriptions.sqlite"
    elif solana_snapshot_mode:
        default_sqlite = "analysis/funds-solana-current.sqlite"
    else:
        default_sqlite = f"analysis/funds-{args.chain}.sqlite"
    sqlite_path = args.sqlite or default_sqlite
    is_head = args.as_of is None and args.cutoff_block is None
    log.info(
        "chain=%s as-of=%s%s cutoff-block=%d -> %s",
        build_chain,
        cutoff_date.isoformat(),
        " (chain head)" if is_head else "",
        cutoff_block,
        sqlite_path,
    )

    with psycopg.connect(args.pg_url, autocommit=True) as conn:
        if args.cutoff_block is not None:
            as_of_str = cutoff_date.isoformat()
        else:
            as_of_str = None if args.as_of is None else args.as_of.isoformat()
        summary = build.run(
            conn,
            build_chain,
            client=client,
            client_factory=make_client,
            jobs=gather_jobs,
            coingecko=coingecko,
            cutoff_block=cutoff_block,
            cutoff_date=cutoff_date,
            as_of=as_of_str,
            sqlite_path=sqlite_path,
            built_at=datetime.datetime.now(tz=datetime.UTC).isoformat(),
            rebuild=args.rebuild,
            price_tokens=args.price_tokens,
            price_runes=args.price_runes,
            trace_namespace_override=cfg.trace_namespace_override,
            schema_provenance=schema_provenance,
        )

    db = store.connect(sqlite_path)
    report_view = store.read_report(db)
    sys.stdout.write(render_summary(report_view))
    if not ord_snapshot_mode:
        sys.stdout.write(
            render_stats(
                store.native_stats(db, funded_only=False),
                store.native_stats(db, funded_only=True),
            )
        )
    if args.chain == report.CARDANO:
        sys.stdout.write(render_cardano_caveat())
    if solana_snapshot_mode:
        skipped_count, skipped_lamports = client.non_system_summary(_SYSTEM_PROGRAM)
        sys.stdout.write(
            render_solana_caveat(cutoff_block, cutoff_date, skipped_count, skipped_lamports)
        )
    if runes_snapshot_mode:
        sys.stdout.write(
            "\nNOTE: Runes snapshot = CURRENT holdings only (point-in-time, no volume/peak); "
            "USD is a lower bound (unpriced runes excluded), priced at the last settled date "
            "(~1 day stale, so a rune unpriceable then is NULL, not an abort). Source: a local "
            "ord re-derivation (indexer), not a first-party node reconstruction — trust posture as "
            "per Cardano.\n"
        )
    if inscriptions_snapshot_mode:
        sys.stdout.write(
            "\nNOTE: Inscriptions snapshot = CURRENT holdings only (point-in-time), COUNT-only — "
            "each held inscription is ONE wallet row with NO USD value (no on-chain price; "
            "marketplace floors are out of bounds). The inscription COUNT is the 'active wallets' "
            "count in the summary above (one row per inscription); there is no native-coin stats "
            "block. Source: a local ord re-derivation (indexer), not a first-party node "
            "reconstruction — trust posture as per Cardano.\n"
        )
    log.info(
        "wrote %s (%d wallets across %d recovered keys); coingecko cache_hash=%s",
        sqlite_path,
        summary.n_wallets,
        summary.n_recovered_keys,
        coingecko.cache_hash(),
    )

    if ord_snapshot_mode:
        log.info("%s snapshot: current-holdings only — no funds-over-time figures", build_chain)
    else:
        figures_dir = Path(args.figures_dir or f"analysis/funds-{args.chain}-figures")
        figure_files = render_funds_figures(db, figures_dir, tail_share=args.tail_share)
        if figure_files:
            log.info("wrote %d figure file(s) to %s", len(figure_files), figures_dir)
        else:
            log.info("no native wallet with a balance series — wrote no figures")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
