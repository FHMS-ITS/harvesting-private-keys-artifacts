from __future__ import annotations

import datetime
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal

from analysis.funds.measures import encode_base_unit
from analysis.funds.report import Report, WalletRow
from analysis.nspace import blob_to_int

_BITCOIN = "bitcoin"
_EVM_CHAINS = ("ethereum", "gnosis", "polygon", "bsc")
_SOLANA = "solana"
_CARDANO = "cardano"
_BITCOIN_RUNES = "bitcoin-runes"
_BITCOIN_INSCRIPTIONS = "bitcoin-inscriptions"


@dataclass(frozen=True)
class _AssetKind:
    requires_asset_id: bool


_ASSET_KINDS: dict[str, _AssetKind] = {
    "native": _AssetKind(requires_asset_id=False),
    "erc20": _AssetKind(requires_asset_id=True),
    "rune": _AssetKind(requires_asset_id=True),
    "inscription": _AssetKind(requires_asset_id=True),
}


def _validate_asset(asset_kind: str, asset_id: str | None) -> None:
    spec = _ASSET_KINDS.get(asset_kind)
    if spec is None:
        raise ValueError(
            f"unknown asset_kind {asset_kind!r}; known: {', '.join(sorted(_ASSET_KINDS))}"
        )
    if spec.requires_asset_id and not asset_id:
        raise ValueError(f"asset_kind {asset_kind!r} requires a non-empty asset_id")
    if not spec.requires_asset_id and asset_id is not None:
        raise ValueError(f"asset_kind {asset_kind!r} takes no asset_id (native), got {asset_id!r}")


_WALLET_DDL = """
CREATE TABLE IF NOT EXISTS wallet (
    wallet_id INTEGER PRIMARY KEY,
    key_id INTEGER NOT NULL,
    address TEXT NOT NULL,
    symbol TEXT,
    decimals INTEGER NOT NULL,
    balance_base BLOB NOT NULL,
    volume_base BLOB NOT NULL,
    max_base BLOB NOT NULL,
    usd_rate TEXT,
    measures_complete INTEGER NOT NULL DEFAULT 1,
    address_type TEXT,
    asset_kind TEXT NOT NULL,
    asset_id TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_wallet_identity
    ON wallet (key_id, COALESCE(address_type, ''), asset_kind, COALESCE(asset_id, ''));
"""

_SHARED_DDL = """
CREATE TABLE IF NOT EXISTS build_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    chain TEXT NOT NULL,
    built_at TEXT NOT NULL,
    as_of TEXT,
    cutoff_block INTEGER NOT NULL,
    cutoff_date TEXT NOT NULL,
    n_recovered_keys INTEGER NOT NULL,
    coingecko_cache_hash TEXT NOT NULL,
    schema_provenance TEXT
);

CREATE TABLE IF NOT EXISTS key_done (
    key_id INTEGER PRIMARY KEY,
    n_wallets INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS recovered_key (
    key_id INTEGER PRIMARY KEY,
    pubkey BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_recovered_key_pubkey ON recovered_key (pubkey);

CREATE TABLE IF NOT EXISTS wallet_balance_series (
    wallet_id INTEGER NOT NULL REFERENCES wallet (wallet_id) ON DELETE CASCADE,
    day TEXT NOT NULL,
    balance_base BLOB NOT NULL,
    PRIMARY KEY (wallet_id, day)
);

CREATE INDEX IF NOT EXISTS idx_wallet_key ON wallet (key_id);
CREATE INDEX IF NOT EXISTS idx_series_wallet ON wallet_balance_series (wallet_id);
"""


def known_chains() -> tuple[str, ...]:
    return (_BITCOIN, *_EVM_CHAINS, _SOLANA, _CARDANO, _BITCOIN_RUNES, _BITCOIN_INSCRIPTIONS)


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def ensure_schema(conn: sqlite3.Connection, chain: str) -> None:
    if chain not in known_chains():
        raise ValueError(f"unknown funds chain {chain!r}; known: {', '.join(known_chains())}")
    conn.executescript(_WALLET_DDL + _SHARED_DDL)
    conn.commit()


def _has_column(conn: sqlite3.Connection, table: str, column: str) -> bool:
    return any(row["name"] == column for row in conn.execute(f"PRAGMA table_info({table})"))


def needs_rebuild(conn: sqlite3.Connection) -> str | None:
    has_wallet = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'wallet'"
    ).fetchone()
    if has_wallet is None:
        return None
    has_series = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'wallet_balance_series'"
    ).fetchone()
    if has_series is None:
        return "predates the wallet_balance_series table"
    if not _has_column(conn, "wallet", "asset_kind"):
        return "predates the uniform asset schema (no wallet.asset_kind column)"
    return None


@dataclass(frozen=True)
class BuildMeta:
    chain: str
    built_at: str
    as_of: str | None
    cutoff_block: int
    cutoff_date: str
    n_recovered_keys: int
    coingecko_cache_hash: str
    schema_provenance: str | None = None


def write_build_meta(conn: sqlite3.Connection, meta: BuildMeta) -> None:
    conn.execute(
        "INSERT INTO build_meta (id, chain, built_at, as_of, cutoff_block, cutoff_date, "
        "n_recovered_keys, coingecko_cache_hash, schema_provenance) "
        "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (id) DO UPDATE SET chain = excluded.chain, built_at = excluded.built_at, "
        "as_of = excluded.as_of, cutoff_block = excluded.cutoff_block, "
        "cutoff_date = excluded.cutoff_date, n_recovered_keys = excluded.n_recovered_keys, "
        "coingecko_cache_hash = excluded.coingecko_cache_hash, "
        "schema_provenance = excluded.schema_provenance",
        (
            meta.chain,
            meta.built_at,
            meta.as_of,
            meta.cutoff_block,
            meta.cutoff_date,
            meta.n_recovered_keys,
            meta.coingecko_cache_hash,
            meta.schema_provenance,
        ),
    )


def read_build_meta(conn: sqlite3.Connection) -> BuildMeta | None:
    row = conn.execute(
        "SELECT chain, built_at, as_of, cutoff_block, cutoff_date, n_recovered_keys, "
        "coingecko_cache_hash, schema_provenance FROM build_meta WHERE id = 1"
    ).fetchone()
    if row is None:
        return None
    return BuildMeta(
        chain=row["chain"],
        built_at=row["built_at"],
        as_of=row["as_of"],
        cutoff_block=row["cutoff_block"],
        cutoff_date=row["cutoff_date"],
        n_recovered_keys=row["n_recovered_keys"],
        coingecko_cache_hash=row["coingecko_cache_hash"],
        schema_provenance=row["schema_provenance"],
    )


def done_key_ids(conn: sqlite3.Connection) -> set[int]:
    return {row["key_id"] for row in conn.execute("SELECT key_id FROM key_done")}


def upsert_keys(conn: sqlite3.Connection, recovered_keys: Iterable[object]) -> None:
    conn.executemany(
        "INSERT OR REPLACE INTO recovered_key (key_id, pubkey) VALUES (?, ?)",
        [(k.key_id, k.pubkey) for k in recovered_keys],
    )


def key_id_by_pubkey(conn: sqlite3.Connection) -> dict[bytes, int]:
    return {
        bytes(row["pubkey"]): row["key_id"]
        for row in conn.execute("SELECT key_id, pubkey FROM recovered_key")
    }


def pubkey_by_key_id(conn: sqlite3.Connection) -> dict[int, bytes]:
    return {
        row["key_id"]: bytes(row["pubkey"])
        for row in conn.execute("SELECT key_id, pubkey FROM recovered_key")
    }


def mark_key_done(conn: sqlite3.Connection, key_id: int, n_wallets: int) -> None:
    conn.execute(
        "INSERT INTO key_done (key_id, n_wallets) VALUES (?, ?) "
        "ON CONFLICT (key_id) DO UPDATE SET n_wallets = excluded.n_wallets",
        (key_id, n_wallets),
    )


def delete_key(conn: sqlite3.Connection, key_id: int) -> None:
    conn.execute("DELETE FROM wallet WHERE key_id = ?", (key_id,))
    conn.execute("DELETE FROM key_done WHERE key_id = ?", (key_id,))


def insert_wallet(
    conn: sqlite3.Connection,
    row: WalletRow,
    series: list[tuple[object, int]],
    *,
    measures_complete: bool = True,
) -> int:
    _validate_asset(row.asset_kind, row.asset_id)
    usd_rate = None if row.usd_rate is None else str(row.usd_rate)
    cur = conn.execute(
        "INSERT INTO wallet (key_id, address, symbol, decimals, balance_base, volume_base, "
        "max_base, usd_rate, measures_complete, address_type, asset_kind, asset_id) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            row.key_id,
            row.address,
            row.symbol,
            row.decimals,
            encode_base_unit(row.balance_base),
            encode_base_unit(row.volume_base),
            encode_base_unit(row.max_base),
            usd_rate,
            int(measures_complete),
            row.address_type,
            row.asset_kind,
            row.asset_id,
        ),
    )
    wallet_id = cur.lastrowid
    if series:
        conn.executemany(
            "INSERT INTO wallet_balance_series (wallet_id, day, balance_base) VALUES (?, ?, ?)",
            [
                (wallet_id, day if isinstance(day, str) else day.isoformat(), encode_base_unit(bal))
                for day, bal in series
            ],
        )
    return wallet_id


@dataclass(frozen=True)
class SymbolStats:
    symbol: str | None
    count: int
    minimum: int
    maximum: int
    total: int
    average: Decimal
    decimals: int


def native_stats(conn: sqlite3.Connection, *, funded_only: bool) -> dict[str | None, SymbolStats]:
    where = "asset_kind = 'native'"
    if funded_only:
        where += " AND balance_base != x''"
    rows = conn.execute(
        f"SELECT symbol, balance_base, decimals FROM wallet WHERE {where}"
    ).fetchall()
    by_symbol: dict[str | None, list[int]] = {}
    decimals_by_symbol: dict[str | None, int] = {}
    for row in rows:
        by_symbol.setdefault(row["symbol"], []).append(blob_to_int(row["balance_base"]))
        decimals_by_symbol[row["symbol"]] = row["decimals"]
    stats: dict[str | None, SymbolStats] = {}
    for symbol, balances in by_symbol.items():
        total = sum(balances)
        stats[symbol] = SymbolStats(
            symbol=symbol,
            count=len(balances),
            minimum=min(balances),
            maximum=max(balances),
            total=total,
            average=Decimal(total) / len(balances),
            decimals=decimals_by_symbol[symbol],
        )
    return stats


def wallet_rows_for_key(
    conn: sqlite3.Connection, chain: str, key_id: int
) -> list[tuple[WalletRow, list[tuple[str, int]]]]:
    bundles: list[tuple[WalletRow, list[tuple[str, int]]]] = []
    for row in conn.execute("SELECT * FROM wallet WHERE key_id = ? ORDER BY wallet_id", (key_id,)):
        _validate_asset(row["asset_kind"], row["asset_id"])
        wallet_row = WalletRow(
            key_id=row["key_id"],
            chain=chain,
            address=row["address"],
            address_type=row["address_type"],
            symbol=row["symbol"],
            asset_kind=row["asset_kind"],
            asset_id=row["asset_id"],
            decimals=row["decimals"],
            balance_base=blob_to_int(row["balance_base"]),
            volume_base=blob_to_int(row["volume_base"]),
            max_base=blob_to_int(row["max_base"]),
            usd_rate=None if row["usd_rate"] is None else Decimal(row["usd_rate"]),
            measures_complete=bool(row["measures_complete"]),
        )
        series = [
            (s["day"], blob_to_int(s["balance_base"]))
            for s in conn.execute(
                "SELECT day, balance_base FROM wallet_balance_series WHERE wallet_id = ? "
                "ORDER BY day",
                (row["wallet_id"],),
            )
        ]
        bundles.append((wallet_row, series))
    return bundles


def read_report(conn: sqlite3.Connection) -> Report:
    meta = read_build_meta(conn)
    if meta is None:
        raise ValueError("funds SQLite has no build_meta — run the builder before reading it")
    chain = meta.chain
    wallet_rows: list[WalletRow] = []
    for row in conn.execute("SELECT * FROM wallet ORDER BY wallet_id"):
        _validate_asset(row["asset_kind"], row["asset_id"])
        wallet_rows.append(
            WalletRow(
                key_id=row["key_id"],
                chain=chain,
                address=row["address"],
                address_type=row["address_type"],
                symbol=row["symbol"],
                asset_kind=row["asset_kind"],
                asset_id=row["asset_id"],
                decimals=row["decimals"],
                balance_base=blob_to_int(row["balance_base"]),
                volume_base=blob_to_int(row["volume_base"]),
                max_base=blob_to_int(row["max_base"]),
                usd_rate=None if row["usd_rate"] is None else Decimal(row["usd_rate"]),
            )
        )
    return Report(
        chain=chain,
        cutoff_date=datetime.date.fromisoformat(meta.cutoff_date),
        cutoff_block=meta.cutoff_block,
        n_recovered_keys=meta.n_recovered_keys,
        rows=wallet_rows,
    )
