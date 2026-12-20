from __future__ import annotations

import re
import sqlite3
from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class SigResult:
    ordinal: int
    r: bytes
    s: bytes
    msg_hash: bytes
    source: str
    nonce: bytes
    block_time: int | None = None
    block_height: int | None = None


@dataclass(frozen=True)
class FindingResult:
    break_class: int
    bias_class: str
    bias_size: int | None
    position: str | None
    bias_offset: int | None
    shared_pattern: bytes | None
    needs_review: bool
    review_reason: str | None
    biased_ordinals: tuple[int, ...]
    orientations: tuple[str, ...]
    window_offset: int | None


@dataclass(frozen=True)
class ScopeResult:
    pubkey: bytes
    source: str
    curve: str
    algo: int
    recovered_private_key: bytes
    signature_count: int
    exhibits_reuse: bool
    reuse_r: bytes | None
    reuse_kind: int | None
    signatures: tuple[SigResult, ...]
    findings: tuple[FindingResult, ...]
    first_seen_time: int | None = None
    first_seen_height: int | None = None


_SCHEMA = """
CREATE TABLE IF NOT EXISTS build_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    built_at TEXT NOT NULL,
    floor_bits INTEGER NOT NULL,
    key_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS key_scope (
    scope_id INTEGER PRIMARY KEY,
    pubkey BLOB NOT NULL,
    source TEXT NOT NULL,
    curve TEXT NOT NULL,
    algo INTEGER NOT NULL,
    recovered_private_key BLOB NOT NULL,
    signature_count INTEGER NOT NULL,
    analyzed_at_signature_count INTEGER NOT NULL,
    exhibits_reuse INTEGER NOT NULL,
    reuse_r BLOB,
    reuse_kind INTEGER,
    first_seen_time INTEGER,
    first_seen_height INTEGER,
    UNIQUE (pubkey, source)
);

CREATE TABLE IF NOT EXISTS finding (
    finding_id INTEGER PRIMARY KEY,
    scope_id INTEGER NOT NULL REFERENCES key_scope (scope_id) ON DELETE CASCADE,
    class INTEGER NOT NULL,
    bias_class TEXT NOT NULL,
    bias_size INTEGER,
    position TEXT,
    bias_offset INTEGER,
    shared_pattern BLOB,
    needs_review INTEGER NOT NULL,
    review_reason TEXT,
    window_offset INTEGER
);

CREATE TABLE IF NOT EXISTS signature (
    sig_id INTEGER PRIMARY KEY,
    scope_id INTEGER NOT NULL REFERENCES key_scope (scope_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    r BLOB NOT NULL,
    s BLOB NOT NULL,
    msg_hash BLOB NOT NULL,
    source TEXT NOT NULL,
    nonce BLOB NOT NULL,
    block_time INTEGER,
    block_height INTEGER
);

CREATE TABLE IF NOT EXISTS signature_finding (
    finding_id INTEGER NOT NULL REFERENCES finding (finding_id) ON DELETE CASCADE,
    sig_id INTEGER NOT NULL REFERENCES signature (sig_id) ON DELETE CASCADE,
    biased INTEGER NOT NULL,
    orientation TEXT NOT NULL,
    PRIMARY KEY (finding_id, sig_id)
);

CREATE INDEX IF NOT EXISTS idx_key_scope_source ON key_scope (source);
CREATE INDEX IF NOT EXISTS idx_key_scope_pubkey ON key_scope (pubkey);
CREATE INDEX IF NOT EXISTS idx_finding_class ON finding (class);
CREATE INDEX IF NOT EXISTS idx_finding_bias_class ON finding (bias_class);
CREATE INDEX IF NOT EXISTS idx_signature_scope ON signature (scope_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_signature_finding_sig ON signature_finding (sig_id);
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def needs_rebuild(conn: sqlite3.Connection) -> bool:
    has_finding = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'finding'"
    ).fetchone()
    if has_finding is None:
        return False
    return (
        not _has_column(conn, "finding", "window_offset")
        or not _has_column(conn, "signature", "block_time")
        or not _has_column(conn, "signature", "source")
    )


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(_SCHEMA)
    _migrate_columns(conn)
    conn.commit()


def _migrate_columns(conn: sqlite3.Connection) -> None:
    if not _has_column(conn, "finding", "window_offset"):
        conn.execute("ALTER TABLE finding ADD COLUMN window_offset INTEGER")
    if not _has_column(conn, "signature", "block_time"):
        conn.execute("ALTER TABLE signature ADD COLUMN block_time INTEGER")
    if not _has_column(conn, "signature", "block_height"):
        conn.execute("ALTER TABLE signature ADD COLUMN block_height INTEGER")
    if not _has_column(conn, "key_scope", "first_seen_time"):
        conn.execute("ALTER TABLE key_scope ADD COLUMN first_seen_time INTEGER")
    if not _has_column(conn, "key_scope", "first_seen_height"):
        conn.execute("ALTER TABLE key_scope ADD COLUMN first_seen_height INTEGER")


def read_watermarks(conn: sqlite3.Connection) -> dict[tuple[bytes, str], int]:
    rows = conn.execute(
        "SELECT pubkey, source, analyzed_at_signature_count FROM key_scope"
    ).fetchall()
    return {
        (bytes(row["pubkey"]), row["source"]): row["analyzed_at_signature_count"] for row in rows
    }


def write_scope(conn: sqlite3.Connection, scope: ScopeResult) -> None:
    conn.execute(
        "DELETE FROM key_scope WHERE pubkey = ? AND source = ?", (scope.pubkey, scope.source)
    )
    cur = conn.execute(
        "INSERT INTO key_scope (pubkey, source, curve, algo, recovered_private_key, "
        "signature_count, analyzed_at_signature_count, exhibits_reuse, reuse_r, reuse_kind, "
        "first_seen_time, first_seen_height) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            scope.pubkey,
            scope.source,
            scope.curve,
            scope.algo,
            scope.recovered_private_key,
            scope.signature_count,
            scope.signature_count,
            int(scope.exhibits_reuse),
            scope.reuse_r,
            scope.reuse_kind,
            scope.first_seen_time,
            scope.first_seen_height,
        ),
    )
    scope_id = cur.lastrowid

    sig_id_by_ordinal: dict[int, int] = {}
    for sig in scope.signatures:
        cur = conn.execute(
            "INSERT INTO signature (scope_id, ordinal, r, s, msg_hash, source, nonce, block_time, "
            "block_height) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                scope_id,
                sig.ordinal,
                sig.r,
                sig.s,
                sig.msg_hash,
                sig.source,
                sig.nonce,
                sig.block_time,
                sig.block_height,
            ),
        )
        sig_id = cur.lastrowid
        sig_id_by_ordinal[sig.ordinal] = sig_id

    for finding in scope.findings:
        cur = conn.execute(
            "INSERT INTO finding (scope_id, class, bias_class, bias_size, position, bias_offset, "
            "shared_pattern, needs_review, review_reason, window_offset) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                scope_id,
                finding.break_class,
                finding.bias_class,
                finding.bias_size,
                finding.position,
                finding.bias_offset,
                finding.shared_pattern,
                int(finding.needs_review),
                finding.review_reason,
                finding.window_offset,
            ),
        )
        finding_id = cur.lastrowid
        biased = set(finding.biased_ordinals)
        for ordinal, sig_id in sig_id_by_ordinal.items():
            conn.execute(
                "INSERT INTO signature_finding (finding_id, sig_id, biased, orientation) "
                "VALUES (?, ?, ?, ?)",
                (finding_id, sig_id, int(ordinal in biased), finding.orientations[ordinal]),
            )


def finalize(conn: sqlite3.Connection, *, built_at: str, floor_bits: int) -> None:
    key_count = conn.execute("SELECT count(*) FROM key_scope").fetchone()[0]
    conn.execute(
        "INSERT INTO build_meta (id, built_at, floor_bits, key_count) VALUES (1, ?, ?, ?) "
        "ON CONFLICT (id) DO UPDATE SET built_at = excluded.built_at, "
        "floor_bits = excluded.floor_bits, key_count = excluded.key_count",
        (built_at, floor_bits, key_count),
    )
    conn.commit()


def meta(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT built_at, floor_bits, key_count FROM build_meta WHERE id = 1"
    ).fetchone()


SORT_COLUMNS: frozenset[str] = frozenset({"pubkey", "source", "curve", "algo", "signature_count"})


def _scope_filters(
    *,
    source: str | None,
    klass: int | None,
    bias_class: str | None,
    needs_review: bool,
    pubkey_hex_prefix: str | None,
) -> tuple[str, list[object]]:
    clauses: list[str] = []
    params: list[object] = []
    if source is not None:
        clauses.append("ks.source = ?")
        params.append(source)
    if pubkey_hex_prefix is not None:
        clauses.append("hex(ks.pubkey) LIKE ?")
        params.append(pubkey_hex_prefix.upper() + "%")
    if klass is not None:
        clauses.append(
            "EXISTS (SELECT 1 FROM finding f WHERE f.scope_id = ks.scope_id AND f.class = ?)"
        )
        params.append(klass)
    if bias_class is not None:
        clauses.append(
            "EXISTS (SELECT 1 FROM finding f WHERE f.scope_id = ks.scope_id AND f.bias_class = ?)"
        )
        params.append(bias_class)
    if needs_review:
        clauses.append(
            "EXISTS (SELECT 1 FROM finding f WHERE f.scope_id = ks.scope_id AND f.needs_review = 1)"
        )
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def list_scopes(
    conn: sqlite3.Connection,
    *,
    source: str | None = None,
    klass: int | None = None,
    bias_class: str | None = None,
    needs_review: bool = False,
    pubkey_hex_prefix: str | None = None,
    sort: str = "pubkey",
    order: str = "asc",
    page: int = 0,
    page_size: int = 100,
) -> list[sqlite3.Row]:
    if sort not in SORT_COLUMNS:
        raise ValueError(f"sort must be one of {sorted(SORT_COLUMNS)}, got {sort!r}")
    direction = {"asc": "ASC", "desc": "DESC"}.get(order)
    if direction is None:
        raise ValueError(f"order must be 'asc' or 'desc', got {order!r}")
    where, params = _scope_filters(
        source=source,
        klass=klass,
        bias_class=bias_class,
        needs_review=needs_review,
        pubkey_hex_prefix=pubkey_hex_prefix,
    )
    params.extend([page_size, max(page, 0) * page_size])
    return conn.execute(
        f"SELECT ks.* FROM key_scope ks{where} "
        f"ORDER BY ks.{sort} {direction}, ks.pubkey, ks.source LIMIT ? OFFSET ?",
        params,
    ).fetchall()


def count_scopes(
    conn: sqlite3.Connection,
    *,
    source: str | None = None,
    klass: int | None = None,
    bias_class: str | None = None,
    needs_review: bool = False,
    pubkey_hex_prefix: str | None = None,
) -> int:
    where, params = _scope_filters(
        source=source,
        klass=klass,
        bias_class=bias_class,
        needs_review=needs_review,
        pubkey_hex_prefix=pubkey_hex_prefix,
    )
    return conn.execute(f"SELECT count(*) FROM key_scope ks{where}", params).fetchone()[0]


@dataclass(frozen=True)
class PubkeyFilter:
    source: str | None = None
    require: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    exact: bool = False
    curves: tuple[str, ...] = ()
    algos: tuple[int, ...] = ()
    pubkey_hex_prefix: str | None = None
    needs_review: bool = False
    pubkeys: tuple[bytes, ...] | None = None


PUBKEY_SORT_COLUMNS: dict[str, str] = {
    "pubkey": "ks.pubkey",
    "sig_total": "sig_total",
    "curve": "curve",
    "algo": "algo",
}

_NO_FILTER = PubkeyFilter()


def _pubkey_where(flt: PubkeyFilter) -> tuple[str, list[object]]:
    clauses: list[str] = []
    params: list[object] = []

    coupled, coupled_params = _coupled_cause_exists(flt)
    if coupled is not None:
        clauses.append(coupled)
        params.extend(coupled_params)

    if flt.curves:
        placeholders = ",".join("?" for _ in flt.curves)
        clauses.append(f"ks.curve IN ({placeholders})")
        params.extend(flt.curves)
    if flt.algos:
        placeholders = ",".join("?" for _ in flt.algos)
        clauses.append(f"ks.algo IN ({placeholders})")
        params.extend(flt.algos)
    if flt.pubkey_hex_prefix:
        clauses.append("hex(ks.pubkey) LIKE ?")
        params.append(flt.pubkey_hex_prefix.upper() + "%")
    if flt.needs_review:
        clauses.append(
            "EXISTS (SELECT 1 FROM key_scope sc JOIN finding f ON f.scope_id = sc.scope_id "
            "WHERE sc.pubkey = ks.pubkey AND f.needs_review = 1)"
        )
    if flt.pubkeys is not None:
        if not flt.pubkeys:
            clauses.append("1 = 0")
        else:
            placeholders = ",".join("?" for _ in flt.pubkeys)
            clauses.append(f"ks.pubkey IN ({placeholders})")
            params.extend(flt.pubkeys)

    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return where, params


def _coupled_cause_exists(flt: PubkeyFilter) -> tuple[str | None, list[object]]:
    exact = flt.exact and bool(flt.require)
    if flt.source is None and not flt.require and not flt.exclude and not exact:
        return None, []

    inner: list[str] = ["sc.pubkey = ks.pubkey"]
    params: list[object] = []
    if flt.source is not None:
        inner.append("sc.source = ?")
        params.append(flt.source)
    for bias_class in flt.require:
        inner.append(
            "EXISTS (SELECT 1 FROM finding f WHERE f.scope_id = sc.scope_id AND f.bias_class = ?)"
        )
        params.append(bias_class)
    for bias_class in flt.exclude:
        inner.append(
            "NOT EXISTS (SELECT 1 FROM finding f "
            "WHERE f.scope_id = sc.scope_id AND f.bias_class = ?)"
        )
        params.append(bias_class)
    if exact:
        placeholders = ",".join("?" for _ in flt.require)
        inner.append(
            f"NOT EXISTS (SELECT 1 FROM finding f "
            f"WHERE f.scope_id = sc.scope_id AND f.bias_class NOT IN ({placeholders}))"
        )
        params.extend(flt.require)

    exists = "EXISTS (SELECT 1 FROM key_scope sc WHERE " + " AND ".join(inner) + ")"
    return exists, params


def list_pubkeys(
    conn: sqlite3.Connection,
    *,
    flt: PubkeyFilter = _NO_FILTER,
    sort: str = "pubkey",
    order: str = "asc",
    page: int = 0,
    page_size: int = 50,
) -> list[sqlite3.Row]:
    if sort not in PUBKEY_SORT_COLUMNS:
        raise ValueError(f"sort must be one of {sorted(PUBKEY_SORT_COLUMNS)}, got {sort!r}")
    direction = {"asc": "ASC", "desc": "DESC"}.get(order)
    if direction is None:
        raise ValueError(f"order must be 'asc' or 'desc', got {order!r}")
    where, params = _pubkey_where(flt)
    params.extend([page_size, max(page, 0) * page_size])
    return conn.execute(
        f"SELECT ks.pubkey AS pubkey, min(ks.curve) AS curve, min(ks.algo) AS algo, "
        f"group_concat(DISTINCT ks.source) AS sources, "
        f"sum(ks.signature_count) AS sig_total, "
        f"group_concat(ks.scope_id) AS scope_ids "
        f"FROM key_scope ks{where} GROUP BY ks.pubkey "
        f"ORDER BY {PUBKEY_SORT_COLUMNS[sort]} {direction}, ks.pubkey LIMIT ? OFFSET ?",
        params,
    ).fetchall()


def count_pubkeys(conn: sqlite3.Connection, *, flt: PubkeyFilter = _NO_FILTER) -> int:
    where, params = _pubkey_where(flt)
    return conn.execute(
        f"SELECT count(*) FROM (SELECT 1 FROM key_scope ks{where} GROUP BY ks.pubkey)",
        params,
    ).fetchone()[0]


def pubkey_findings(
    conn: sqlite3.Connection, pubkeys: list[bytes]
) -> dict[bytes, list[sqlite3.Row]]:
    by_pubkey: dict[bytes, list[sqlite3.Row]] = {pk: [] for pk in pubkeys}
    if not pubkeys:
        return by_pubkey
    placeholders = ",".join("?" for _ in pubkeys)
    rows = conn.execute(
        f"SELECT ks.pubkey AS pubkey, ks.source AS source, f.class AS class, "
        f"f.bias_class AS bias_class, f.bias_size AS bias_size "
        f"FROM key_scope ks JOIN finding f ON f.scope_id = ks.scope_id "
        f"WHERE ks.pubkey IN ({placeholders}) ORDER BY ks.source, f.class",
        pubkeys,
    ).fetchall()
    for row in rows:
        by_pubkey[bytes(row["pubkey"])].append(row)
    return by_pubkey


_LEAD_SELECT = (
    "ks.pubkey AS pubkey, ks.source AS source, ks.curve AS curve, s.ordinal AS ordinal, "
    "s.nonce AS nonce, cl.flipped AS flipped, cl.target AS target, "
    "cl.target_input AS target_input, cl.nonce_offset_bits AS nonce_offset_bits, "
    "cl.target_offset_bits AS target_offset_bits, cl.length_bits AS length_bits, "
    "cl.target_bits AS target_bits"
)
_LEAD_ORDER = (
    "cl.length_bits DESC, s.ordinal, cl.target, cl.flipped, cl.target_offset_bits, "
    "cl.nonce_offset_bits, cl.target_input, cl.target_bits IS NULL"
)
_LEAD_JOIN = (
    "JOIN corr.correlation_lead cl ON cl.pubkey = ks.pubkey AND cl.source = ks.source "
    "AND cl.r = s.r AND cl.msg_hash = s.msg_hash"
)


def _correlations_attached(conn: sqlite3.Connection) -> bool:
    return any(row["name"] == "corr" for row in conn.execute("PRAGMA database_list"))


def _has_column(conn: sqlite3.Connection, table: str, column: str) -> bool:
    return any(row["name"] == column for row in conn.execute(f"PRAGMA table_info({table})"))


def top_lead_per_pubkey(conn: sqlite3.Connection, pubkeys: list[bytes]) -> dict[bytes, sqlite3.Row]:
    if not pubkeys or not _correlations_attached(conn):
        return {}
    placeholders = ",".join("?" for _ in pubkeys)
    rows = conn.execute(
        f"SELECT * FROM ("
        f"  SELECT {_LEAD_SELECT}, "
        f"  ROW_NUMBER() OVER (PARTITION BY ks.pubkey ORDER BY {_LEAD_ORDER}) AS rn "
        f"  FROM key_scope ks "
        f"  JOIN signature s ON s.scope_id = ks.scope_id "
        f"  {_LEAD_JOIN} "
        f"  WHERE ks.pubkey IN ({placeholders})"
        f") WHERE rn = 1",
        pubkeys,
    ).fetchall()
    return {bytes(row["pubkey"]): row for row in rows}


def pubkey_leads_page(
    conn: sqlite3.Connection, pubkey: bytes, *, page: int = 0, page_size: int = 100
) -> list[sqlite3.Row]:
    if not _correlations_attached(conn):
        return []
    return conn.execute(
        f"SELECT {_LEAD_SELECT} FROM key_scope ks "
        f"JOIN signature s ON s.scope_id = ks.scope_id "
        f"{_LEAD_JOIN} "
        f"WHERE ks.pubkey = ? ORDER BY {_LEAD_ORDER} LIMIT ? OFFSET ?",
        (pubkey, page_size, max(page, 0) * page_size),
    ).fetchall()


def scope_header(conn: sqlite3.Connection, scope_id: int) -> Mapping[str, object] | None:
    scope = conn.execute("SELECT * FROM key_scope WHERE scope_id = ?", (scope_id,)).fetchone()
    if scope is None:
        return None
    findings = conn.execute(
        "SELECT * FROM finding WHERE scope_id = ? ORDER BY class", (scope_id,)
    ).fetchall()
    return {"scope": scope, "findings": findings}


def signatures_page(
    conn: sqlite3.Connection, scope_id: int, *, page: int = 0, page_size: int = 100
) -> Mapping[str, object]:
    offset = max(page, 0) * page_size
    signatures = conn.execute(
        "SELECT * FROM signature WHERE scope_id = ? AND ordinal >= ? ORDER BY ordinal LIMIT ?",
        (scope_id, offset, page_size),
    ).fetchall()
    sig_ids = [row["sig_id"] for row in signatures]
    placeholders = ",".join("?" for _ in sig_ids)
    sig_findings = (
        conn.execute(
            f"SELECT * FROM signature_finding WHERE sig_id IN ({placeholders})",
            sig_ids,
        ).fetchall()
        if sig_ids
        else []
    )
    leads = (
        conn.execute(
            f"SELECT s.sig_id AS sig_id, cl.flipped AS flipped, cl.target AS target, "
            f"cl.target_input AS target_input, cl.nonce_offset_bits AS nonce_offset_bits, "
            f"cl.target_offset_bits AS target_offset_bits, cl.length_bits AS length_bits, "
            f"cl.target_bits AS target_bits "
            f"FROM signature s JOIN key_scope ks ON ks.scope_id = s.scope_id "
            f"{_LEAD_JOIN} "
            f"WHERE s.sig_id IN ({placeholders})",
            sig_ids,
        ).fetchall()
        if sig_ids and _correlations_attached(conn)
        else []
    )
    total = conn.execute(
        "SELECT signature_count FROM key_scope WHERE scope_id = ?", (scope_id,)
    ).fetchone()
    return {
        "signatures": signatures,
        "signature_findings": sig_findings,
        "correlation_leads": leads,
        "total": total[0] if total else 0,
    }


def scopes_with_private_key_correlation(
    conn: sqlite3.Connection, min_bits: int
) -> list[sqlite3.Row]:
    if not _correlations_attached(conn):
        return []
    return conn.execute(
        f"SELECT DISTINCT ks.* FROM key_scope ks "
        f"JOIN signature s ON s.scope_id = ks.scope_id "
        f"{_LEAD_JOIN} "
        f"WHERE cl.target_input IN ('d', 'pubkey') AND cl.length_bits >= ? "
        f"ORDER BY ks.pubkey, ks.source",
        (min_bits,),
    ).fetchall()


def scopes_with_rfc6979_last_nonce(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    if not _correlations_attached(conn):
        return []
    return conn.execute(
        f"SELECT DISTINCT ks.* FROM key_scope ks "
        f"JOIN signature s ON s.scope_id = ks.scope_id "
        f"{_LEAD_JOIN} "
        f"WHERE cl.target LIKE 'rfc6979:%' "
        f"AND s.ordinal = (SELECT max(ordinal) FROM signature s2 WHERE s2.scope_id = ks.scope_id) "
        f"ORDER BY ks.pubkey, ks.source",
    ).fetchall()


class SqlConsoleError(Exception):
    pass


@dataclass(frozen=True)
class SqlResult:
    columns: list[str]
    rows: list[tuple[object, ...]]
    truncated: bool


_ALLOWED_SQL_ACTIONS: frozenset[int] = frozenset({
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
    sqlite3.SQLITE_RECURSIVE,
})
_SELECT_HEAD = re.compile(r"(?is)^(select|with)\b")
_PROGRESS_OPS = 100_000
_MAX_PROGRESS_CALLS = 200_000


def _readonly_authorizer(action: int, *_rest: object) -> int:
    return sqlite3.SQLITE_OK if action in _ALLOWED_SQL_ACTIONS else sqlite3.SQLITE_DENY


def run_readonly_select(conn: sqlite3.Connection, query: str, *, row_cap: int = 1000) -> SqlResult:
    trimmed = query.strip().rstrip(";").strip()
    if not trimmed:
        raise SqlConsoleError("empty query")
    if ";" in trimmed:
        raise SqlConsoleError("only a single statement is allowed")
    if not _SELECT_HEAD.match(trimmed):
        raise SqlConsoleError("only SELECT / WITH read-only queries are allowed")

    calls = [0]

    def _watchdog() -> int:
        calls[0] += 1
        return 1 if calls[0] > _MAX_PROGRESS_CALLS else 0

    conn.set_authorizer(_readonly_authorizer)
    conn.set_progress_handler(_watchdog, _PROGRESS_OPS)
    try:
        cur = conn.execute(trimmed)
        fetched = cur.fetchmany(row_cap + 1)
        columns = [d[0] for d in cur.description] if cur.description else []
        truncated = len(fetched) > row_cap
        return SqlResult(
            columns=columns, rows=[tuple(row) for row in fetched[:row_cap]], truncated=truncated
        )
    except sqlite3.DatabaseError as exc:
        message = str(exc)
        if "not authorized" in message:
            message = "query not permitted — the console is read-only (SELECT / WITH only)"
        raise SqlConsoleError(message) from exc
    finally:
        conn.set_authorizer(None)
        conn.set_progress_handler(None, 0)


def schema_sql(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND sql IS NOT NULL ORDER BY name"
    ).fetchall()
    return [row[0] for row in rows]


def stats_by(conn: sqlite3.Connection, column: str) -> list[sqlite3.Row]:
    scope_cols = {"curve", "algo"}
    finding_cols = {"class", "bias_class"}
    if column in scope_cols:
        return conn.execute(
            f"SELECT {column} AS value, count(*) AS n FROM key_scope "
            f"GROUP BY {column} ORDER BY n DESC"
        ).fetchall()
    if column in finding_cols:
        return conn.execute(
            f"SELECT {column} AS value, count(*) AS n FROM finding "
            f"GROUP BY {column} ORDER BY n DESC"
        ).fetchall()
    raise ValueError(f"stats_by: unknown column {column!r}")


__all__ = [
    "PUBKEY_SORT_COLUMNS",
    "SORT_COLUMNS",
    "FindingResult",
    "PubkeyFilter",
    "ScopeResult",
    "SigResult",
    "SqlConsoleError",
    "SqlResult",
    "connect",
    "count_pubkeys",
    "count_scopes",
    "ensure_schema",
    "finalize",
    "list_pubkeys",
    "list_scopes",
    "meta",
    "pubkey_findings",
    "read_watermarks",
    "scope_header",
    "scopes_with_private_key_correlation",
    "scopes_with_rfc6979_last_nonce",
    "signatures_page",
    "stats_by",
    "write_scope",
]
