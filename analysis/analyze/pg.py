from __future__ import annotations

from dataclasses import dataclass

import psycopg

from analysis.analyze.errors import AnalyzeError, SchemaDriftError
from analysis.writeback import codes

_VALID_ALGOS = frozenset({1, 2, 3})

_SIG_ITERSIZE = 10_000


@dataclass(frozen=True)
class ClassRow:
    break_class: int
    replay_blob: dict | None


@dataclass(frozen=True)
class ScopeMeta:
    pubkey: bytes
    source: str
    key_id: int
    curve: str
    algo: int
    recovered_private_key: bytes
    signature_count: int
    classes: tuple[ClassRow, ...]
    exhibits_reuse: bool
    reuse_r: bytes | None
    reuse_kind: int | None


@dataclass(frozen=True)
class Metadata:
    scopes: tuple[ScopeMeta, ...]
    normalized_by_source: dict[str, bool]


def _validate_algo(algo: int, pubkey: bytes) -> int:
    if algo not in _VALID_ALGOS:
        raise SchemaDriftError(
            f"pubkey {pubkey.hex()} has algo {algo!r} (not a proto Algo 1..3)",
        )
    return algo


def _filter_where(
    sources: tuple[str, ...], algos: tuple[int, ...], curves: tuple[int, ...]
) -> tuple[str, list[object]]:
    clauses = ["k.recovered_private_key IS NOT NULL"]
    params: list[object] = []
    if sources:
        clauses.append("k.source = ANY(%s)")
        params.append(list(sources))
    if algos:
        clauses.append("p.algo = ANY(%s)")
        params.append(list(algos))
    if curves:
        clauses.append("p.curve = ANY(%s)")
        params.append(list(curves))
    return " AND ".join(clauses), params


def read_metadata(
    conn: psycopg.Connection,
    *,
    sources: tuple[str, ...] = (),
    algos: tuple[int, ...] = (),
    curves: tuple[int, ...] = (),
) -> Metadata:
    normalized_by_source = {
        row[0]: row[1]
        for row in conn.execute("SELECT source, normalized FROM bn.sources").fetchall()
    }
    if sources:
        unknown = [source for source in sources if source not in normalized_by_source]
        if unknown:
            raise AnalyzeError(
                f"unknown --sources {unknown} (available: {sorted(normalized_by_source)})"
            )

    where, params = _filter_where(sources, algos, curves)
    scope_rows = conn.execute(
        "SELECT k.pubkey, k.source, p.key_id, p.curve, p.algo, k.recovered_private_key, "
        "k.signature_count, kbc.class, kbc.replay "
        "FROM bn.keys k "
        "JOIN bn.pubkeys p ON p.pubkey = k.pubkey "
        "JOIN bn.key_break_class kbc ON kbc.pubkey = k.pubkey AND kbc.source = k.source "
        f"WHERE {where} "
        "ORDER BY k.pubkey, k.source, kbc.class",
        params,
    ).fetchall()

    reuse = _read_reuse(conn)
    drift = conn.execute(
        "SELECT DISTINCT k.pubkey FROM bn.keys k "
        "JOIN bn.pubkeys p ON p.pubkey = k.pubkey "
        f"WHERE {where} "
        "AND NOT EXISTS (SELECT 1 FROM bn.key_break_class kbc WHERE kbc.pubkey = k.pubkey)",
        params,
    ).fetchall()
    conn.commit()

    scopes = _group_scopes(scope_rows, reuse)
    if drift:
        example = bytes(drift[0][0]).hex()
        raise SchemaDriftError(
            f"{len(drift)} recovered pubkey(s) have no bn.key_break_class row "
            f"(e.g. {example}) — refusing to under-report the recovered set",
        )
    if (sources or algos or curves) and not scopes:
        raise AnalyzeError(
            f"the selector matched 0 recovered scopes "
            f"(sources={list(sources)}, algos={list(algos)}, curves={list(curves)}) — "
            "refusing to build an empty SQLite from an explicit filter",
        )
    return Metadata(scopes=tuple(scopes), normalized_by_source=normalized_by_source)


def _read_reuse(conn: psycopg.Connection) -> dict[tuple[bytes, str], tuple[bytes, int]]:
    rows = conn.execute(
        "SELECT m.pubkey, m.source, m.r, nr.kind "
        "FROM bn.nonce_reuse_members m "
        "JOIN bn.nonce_reuse nr ON nr.curve = m.curve AND nr.r = m.r "
        "LEFT JOIN bn.key_break_class kbc "
        "  ON kbc.class = 5 AND kbc.replay IS NOT NULL "
        "  AND (kbc.replay->>'curve')::smallint = m.curve "
        "  AND decode(kbc.replay->'signatures'->0->>'r', 'hex') = m.r "
        "WHERE kbc.pubkey IS NULL"
    ).fetchall()
    out: dict[tuple[bytes, str], tuple[bytes, int]] = {}
    for pubkey, source, r, kind in rows:
        out.setdefault((bytes(pubkey), source), (bytes(r), kind))
    return out


def _group_scopes(
    scope_rows: list[tuple], reuse: dict[tuple[bytes, str], tuple[bytes, int]]
) -> list[ScopeMeta]:
    by_scope: dict[tuple[bytes, str], dict] = {}
    order: list[tuple[bytes, str]] = []
    for pubkey_raw, source, key_id, curve_code, algo, d_raw, sig_count, klass, replay in scope_rows:
        pubkey = bytes(pubkey_raw)
        key = (pubkey, source)
        if key not in by_scope:
            order.append(key)
            by_scope[key] = {
                "key_id": key_id,
                "curve": codes.curve_name(curve_code),
                "algo": _validate_algo(algo, pubkey),
                "d": bytes(d_raw),
                "sig_count": sig_count,
                "classes": [],
            }
        by_scope[key]["classes"].append(ClassRow(break_class=klass, replay_blob=replay))

    scopes: list[ScopeMeta] = []
    for pubkey, source in order:
        meta = by_scope[pubkey, source]
        reuse_hit = reuse.get((pubkey, source))
        scopes.append(
            ScopeMeta(
                pubkey=pubkey,
                source=source,
                key_id=meta["key_id"],
                curve=meta["curve"],
                algo=meta["algo"],
                recovered_private_key=meta["d"],
                signature_count=meta["sig_count"],
                classes=tuple(meta["classes"]),
                exhibits_reuse=reuse_hit is not None,
                reuse_r=reuse_hit[0] if reuse_hit else None,
                reuse_kind=reuse_hit[1] if reuse_hit else None,
            )
        )
    return scopes


def read_signatures(
    conn: psycopg.Connection, scope: ScopeMeta
) -> list[tuple[bytes, bytes, bytes, str, dict | None]]:
    rows: list[tuple[bytes, bytes, bytes, str, dict | None]] = []
    with conn.cursor(name="analyze_sigs") as cur:
        cur.itersize = _SIG_ITERSIZE
        cur.execute(
            "SELECT r, s, msg_hash, source, metadata FROM bn.signatures WHERE key_id = %s "
            "ORDER BY ingest_seq, r, msg_hash",
            (scope.key_id,),
        )
        for r, s, msg_hash, source, metadata in cur:
            rows.append((bytes(r), bytes(s), bytes(msg_hash), source, metadata))
    conn.commit()
    return rows
