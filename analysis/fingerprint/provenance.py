from __future__ import annotations

import collections
import sqlite3
from dataclasses import dataclass

import psycopg

from analysis.analyze import evidence as analyze_evidence
from analysis.fingerprint import prewindow
from analysis.seed import replay
from analysis.writeback import codes


@dataclass(frozen=True)
class ProvenanceFacts:
    hnp_keys: int
    scanning_window_only: int
    scanning_window_only_verified: int
    interior_offset: int
    scanning_window_only_verified_keys: frozenset[bytes] = frozenset()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Break:
    source: str
    offset: int | None
    window: tuple


def _hnp_breaks_by_pubkey(pg: psycopg.Connection) -> dict[bytes, list[_Break]]:
    by_pk: dict[bytes, list[_Break]] = collections.defaultdict(list)
    for pk, source, blob in pg.execute(
        "SELECT pubkey, source, replay FROM bn.key_break_class WHERE class = %s",
        (replay.CLASS_HNP,),
    ):
        window, _prov, offset = analyze_evidence.parse_replay_blob(
            blob, break_class=replay.CLASS_HNP
        )
        by_pk[bytes(pk)].append(_Break(source=source, offset=offset, window=window))
    return by_pk


def _scanning_window_only(by_pk: dict[bytes, list[_Break]]) -> set[bytes]:
    return {
        pk for pk, brks in by_pk.items() if brks and all(b.offset not in (None, 0) for b in brks)
    }


def _interior_offset(dash: sqlite3.Connection) -> int:
    row = dash.execute(
        "SELECT COUNT(DISTINCT ks.pubkey) FROM finding f "  # noqa: S608
        "JOIN key_scope ks ON ks.scope_id = f.scope_id "
        f"WHERE f.class = {replay.CLASS_HNP} AND f.position = 'offset'"
    ).fetchone()
    return int(row[0])


def _normalized_by_source(pg: psycopg.Connection) -> dict[str, bool]:
    return {
        source: normalized
        for source, normalized in pg.execute("SELECT source, normalized FROM bn.sources")
    }


def _winning_bias(
    dash: sqlite3.Connection, pubkey: bytes, source: str
) -> prewindow.WinningBias | None:
    row = dash.execute(
        "SELECT f.position, f.bias_size, f.bias_offset, f.shared_pattern FROM finding f "
        "JOIN key_scope ks ON ks.scope_id = f.scope_id "
        f"WHERE ks.pubkey = ? AND ks.source = ? AND f.class = {replay.CLASS_HNP}",
        (pubkey, source),
    ).fetchone()
    if row is None:
        return None
    pattern = bytes(row[3]) if row[3] is not None else None
    return prewindow.winning_bias_from_finding(row[0], row[1], row[2], pattern)


def _scope_key(
    pg: psycopg.Connection, pubkey: bytes, source: str
) -> tuple[int, str, int, bytes] | None:
    row = pg.execute(
        "SELECT p.key_id, p.curve, p.algo, k.recovered_private_key "
        "FROM bn.pubkeys p JOIN bn.keys k ON k.pubkey = p.pubkey "
        "WHERE p.pubkey = %s AND k.source = %s",
        (pubkey, source),
    ).fetchone()
    if row is None or row[3] is None:
        return None
    return int(row[0]), codes.curve_name(int(row[1])), int(row[2]), bytes(row[3])


def _oldest_window_sigs(
    pg: psycopg.Connection, key_id: int, source: str, n: int
) -> list[tuple[bytes, bytes, bytes]]:
    return [
        (bytes(r), bytes(s), bytes(h))
        for r, s, h in pg.execute(
            "SELECT r, s, msg_hash FROM bn.signatures "
            "WHERE key_id = %s AND source = %s ORDER BY ingest_seq ASC LIMIT %s",
            (key_id, source, n),
        )
    ]


def _verify_scanning_window_only(
    pg: psycopg.Connection,
    dash: sqlite3.Connection,
    only: set[bytes],
    by_pk: dict[bytes, list[_Break]],
) -> tuple[set[bytes], list[str]]:
    normalized = _normalized_by_source(pg)
    verified: set[bytes] = set()
    warnings: list[str] = []
    for pubkey in sorted(only):
        key_ok = True
        for brk in by_pk[pubkey]:
            note = _verify_break(pg, dash, pubkey, brk, normalized)
            if note is not None:
                warnings.append(note)
                key_ok = False
        if key_ok:
            verified.add(pubkey)
    return verified, warnings


def _verify_break(
    pg: psycopg.Connection,
    dash: sqlite3.Connection,
    pubkey: bytes,
    brk: _Break,
    normalized: dict[str, bool],
) -> str | None:
    tag = f"scanning-window-only key {pubkey.hex()} / {brk.source} (offset {brk.offset})"
    n = len(brk.window)
    if n == 0:
        return f"{tag}: no winning-window signatures recorded — cannot size the oldest-N window"
    scope = _scope_key(pg, pubkey, brk.source)
    if scope is None:
        return f"{tag}: key not recovered in Postgres — cannot reconstruct oldest-N nonces"
    key_id, curve, algo, priv = scope
    bias = _winning_bias(dash, pubkey, brk.source)
    if bias is None:
        return f"{tag}: no verifiable HNP fixed-run finding in the analyze SQLite"
    sigs = _oldest_window_sigs(pg, key_id, brk.source, n)
    if len(sigs) < n:
        return f"{tag}: only {len(sigs)} of {n} oldest-N signatures stored — cannot form the window"
    if brk.source not in normalized:
        raise ValueError(
            f"break source {brk.source!r} is not a registered source in bn.sources — cannot "
            "determine its ±k normalization convention for pre-window verification"
        )
    verdict = prewindow.verify(
        curve=curve,
        algo=algo,
        recovered_key=priv,
        pubkey=pubkey,
        normalized=normalized[brk.source],
        bias=bias,
        oldest_window_sigs=sigs,
    )
    if verdict.recoverable:
        return (
            f"{tag}: all {verdict.window_count} nonces of the oldest-N (offset-0) window carry the "
            f"winning {bias.position} bias ({bias.length}b) — the default oldest-N attack should "
            "have recovered it, so this is not genuinely scanning-window-only"
        )
    return None


def build(pg: psycopg.Connection, dash: sqlite3.Connection) -> ProvenanceFacts:
    by_pk = _hnp_breaks_by_pubkey(pg)
    only = _scanning_window_only(by_pk)
    verified, warnings = _verify_scanning_window_only(pg, dash, only, by_pk)
    return ProvenanceFacts(
        hnp_keys=len(by_pk),
        scanning_window_only=len(only),
        scanning_window_only_verified=len(verified),
        interior_offset=_interior_offset(dash),
        scanning_window_only_verified_keys=frozenset(verified),
        warnings=tuple(warnings),
    )
