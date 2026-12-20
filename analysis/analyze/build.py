from __future__ import annotations

import concurrent.futures
import contextlib
import datetime
import logging
import multiprocessing
import pathlib
import random
import sqlite3
import time
from dataclasses import dataclass

import psycopg

from analysis.analyze import pg, store, temporal
from analysis.analyze.config import AnalyzeConfig
from analysis.analyze.errors import AnalyzeError
from analysis.analyze.evidence import build_key_evidence, resolve_normalized
from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.classification.classify import Classification, SigEvidence, classify
from analysis.classification.nonce import recompute_nonce


@dataclass(frozen=True)
class Summary:
    analyzed: int
    skipped: int
    total_scopes: int


@dataclass(frozen=True)
class _Task:
    pg_url: str
    scope: pg.ScopeMeta
    normalized_by_source: dict[str, bool]
    floor_bits: int


_PG_READ_RETRIES = 8
_PG_RETRY_BACKOFF_BASE_S = 0.5
_PG_RETRY_BACKOFF_CAP_S = 10.0

_WORKER_CONN: psycopg.Connection | None = None


def _reset_worker_conn() -> None:
    global _WORKER_CONN
    if _WORKER_CONN is not None:
        with contextlib.suppress(psycopg.Error):
            _WORKER_CONN.close()
    _WORKER_CONN = None


def _worker_read_signatures(pg_url: str, scope: pg.ScopeMeta):
    global _WORKER_CONN
    last_exc: psycopg.OperationalError | None = None
    for attempt in range(_PG_READ_RETRIES):
        try:
            if _WORKER_CONN is None or _WORKER_CONN.closed:
                _WORKER_CONN = psycopg.connect(pg_url)
            return pg.read_signatures(_WORKER_CONN, scope)
        except psycopg.OperationalError as exc:
            last_exc = exc
            _reset_worker_conn()
            if attempt + 1 < _PG_READ_RETRIES:
                backoff = min(_PG_RETRY_BACKOFF_CAP_S, _PG_RETRY_BACKOFF_BASE_S * 2**attempt)
                log.warning(
                    "transient PG connection error (attempt %d/%d), reconnecting in ~%.1fs: %s",
                    attempt + 1,
                    _PG_READ_RETRIES,
                    backoff,
                    exc,
                )
                time.sleep(backoff + random.uniform(0, _PG_RETRY_BACKOFF_BASE_S))
    raise AnalyzeError(
        f"PG read failed after {_PG_READ_RETRIES} attempts (transient connection errors): "
        f"{last_exc}"
    ) from last_exc


def _compute_scope(task: _Task) -> store.ScopeResult:
    scope = task.scope
    sig_rows = _worker_read_signatures(task.pg_url, scope)
    if not sig_rows:
        raise AnalyzeError(
            f"recovered scope (pubkey={scope.pubkey.hex()}, source={scope.source!r}) has no "
            "signatures to analyze",
        )

    normalized = resolve_normalized([row[3] for row in sig_rows], task.normalized_by_source)
    sig_results, sig_evidence = _compute_signatures(scope, sig_rows)
    findings = _compute_findings(
        scope, sig_evidence, normalized=normalized, floor_bits=task.floor_bits
    )
    first_seen_time, first_seen_height = _first_seen_placement(scope, sig_rows, sig_results)
    return store.ScopeResult(
        pubkey=scope.pubkey,
        source=scope.source,
        curve=scope.curve,
        algo=scope.algo,
        recovered_private_key=scope.recovered_private_key,
        signature_count=scope.signature_count,
        exhibits_reuse=scope.exhibits_reuse,
        reuse_r=scope.reuse_r,
        reuse_kind=scope.reuse_kind,
        signatures=tuple(sig_results),
        findings=tuple(findings),
        first_seen_time=first_seen_time,
        first_seen_height=first_seen_height,
    )


def _first_seen_placement(
    scope: pg.ScopeMeta,
    sig_rows: list[tuple[bytes, bytes, bytes, str, dict | None]],
    sig_results: list[store.SigResult],
) -> tuple[int | None, int | None]:
    on_chain = [sr for row, sr in zip(sig_rows, sig_results, strict=True) if row[3] == scope.source]
    first_seen_time = min(
        (sr.block_time for sr in on_chain if sr.block_time is not None), default=None
    )
    first_seen_height = min(
        (sr.block_height for sr in on_chain if sr.block_height is not None), default=None
    )
    return first_seen_time, first_seen_height


def _compute_signatures(
    scope: pg.ScopeMeta,
    sig_rows: list[tuple[bytes, bytes, bytes, str, dict | None]],
) -> tuple[list[store.SigResult], list[SigEvidence]]:
    n = CURVE_ORDER[scope.curve]
    field_bytes = CURVE_FIELD_BYTES[scope.curve]

    sig_results: list[store.SigResult] = []
    sig_evidence: list[SigEvidence] = []
    for ordinal, (r, s, msg_hash, source, metadata) in enumerate(sig_rows):
        k = (
            recompute_nonce(
                scope.curve, scope.algo, scope.recovered_private_key, scope.pubkey, r, s, msg_hash
            )
            % n
        )
        nonce_blob = k.to_bytes(field_bytes, "big")
        block_time, block_height = temporal.signature_temporal(source, metadata)
        sig_results.append(
            store.SigResult(
                ordinal=ordinal,
                r=r,
                s=s,
                msg_hash=msg_hash,
                source=source,
                nonce=nonce_blob,
                block_time=block_time,
                block_height=block_height,
            )
        )
        sig_evidence.append(SigEvidence(r=r, s=s, msg_hash=msg_hash))
    return sig_results, sig_evidence


def _compute_findings(
    scope: pg.ScopeMeta, sig_evidence: list[SigEvidence], *, normalized: bool, floor_bits: int
) -> list[store.FindingResult]:
    findings: list[store.FindingResult] = []
    for class_row in scope.classes:
        evidence, window_offset = build_key_evidence(
            curve=scope.curve,
            algo=scope.algo,
            recovered_key=scope.recovered_private_key,
            pubkey=scope.pubkey,
            normalized=normalized,
            break_class=class_row.break_class,
            sigs=sig_evidence,
            replay_blob=class_row.replay_blob,
            floor_bits=floor_bits,
        )
        findings.append(_finding_result(class_row.break_class, classify(evidence), window_offset))
    return findings


def _finding_result(
    break_class: int, c: Classification, window_offset: int | None
) -> store.FindingResult:
    return store.FindingResult(
        break_class=break_class,
        bias_class=c.bias_class,
        bias_size=c.bias_size,
        position=c.position,
        bias_offset=c.bias_offset,
        shared_pattern=c.shared_pattern,
        needs_review=c.needs_review,
        review_reason=c.review_reason,
        biased_ordinals=c.biased_set,
        orientations=c.orientations,
        window_offset=window_offset,
    )


log = logging.getLogger("analysis.analyze.build")

_PROGRESS_EVERY = 50


def _now_iso() -> str:
    return datetime.datetime.now(tz=datetime.UTC).isoformat()


def run(cfg: AnalyzeConfig) -> Summary:
    with psycopg.connect(cfg.pg_url) as conn:
        metadata = pg.read_metadata(conn, sources=cfg.sources, algos=cfg.algos, curves=cfg.curves)

    if cfg.rebuild and pathlib.Path(cfg.sqlite_path).exists():
        pathlib.Path(cfg.sqlite_path).unlink()

    db = store.connect(cfg.sqlite_path)
    try:
        if not cfg.rebuild and store.needs_rebuild(db):
            raise AnalyzeError(
                f"{cfg.sqlite_path} predates a column the incremental build cannot backfill "
                "(finding.window_offset, signature.block_time, or signature.source) — a "
                "watermark-skipped scope would keep it permanently NULL, and signature.source is "
                "NOT NULL so it cannot be added in place at all (skipped scopes are never "
                "re-INSERTed). Rerun with --rebuild to rebuild the SQLite from scratch."
            )
        store.ensure_schema(db)
        watermarks = store.read_watermarks(db)
        work = [
            scope
            for scope in metadata.scopes
            if watermarks.get((scope.pubkey, scope.source)) != scope.signature_count
        ]

        analyzed = _compute_and_store(cfg, metadata.normalized_by_source, work, db)
        store.finalize(db, built_at=_now_iso(), floor_bits=cfg.floor_bits)
    finally:
        db.close()

    return Summary(
        analyzed=analyzed,
        skipped=len(metadata.scopes) - analyzed,
        total_scopes=len(metadata.scopes),
    )


def _store_scope(
    db: sqlite3.Connection, result: store.ScopeResult, written: int, total: int
) -> int:
    store.write_scope(db, result)
    db.commit()
    written += 1
    if written % _PROGRESS_EVERY == 0 or written == total:
        log.info("analyze: %d/%d scopes stored", written, total)
    return written


def _compute_and_store(
    cfg: AnalyzeConfig,
    normalized_by_source: dict[str, bool],
    work: list[pg.ScopeMeta],
    db: sqlite3.Connection,
) -> int:
    total = len(work)
    if not total:
        return 0
    written = 0
    _reset_worker_conn()
    if cfg.jobs == 1:
        for scope in work:
            task = _Task(cfg.pg_url, scope, normalized_by_source, cfg.floor_bits)
            written = _store_scope(db, _compute_scope(task), written, total)
        return written
    ctx = multiprocessing.get_context("spawn")
    with concurrent.futures.ProcessPoolExecutor(max_workers=cfg.jobs, mp_context=ctx) as pool:
        futures = [
            pool.submit(
                _compute_scope,
                _Task(cfg.pg_url, scope, normalized_by_source, cfg.floor_bits),
            )
            for scope in work
        ]
        for future in concurrent.futures.as_completed(futures):
            written = _store_scope(db, future.result(), written, total)
    return written
