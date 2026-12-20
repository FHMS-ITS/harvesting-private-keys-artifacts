from __future__ import annotations

import concurrent.futures
import datetime
import logging
import multiprocessing
import pathlib
from dataclasses import dataclass, replace

import psycopg

from analysis.analyze import pg
from analysis.analyze.build import _reset_worker_conn, _worker_read_signatures
from analysis.analyze.config import AnalyzeConfig
from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.classification.nonce import recompute_nonce
from analysis.correlate import store
from analysis.correlate.errors import CorrelateError
from analysis.correlations import igo
from analysis.correlations.targets import Target, per_key_targets, per_sig_targets
from analysis.nspace import nonce_value_nspace
from analysis.writeback.correlation import signature_leads

log = logging.getLogger("analysis.correlate.build")

_PROGRESS_EVERY = 50


@dataclass(frozen=True)
class Summary:
    correlated: int
    skipped: int
    total_scopes: int


@dataclass(frozen=True)
class ScopeLeads:
    pubkey: bytes
    source: str
    signature_count: int
    sig_keys: tuple[tuple[bytes, bytes], ...]
    per_sig_leads: tuple[tuple[store.LeadResult, ...], ...]


@dataclass(frozen=True)
class _Task:
    pg_url: str
    scope: pg.ScopeMeta
    floor_bits: int


def _signature_leads(
    scope: pg.ScopeMeta,
    r: bytes,
    s: bytes,
    msg_hash: bytes,
    k: int,
    per_key: list[Target],
    floor_bits: int,
) -> tuple[tuple[store.LeadResult, tuple[bytes, int]], ...]:
    n = CURVE_ORDER[scope.curve]
    field_bytes = CURVE_FIELD_BYTES[scope.curve]
    nonce_blob = k.to_bytes(field_bytes, "big")
    n_minus_k = ((n - k) % n).to_bytes(field_bytes, "big")
    per_sig = per_sig_targets(
        msg_hash=msg_hash,
        r=r,
        s=s,
        d=scope.recovered_private_key,
        pubkey=scope.pubkey,
        curve=scope.curve,
    )
    all_targets = per_key + per_sig
    leads = signature_leads(
        r=r,
        msg_hash=msg_hash,
        nonce_by_orientation={
            False: nonce_value_nspace(nonce_blob, scope.curve),
            True: nonce_value_nspace(n_minus_k, scope.curve),
        },
        targets=all_targets,
        floor_bits=floor_bits,
    )
    return tuple(
        (
            store.LeadResult(
                flipped=lead.flipped,
                target=lead.target,
                target_input=lead.target_input,
                nonce_offset_bits=lead.nonce_offset_bits,
                target_offset_bits=lead.target_offset_bits,
                length_bits=lead.length_bits,
            ),
            (lead.target_value, lead.target_width_bits),
        )
        for lead in leads
    )


def _render_target_bits(value: bytes, width_bits: int) -> str:
    scalar = int.from_bytes(value, "big") >> (len(value) * 8 - width_bits)
    return format(scalar, f"0{width_bits}b")


def _tag_scope_winner(
    per_sig_leads: list[tuple[tuple[store.LeadResult, tuple[bytes, int]], ...]],
) -> list[tuple[store.LeadResult, ...]]:
    best_key: tuple[int, int, str, int, int, int, str] | None = None
    best_pos: tuple[int, int] | None = None
    for ordinal, leads in enumerate(per_sig_leads):
        for lead_idx, (lead, _vw) in enumerate(leads):
            key = (
                -lead.length_bits,
                ordinal,
                lead.target,
                int(lead.flipped),
                lead.target_offset_bits,
                lead.nonce_offset_bits,
                lead.target_input or "",
            )
            if best_key is None or key < best_key:
                best_key, best_pos = key, (ordinal, lead_idx)
    return [
        tuple(
            replace(lead, target_bits=_render_target_bits(*vw))
            if best_pos == (ordinal, lead_idx)
            else lead
            for lead_idx, (lead, vw) in enumerate(leads)
        )
        for ordinal, leads in enumerate(per_sig_leads)
    ]


def _scope_leads(
    scope: pg.ScopeMeta,
    sig_rows: list[tuple[bytes, bytes, bytes, str, dict | None]],
    floor_bits: int,
) -> list[tuple[store.LeadResult, ...]]:
    per_key = [
        *per_key_targets(pubkey=scope.pubkey, d=scope.recovered_private_key),
        *igo.targets(scope.curve),
    ]
    n = CURVE_ORDER[scope.curve]
    per_sig_pairs = []
    for r, s, msg_hash, _source, _metadata in sig_rows:
        k = (
            recompute_nonce(
                scope.curve, scope.algo, scope.recovered_private_key, scope.pubkey, r, s, msg_hash
            )
            % n
        )
        per_sig_pairs.append(_signature_leads(scope, r, s, msg_hash, k, per_key, floor_bits))
    return _tag_scope_winner(per_sig_pairs)


def _compute_scope_leads(task: _Task) -> ScopeLeads:
    scope = task.scope
    sig_rows = _worker_read_signatures(task.pg_url, scope)
    if not sig_rows:
        raise CorrelateError(
            f"recovered scope (pubkey={scope.pubkey.hex()}, source={scope.source!r}) has no "
            "signatures to correlate",
        )
    per_sig = _scope_leads(scope, sig_rows, task.floor_bits)
    sig_keys = tuple((r, msg_hash) for r, _s, msg_hash, _source, _metadata in sig_rows)
    return ScopeLeads(
        pubkey=scope.pubkey,
        source=scope.source,
        signature_count=scope.signature_count,
        sig_keys=sig_keys,
        per_sig_leads=tuple(per_sig),
    )


def _now_iso() -> str:
    return datetime.datetime.now(tz=datetime.UTC).isoformat()


def _store_scope(db, result: ScopeLeads, written: int, total: int) -> int:
    store.write_scope_leads(
        db,
        pubkey=result.pubkey,
        source=result.source,
        signature_count=result.signature_count,
        sig_keys=result.sig_keys,
        per_sig_leads=result.per_sig_leads,
    )
    db.commit()
    written += 1
    if written % _PROGRESS_EVERY == 0 or written == total:
        log.info("correlate: %d/%d scopes stored", written, total)
    return written


def _compute_and_store(cfg: AnalyzeConfig, work: list[pg.ScopeMeta], db) -> int:
    total = len(work)
    if not total:
        return 0
    written = 0
    _reset_worker_conn()
    if cfg.jobs == 1:
        for scope in work:
            result = _compute_scope_leads(_Task(cfg.pg_url, scope, cfg.floor_bits))
            written = _store_scope(db, result, written, total)
        return written
    ctx = multiprocessing.get_context("spawn")
    with concurrent.futures.ProcessPoolExecutor(max_workers=cfg.jobs, mp_context=ctx) as pool:
        futures = [
            pool.submit(_compute_scope_leads, _Task(cfg.pg_url, scope, cfg.floor_bits))
            for scope in work
        ]
        for future in concurrent.futures.as_completed(futures):
            written = _store_scope(db, future.result(), written, total)
    return written


def _guard_floor_change(db, cfg: AnalyzeConfig) -> None:
    if cfg.rebuild:
        return
    stored = store.read_floor_bits(db)
    if stored is not None and stored != cfg.floor_bits:
        raise CorrelateError(
            f"{cfg.sqlite_path} was built at floor_bits={stored}, but this run requests "
            f"floor_bits={cfg.floor_bits}. An incremental resume keys only on each scope's "
            f"signature count, so it would keep stale sub-floor leads from the old floor while "
            f"stamping the new floor into build_meta. Pass --rebuild to recompute from scratch."
        )


def run(cfg: AnalyzeConfig) -> Summary:
    if cfg.rebuild:
        path = pathlib.Path(cfg.sqlite_path)
        if path.exists():
            path.unlink()

    db = store.connect(cfg.sqlite_path)
    try:
        store.ensure_schema(db)
        _guard_floor_change(db, cfg)
        with psycopg.connect(cfg.pg_url) as conn:
            metadata = pg.read_metadata(
                conn, sources=cfg.sources, algos=cfg.algos, curves=cfg.curves
            )
        watermarks = store.read_watermarks(db)
        work = [
            scope
            for scope in metadata.scopes
            if watermarks.get((scope.pubkey, scope.source)) != scope.signature_count
        ]
        store.stamp_floor(db, floor_bits=cfg.floor_bits, built_at=_now_iso())
        correlated = _compute_and_store(cfg, work, db)
        store.finalize(db, built_at=_now_iso(), floor_bits=cfg.floor_bits)
    finally:
        db.close()

    return Summary(
        correlated=correlated,
        skipped=len(metadata.scopes) - correlated,
        total_scopes=len(metadata.scopes),
    )
