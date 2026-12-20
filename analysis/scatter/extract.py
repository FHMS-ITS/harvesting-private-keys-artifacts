from __future__ import annotations

import bisect
import collections
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
from typing import Literal

import psycopg

from analysis.analyze.temporal import signature_temporal
from analysis.block_time import block_to_timestamp
from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.classification.nonce import recompute_nonce
from analysis.nspace import nonce_bits_nspace
from analysis.seed import replay


@dataclass(frozen=True)
class BiasedKey:
    scope_id: int
    pubkey: bytes
    curve: str
    algo: int
    private_key: bytes
    bias_class: str
    position: str
    bias_size: int
    ref_run: str | None


def _runs_pm(k: int, curve: str, size: int, position: str) -> list[str]:
    n, fb = CURVE_ORDER[curve], CURVE_FIELD_BYTES[curve]
    runs = []
    for kk in (k % n, (n - k) % n):
        bits = nonce_bits_nspace(kk.to_bytes(fb, "big"), curve)
        runs.append(bits[:size] if position == "prefix" else bits[-size:])
    return runs


def is_biased(k: int, key: BiasedKey) -> bool:
    runs = _runs_pm(k, key.curve, key.bias_size, key.position)
    if key.bias_class.startswith("zero"):
        return any(run == "0" * key.bias_size for run in runs)
    return key.ref_run is not None and any(run == key.ref_run for run in runs)


def load_biased_keys(sqlite_conn: sqlite3.Connection, source: str) -> list[BiasedKey]:
    rows = sqlite_conn.execute(
        "SELECT ks.scope_id, ks.pubkey, ks.curve, ks.algo, ks.recovered_private_key, "  # noqa: S608
        "f.bias_class, f.position, f.bias_size "
        "FROM key_scope ks JOIN finding f ON f.scope_id = ks.scope_id "
        f"WHERE f.class = {replay.CLASS_HNP} AND ks.source = ?",
        (source,),
    ).fetchall()
    keys = []
    for r in rows:
        ref_run = None
        if r["bias_class"].startswith("common"):
            counter: collections.Counter = collections.Counter()
            for (nonce,) in sqlite_conn.execute(
                "SELECT s.nonce FROM signature s "
                "JOIN signature_finding sf ON sf.sig_id = s.sig_id "
                "WHERE s.scope_id = ? AND sf.biased = 1",
                (r["scope_id"],),
            ).fetchall():
                k = int.from_bytes(bytes(nonce), "big")
                for run in _runs_pm(k, r["curve"], r["bias_size"], r["position"]):
                    if run != "0" * r["bias_size"]:
                        counter[run] += 1
            ref_run = counter.most_common(1)[0][0] if counter else None
        keys.append(
            BiasedKey(
                scope_id=r["scope_id"],
                pubkey=bytes(r["pubkey"]),
                curve=r["curve"],
                algo=r["algo"],
                private_key=bytes(r["recovered_private_key"]),
                bias_class=r["bias_class"],
                position=r["position"],
                bias_size=r["bias_size"],
                ref_run=ref_run,
            )
        )
    return keys


def _key_ids(pg_conn: psycopg.Connection, pubkeys: list[bytes]) -> dict[bytes, int]:
    rows = pg_conn.execute(
        "SELECT pubkey, key_id FROM bn.pubkeys WHERE pubkey = ANY(%s)", (pubkeys,)
    ).fetchall()
    return {bytes(pk): kid for pk, kid in rows}


@dataclass(frozen=True)
class ReconSig:
    nonce: int
    biased: bool
    block_time: int | None
    block_height: int | None


@dataclass(frozen=True)
class KeyHistory:
    key: BiasedKey
    key_id: int
    sigs: tuple[ReconSig, ...]


@dataclass(frozen=True)
class RawHistories:
    source: str
    present: tuple[tuple[BiasedKey, int], ...]
    rows_by_id: dict[int, list[tuple]]
    missing: tuple[bytes, ...]


def fetch_histories_raw(
    sqlite_conn: sqlite3.Connection, pg_conn: psycopg.Connection, source: str
) -> RawHistories:
    keys = load_biased_keys(sqlite_conn, source)
    key_ids = _key_ids(pg_conn, [k.pubkey for k in keys])
    present = [(k, key_ids[k.pubkey]) for k in keys if k.pubkey in key_ids]
    missing = [k.pubkey for k in keys if k.pubkey not in key_ids]

    rows_by_id: dict[int, list[tuple]] = {kid: [] for _, kid in present}
    for _key, kid in present:
        for r, s, h, metadata in pg_conn.execute(
            "SELECT r, s, msg_hash, metadata FROM bn.signatures "
            "WHERE key_id = %s AND source = %s ORDER BY ingest_seq ASC",
            (kid, source),
        ):
            rows_by_id[kid].append((bytes(r), bytes(s), bytes(h), metadata))
    return RawHistories(
        source=source, present=tuple(present), rows_by_id=rows_by_id, missing=tuple(missing)
    )


def reconstruct_histories(raw: RawHistories) -> tuple[list[KeyHistory], list[bytes]]:
    histories = []
    for key, kid in raw.present:
        n = CURVE_ORDER[key.curve]
        sigs = []
        for r, s, h, metadata in raw.rows_by_id[kid]:
            k = recompute_nonce(key.curve, key.algo, key.private_key, key.pubkey, r, s, h)
            block_time, block_height = signature_temporal(raw.source, metadata)
            sigs.append(
                ReconSig(
                    nonce=k % n,
                    biased=is_biased(k, key),
                    block_time=block_time,
                    block_height=block_height,
                )
            )
        histories.append(KeyHistory(key=key, key_id=kid, sigs=tuple(sigs)))
    return histories, list(raw.missing)


def load_histories(
    sqlite_conn: sqlite3.Connection, pg_conn: psycopg.Connection, source: str
) -> tuple[list[KeyHistory], list[bytes]]:
    return reconstruct_histories(fetch_histories_raw(sqlite_conn, pg_conn, source))


_RPC_MAX_WORKERS = 16


def _interp(x: int, xs: list[int], ys: list[float]) -> float:
    if x <= xs[0]:
        return ys[0]
    if x >= xs[-1]:
        return ys[-1]
    i = bisect.bisect_left(xs, x)
    if xs[i] == x:
        return ys[i]
    x0, x1, y0, y1 = xs[i - 1], xs[i], ys[i - 1], ys[i]
    return y0 + (y1 - y0) * (x - x0) / (x1 - x0)


def _enrich_time(records: list[dict], source: str) -> None:
    heights = sorted({n["blk"] for r in records for n in r["nonces"] if n["blk"] is not None})
    resolved: dict[int, date] = {}
    if heights:
        with ThreadPoolExecutor(max_workers=min(_RPC_MAX_WORKERS, len(heights))) as pool:
            times = list(pool.map(lambda h: block_to_timestamp(source, h), heights))
        known_h: list[int] = []
        known_ts: list[float] = []
        for h, ts in zip(heights, times, strict=True):
            if ts is not None:
                known_h.append(h)
                known_ts.append(ts.timestamp())
        if not known_h:
            raise RuntimeError(
                f"scatter time-axis: source {source!r} returned no timestamp for any of its "
                f"{len(heights)} blocks — local full-node RPC unreachable or unconfigured "
                f"(see analysis.block_time)."
            )
        for h, ts in zip(heights, times, strict=True):
            resolved[h] = (
                ts.date() if ts is not None else date.fromtimestamp(_interp(h, known_h, known_ts))
            )
    for r in records:
        for n in r["nonces"]:
            blk = n["blk"]
            n["time"] = resolved[blk] if blk is not None else None


def extract(
    sqlite_conn: sqlite3.Connection,
    pg_conn: psycopg.Connection,
    source: str,
    *,
    axis: Literal["height", "time"] = "height",
) -> list[dict]:
    histories, _missing = load_histories(sqlite_conn, pg_conn, source)
    records = []
    for hist in histories:
        key = hist.key
        nonces = [{"blk": sg.block_height, "biased": sg.biased} for sg in hist.sigs]
        biased_count = sum(sg.biased for sg in hist.sigs)
        records.append({
            "pubkey": key.pubkey.hex(),
            "key_id": hist.key_id,
            "algo": key.algo,
            "bias_class": key.bias_class,
            "position": key.position,
            "size": key.bias_size,
            "biased_nonces": biased_count,
            "unbiased_nonces": len(nonces) - biased_count,
            "nonces": nonces,
        })
    if axis == "time":
        _enrich_time(records, source)
    return records


def extract_sqlite(
    sqlite_conn: sqlite3.Connection,
    source: str,
    *,
    axis: Literal["height", "time"] = "height",
) -> list[dict]:
    keys = load_biased_keys(sqlite_conn, source)
    records = []
    for key in keys:
        nonces = []
        biased_count = 0
        for nonce_blob, height in sqlite_conn.execute(
            "SELECT nonce, block_height FROM signature "
            "WHERE scope_id = ? AND source = ? ORDER BY ordinal ASC",
            (key.scope_id, source),
        ).fetchall():
            k = int.from_bytes(bytes(nonce_blob), "big")
            biased = is_biased(k, key)
            nonces.append({"blk": height, "biased": biased})
            biased_count += biased
        records.append({
            "pubkey": key.pubkey.hex(),
            "key_id": None,
            "algo": key.algo,
            "bias_class": key.bias_class,
            "position": key.position,
            "size": key.bias_size,
            "biased_nonces": biased_count,
            "unbiased_nonces": len(nonces) - biased_count,
            "nonces": nonces,
        })
    if axis == "time":
        _enrich_time(records, source)
    return records
