from __future__ import annotations

import json
import pathlib

import psycopg
import pytest

from analysis.analyze import store
from analysis.analyze.build import run
from analysis.analyze.config import AnalyzeConfig
from analysis.analyze.errors import (
    AnalyzeError,
    NormalizedConflictError,
    ReplayBlobError,
    SchemaDriftError,
)
from analysis.seed import catalog
from analysis.seed import pg as seed_pg

_FLOOR_BITS = 16


def _scenario(name: str) -> catalog.Scenario:
    return next(s for s in catalog.CATALOG if s.name == name)


def _seed(conn: psycopg.Connection, *names: str) -> tuple[catalog.Scenario, ...]:
    subset = tuple(_scenario(n) for n in names)
    seed_pg.seed(conn, subset)
    conn.commit()
    return subset


def _cfg(pg_url: str, sqlite_path: str, jobs: int = 1) -> AnalyzeConfig:
    return AnalyzeConfig(pg_url=pg_url, sqlite_path=sqlite_path, jobs=jobs, floor_bits=_FLOOR_BITS)


def _dump(path: str) -> list[tuple]:
    db = store.connect(path)
    try:
        findings = db.execute(
            "SELECT ks.pubkey, ks.source, f.class, f.bias_class, f.bias_size, f.position, "
            "f.bias_offset FROM finding f JOIN key_scope ks ON ks.scope_id = f.scope_id "
            "ORDER BY ks.pubkey, ks.source, f.class"
        ).fetchall()
    finally:
        db.close()
    return [tuple(r) for r in findings]


def _distinct(path: str, column: str) -> set:
    db = store.connect(path)
    try:
        return {row[0] for row in db.execute(f"SELECT DISTINCT {column} FROM key_scope")}  # noqa: S608
    finally:
        db.close()


def test_curve_and_algo_filters_select_only_the_subset(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw", "common-offset/edwards25519/eddsa/raw")

    by_curve = str(tmp_path / "curve.sqlite")
    run(AnalyzeConfig(pg_url, by_curve, 1, _FLOOR_BITS, curves=(1,)))
    assert _distinct(by_curve, "curve") == {"secp256k1"}

    by_algo = str(tmp_path / "algo.sqlite")
    run(AnalyzeConfig(pg_url, by_algo, 1, _FLOOR_BITS, algos=(3,)))
    assert _distinct(by_algo, "algo") == {3}


def test_source_filter_selects_only_that_source(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "multi-source-pooled/secp256k1/ecdsa/raw")

    everything = str(tmp_path / "all.sqlite")
    run(AnalyzeConfig(pg_url, everything, 1, _FLOOR_BITS))
    all_sources = _distinct(everything, "source")
    assert len(all_sources) >= 2, f"need a multi-source fixture to discriminate, got {all_sources}"

    target = min(all_sources)
    one = str(tmp_path / "one.sqlite")
    run(AnalyzeConfig(pg_url, one, 1, _FLOOR_BITS, sources=(target,)))
    assert _distinct(one, "source") == {target}


def test_unknown_source_fails_loud(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    with pytest.raises(AnalyzeError, match="unknown --sources"):
        run(AnalyzeConfig(pg_url, str(tmp_path / "x.sqlite"), 1, _FLOOR_BITS, sources=("nope",)))


def test_source_filter_does_not_false_fire_the_drift_guard(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    pg_conn.execute(
        "INSERT INTO bn.sources (source, normalized, description) "
        "VALUES ('aux', false, 'test') ON CONFLICT DO NOTHING"
    )
    pg_conn.execute(
        "INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, "
        "last_scheduled_signature_count, status, recovered_private_key, metadata) "
        "SELECT pubkey, 'aux', curve, algo, signature_count, 0, status, "
        "recovered_private_key, '{}' "
        "FROM bn.keys WHERE source = 'seed' AND recovered_private_key IS NOT NULL"
    )
    pg_conn.commit()

    with pytest.raises(AnalyzeError, match="0 recovered scopes"):
        run(AnalyzeConfig(pg_url, str(tmp_path / "x.sqlite"), 1, _FLOOR_BITS, sources=("aux",)))


def test_explicit_filter_matching_nothing_fails_loud(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    with pytest.raises(AnalyzeError, match="0 recovered scopes"):
        run(AnalyzeConfig(pg_url, str(tmp_path / "x.sqlite"), 1, _FLOOR_BITS, curves=(8,)))


def test_incremental_skips_unchanged(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw", "common-prefix/secp256k1/ecdsa/raw")
    path = str(tmp_path / "d.sqlite")
    first = run(_cfg(pg_url, path))
    assert first.analyzed == first.total_scopes > 0
    second = run(_cfg(pg_url, path))
    assert second.analyzed == 0
    assert second.skipped == second.total_scopes == first.total_scopes


def test_incremental_refreshes_a_grown_scope(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw", "common-prefix/secp256k1/ecdsa/raw")
    path = str(tmp_path / "d.sqlite")
    run(_cfg(pg_url, path))
    pg_conn.execute(
        "UPDATE bn.keys SET signature_count = signature_count + 1 "
        "WHERE pubkey = (SELECT pubkey FROM bn.keys WHERE recovered_private_key IS NOT NULL "
        "ORDER BY pubkey LIMIT 1)"
    )
    pg_conn.commit()
    again = run(_cfg(pg_url, path))
    assert again.analyzed == 1
    assert again.skipped == again.total_scopes - 1


def test_jobs_parallelism_is_deterministic(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(
        pg_conn,
        "zero-prefix/secp256k1/ecdsa/raw",
        "common-suffix/secp256k1/ecdsa/raw",
        "k-equal-d/secp256k1/ecdsa/raw",
    )
    serial = str(tmp_path / "serial.sqlite")
    parallel = str(tmp_path / "parallel.sqlite")
    run(_cfg(pg_url, serial, jobs=1))
    run(_cfg(pg_url, parallel, jobs=2))
    assert _dump(serial) == _dump(parallel)


def test_default_build_creates_no_correlation_lead_table(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "k-equal-d/secp256k1/ecdsa/raw")
    path = str(tmp_path / "d.sqlite")
    run(_cfg(pg_url, path))

    db = store.connect(path)
    try:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        db.close()
    assert "correlation_lead" not in tables
    assert {"key_scope", "signature", "finding"} <= tables


def test_derived_reuse_flag(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    pg_conn.execute("TRUNCATE bn.nonce_reuse, bn.nonce_reuse_members")
    row = pg_conn.execute(
        "SELECT k.pubkey, k.source, k.curve, s.r FROM bn.keys k "
        "JOIN bn.pubkeys p ON p.pubkey = k.pubkey "
        "JOIN bn.signatures s ON s.key_id = p.key_id AND s.source = k.source "
        "WHERE k.recovered_private_key IS NOT NULL LIMIT 1"
    ).fetchone()
    pubkey, source, curve_code, r = bytes(row[0]), row[1], row[2], bytes(row[3])
    pg_conn.execute(
        "INSERT INTO bn.nonce_reuse (curve, r, member_count, distinct_key_count, kind) "
        "VALUES (%s, %s, 2, 2, 2)",
        (curve_code, r),
    )
    pg_conn.execute(
        "INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered) "
        "SELECT %s, %s, %s, %s, s.msg_hash, TRUE FROM bn.signatures s "
        "JOIN bn.pubkeys p ON p.key_id = s.key_id WHERE p.pubkey = %s AND s.r = %s LIMIT 1",
        (curve_code, r, pubkey, source, pubkey, r),
    )
    pg_conn.commit()
    path = str(tmp_path / "d.sqlite")
    run(_cfg(pg_url, path))
    db = store.connect(path)
    try:
        scope = db.execute(
            "SELECT exhibits_reuse, reuse_r, reuse_kind FROM key_scope "
            "WHERE pubkey = ? AND source = ?",
            (pubkey, source),
        ).fetchone()
    finally:
        db.close()
    assert scope["exhibits_reuse"] == 1
    assert bytes(scope["reuse_r"]) == r
    assert scope["reuse_kind"] == 2


def test_small_nonce_precedence_excludes_reuse(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    pg_conn.execute("TRUNCATE bn.nonce_reuse, bn.nonce_reuse_members")
    row = pg_conn.execute(
        "SELECT k.pubkey, k.source, k.curve, s.r, s.msg_hash FROM bn.keys k "
        "JOIN bn.pubkeys p ON p.pubkey = k.pubkey "
        "JOIN bn.signatures s ON s.key_id = p.key_id AND s.source = k.source "
        "WHERE k.recovered_private_key IS NOT NULL LIMIT 1"
    ).fetchone()
    pubkey, source, curve_code = bytes(row[0]), row[1], row[2]
    r, msg_hash = bytes(row[3]), bytes(row[4])
    pg_conn.execute(
        "INSERT INTO bn.nonce_reuse (curve, r, member_count, distinct_key_count, kind) "
        "VALUES (%s, %s, 2, 2, 2)",
        (curve_code, r),
    )
    pg_conn.execute(
        "INSERT INTO bn.nonce_reuse_members (curve, r, pubkey, source, msg_hash, recovered) "
        "VALUES (%s, %s, %s, %s, %s, TRUE)",
        (curve_code, r, pubkey, source, msg_hash),
    )
    replay = json.dumps({
        "v": 1,
        "algo": 1,
        "class": 5,
        "curve": curve_code,
        "signatures": [{"r": r.hex(), "msg_hash": msg_hash.hex(), "orientation": "as_is"}],
        "matched_param": {"small_nonce": True},
    })
    pg_conn.execute(
        "INSERT INTO bn.key_break_class (pubkey, source, class, replay) "
        "VALUES (%s, %s, 5, %s::jsonb) ON CONFLICT DO NOTHING",
        (pubkey, source, replay),
    )
    pg_conn.commit()
    path = str(tmp_path / "d.sqlite")
    run(_cfg(pg_url, path))
    db = store.connect(path)
    try:
        scope = db.execute(
            "SELECT exhibits_reuse, reuse_r FROM key_scope WHERE pubkey = ? AND source = ?",
            (pubkey, source),
        ).fetchone()
    finally:
        db.close()
    assert scope["exhibits_reuse"] == 0, (
        "small_nonce precedence must drop this (curve,r) from reuse"
    )
    assert scope["reuse_r"] is None


def test_malformed_replay_blob_aborts(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    pg_conn.execute(
        "UPDATE bn.key_break_class SET replay = jsonb_set(replay, '{bias}', '\"broken\"') "
        "WHERE class = 1"
    )
    pg_conn.commit()
    with pytest.raises(ReplayBlobError, match="bias"):
        run(_cfg(pg_url, str(tmp_path / "d.sqlite")))


def test_worker_exception_propagates_under_parallelism(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw", "common-prefix/secp256k1/ecdsa/raw")
    pg_conn.execute(
        "UPDATE bn.key_break_class SET replay = jsonb_set(replay, '{bias}', '\"broken\"') "
        "WHERE class = 1"
    )
    pg_conn.commit()
    with pytest.raises(ReplayBlobError, match="bias"):
        run(_cfg(pg_url, str(tmp_path / "d.sqlite"), jobs=2))


def test_recovered_key_without_class_row_aborts(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    pg_conn.execute("DELETE FROM bn.key_break_class")
    pg_conn.commit()
    with pytest.raises(SchemaDriftError, match="key_break_class row"):
        run(_cfg(pg_url, str(tmp_path / "d.sqlite")))


def test_zero_algo_aborts(pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    pg_conn.execute("ALTER TABLE bn.pubkeys DROP CONSTRAINT pubkeys_algo_chk")
    pg_conn.execute("UPDATE bn.pubkeys SET algo = 0")
    pg_conn.commit()
    with pytest.raises(SchemaDriftError, match="algo"):
        run(_cfg(pg_url, str(tmp_path / "d.sqlite")))


def test_pooled_normalized_conflict_aborts(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    _seed(pg_conn, "zero-prefix/secp256k1/ecdsa/raw")
    row = pg_conn.execute(
        "SELECT p.key_id, k.source FROM bn.keys k JOIN bn.pubkeys p ON p.pubkey = k.pubkey "
        "WHERE k.recovered_private_key IS NOT NULL LIMIT 1"
    ).fetchone()
    key_id, source = row[0], row[1]
    other_normalized = not pg_conn.execute(
        "SELECT normalized FROM bn.sources WHERE source = %s", (source,)
    ).fetchone()[0]
    pg_conn.execute(
        "INSERT INTO bn.sources (source, normalized, description) VALUES ('other', %s, 'x')",
        (other_normalized,),
    )
    pg_conn.execute(
        "INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) "
        "VALUES (%s, %s, %s, %s, 'other', 999999)",
        (key_id, b"\x11" * 32, b"\x22" * 32, b"\x33" * 32),
    )
    pg_conn.commit()
    with pytest.raises(NormalizedConflictError, match="disagree"):
        run(_cfg(pg_url, str(tmp_path / "d.sqlite")))
