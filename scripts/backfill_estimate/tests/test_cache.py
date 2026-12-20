import sqlite3

import pytest
from backfill_estimate.cache import SCHEMA_VERSION, Cache, CacheError

CANON = "zero|prefix|-|33|7|false|true|false|false"


def _cell(canonical=CANON, basis="contended", t=1.5):
    return {
        "curve": "SECP256K1",
        "algo": "ECDSA",
        "reduction": "bkz",
        "reduction_params": {"block_size": 20},
        "canonical": canonical,
        "reps": 5,
        "basis": basis,
        "t_full_seconds": t,
    }


def _key(c):
    fields = ("curve", "algo", "reduction", "reduction_params", "canonical", "reps", "basis")
    return {k: c[k] for k in fields}


def _oh(snapshot_size=7, basis="contended"):
    return {
        "curve": "SECP256K1",
        "algo": "ECDSA",
        "snapshot_size": snapshot_size,
        "reps": 5,
        "basis": basis,
    }


def test_cell_round_trip_and_miss(tmp_path):
    cache = Cache(tmp_path)
    cache.cell_upsert_many([_cell(t=2.25)])
    assert cache.cell_lookup(**_key(_cell())) == pytest.approx(2.25)
    miss = _key(_cell(canonical="zero|suffix|-|33|7|false|true|false|false"))
    assert cache.cell_lookup(**miss) is None


def test_cell_basis_isolation(tmp_path):
    cache = Cache(tmp_path)
    cache.cell_upsert_many([_cell(basis="contended", t=9.0)])
    assert cache.cell_lookup(**_key(_cell(basis="contended"))) == pytest.approx(9.0)
    assert cache.cell_lookup(**_key(_cell(basis="floor"))) is None


def test_reduction_params_canonicalized(tmp_path):
    cache = Cache(tmp_path)
    cache.cell_upsert_many([_cell(t=3.0)])
    k = _key(_cell())
    k["reduction_params"] = {"block_size": 20}
    assert cache.cell_lookup(**k) == pytest.approx(3.0)


def test_overhead_round_trip_and_basis(tmp_path):
    cache = Cache(tmp_path)
    cache.overhead_upsert_many([{**_oh(), "t_overhead_seconds": 0.4}])
    assert cache.overhead_lookup(**_oh()) == pytest.approx(0.4)
    assert cache.overhead_lookup(**_oh(basis="floor")) is None


def test_histogram_cache(tmp_path):
    cache = Cache(tmp_path)
    key = {
        "path": "/x/btc.msgpack",
        "size": 123,
        "mtime_ns": 456,
        "normalized": True,
        "curve": "SECP256K1",
        "algo": "ECDSA",
    }
    assert cache.histogram_lookup(key) is None
    src = tmp_path / "h.json"
    src.write_text('{"schema":"bn.backfill.histogram/v1"}')
    cache.histogram_store(key, src)
    hit = cache.histogram_lookup(key)
    assert hit is not None and hit.read_text().startswith('{"schema"')
    assert cache.histogram_lookup({**key, "mtime_ns": 999}) is None


def test_schema_version_mismatch_fails_loud(tmp_path):
    Cache(tmp_path).close()
    db = sqlite3.connect(tmp_path / "cells.db")
    db.execute("UPDATE meta SET value='999' WHERE key='schema_version'")
    db.commit()
    db.close()
    with pytest.raises(CacheError, match="schema_version"):
        Cache(tmp_path)


def test_schema_version_seeded_on_fresh_db(tmp_path):
    cache = Cache(tmp_path)
    row = cache.db.execute("SELECT value FROM meta WHERE key='schema_version'").fetchone()
    assert row[0] == SCHEMA_VERSION
