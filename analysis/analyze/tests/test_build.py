from __future__ import annotations

import pathlib
import sqlite3
from collections.abc import Iterator

import psycopg
import pytest

from analysis.analyze import store
from analysis.analyze.build import run
from analysis.analyze.config import AnalyzeConfig
from analysis.seed import catalog
from analysis.seed import pg as seed_pg

_FLOOR_BITS = 16


@pytest.fixture(scope="module")
def built_db(pg_url: str, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    with psycopg.connect(pg_url) as conn:
        seed_pg.seed(conn)
        conn.commit()
    sqlite_path = str(tmp_path_factory.mktemp("analyze") / "dashboard.sqlite")
    run(AnalyzeConfig(pg_url=pg_url, sqlite_path=sqlite_path, jobs=1, floor_bits=_FLOOR_BITS))
    yield sqlite_path


def _primary_source(scenario: catalog.Scenario) -> str:
    return next(s for s in scenario.sources if s != catalog.POOLED)


def _finding_for(db: sqlite3.Connection, pubkey: bytes, source: str) -> sqlite3.Row:
    scope = db.execute(
        "SELECT scope_id FROM key_scope WHERE pubkey = ? AND source = ?", (pubkey, source)
    ).fetchone()
    assert scope is not None, f"no scope for {pubkey.hex()}/{source}"
    findings = db.execute(
        "SELECT * FROM finding WHERE scope_id = ?", (scope["scope_id"],)
    ).fetchall()
    assert len(findings) == 1, f"{pubkey.hex()}/{source}: {len(findings)} findings, want 1"
    return findings[0]


def _biased_and_orientations(
    db: sqlite3.Connection, finding_id: int
) -> tuple[tuple[int, ...], tuple[str, ...]]:
    rows = db.execute(
        "SELECT s.ordinal, sf.biased, sf.orientation FROM signature_finding sf "
        "JOIN signature s ON s.sig_id = sf.sig_id WHERE sf.finding_id = ? ORDER BY s.ordinal",
        (finding_id,),
    ).fetchall()
    biased = tuple(row["ordinal"] for row in rows if row["biased"])
    orientations = tuple(row["orientation"] for row in rows)
    return biased, orientations


@pytest.mark.parametrize("scenario", catalog.CATALOG, ids=lambda s: s.name)
def test_finding_matches_catalog(built_db: str, scenario: catalog.Scenario) -> None:
    primary, _ = catalog.sign_scenario(scenario)
    pubkey = primary[0].pubkey
    db = store.connect(built_db)
    try:
        finding = _finding_for(db, pubkey, _primary_source(scenario))
        biased, orientations = _biased_and_orientations(db, finding["finding_id"])
    finally:
        db.close()

    exp = scenario.expected
    assert finding["bias_class"] == exp.bias_class
    assert finding["bias_size"] == exp.bias_size
    assert finding["position"] == exp.position
    assert finding["bias_offset"] == exp.bias_offset
    assert biased == exp.biased_set
    assert orientations == exp.orientations
    assert not finding["needs_review"]


def test_pooled_scope_classifies_over_the_union(built_db: str) -> None:
    pooled = next(s for s in catalog.CATALOG if catalog.POOLED in s.sources)
    primary, _ = catalog.sign_scenario(pooled)
    pubkey = primary[0].pubkey
    db = store.connect(built_db)
    try:
        pooled_finding = _finding_for(db, pubkey, catalog.POOLED)
        per_source_finding = _finding_for(db, pubkey, _primary_source(pooled))
    finally:
        db.close()
    assert pooled_finding["bias_class"] == pooled.expected.bias_class
    assert pooled_finding["bias_class"] == per_source_finding["bias_class"]


def test_build_meta_records_banner(built_db: str) -> None:
    db = store.connect(built_db)
    try:
        meta = store.meta(db)
        key_count = db.execute("SELECT count(*) AS n FROM key_scope").fetchone()["n"]
    finally:
        db.close()
    assert meta is not None
    assert meta["floor_bits"] == _FLOOR_BITS
    assert meta["built_at"]
    assert meta["key_count"] == key_count > 0


def test_dao_list_filters_and_detail(built_db: str) -> None:
    db = store.connect(built_db)
    try:
        total = store.count_scopes(db)
        page = store.list_scopes(db, page=0, page_size=10)
        assert 0 < len(page) <= 10 <= total or len(page) == total
        page1 = store.list_scopes(db, page=1, page_size=10)
        assert {r["scope_id"] for r in page} & {r["scope_id"] for r in page1} == set()
        by_count = store.list_scopes(db, sort="signature_count", order="desc", page_size=1000)
        counts = [r["signature_count"] for r in by_count]
        assert counts == sorted(counts, reverse=True)
        hnp = store.list_scopes(db, klass=1, page_size=1000)
        for row in hnp:
            classes = db.execute(
                "SELECT class FROM finding WHERE scope_id = ?", (row["scope_id"],)
            ).fetchall()
            assert any(c["class"] == 1 for c in classes)
        prefix = bytes(page[0]["pubkey"]).hex()[:6]
        assert all(
            bytes(r["pubkey"]).hex().startswith(prefix)
            for r in store.list_scopes(db, pubkey_hex_prefix=prefix, page_size=1000)
        )
        header = store.scope_header(db, page[0]["scope_id"])
        sigs = store.signatures_page(db, page[0]["scope_id"], page=0, page_size=5)
    finally:
        db.close()
    assert header is not None
    assert header["scope"] is not None
    assert len(header["findings"]) >= 1
    assert 0 < len(sigs["signatures"]) <= 5
    assert sigs["total"] >= len(sigs["signatures"])
    assert len(sigs["signature_findings"]) >= 1


def test_signatures_and_nonces_persisted(built_db: str) -> None:
    db = store.connect(built_db)
    try:
        empty = db.execute(
            "SELECT count(*) AS n FROM key_scope ks "
            "WHERE NOT EXISTS (SELECT 1 FROM signature s WHERE s.scope_id = ks.scope_id)"
        ).fetchone()["n"]
        null_nonce = db.execute(
            "SELECT count(*) AS n FROM signature WHERE nonce IS NULL OR length(nonce) = 0"
        ).fetchone()["n"]
    finally:
        db.close()
    assert empty == 0
    assert null_nonce == 0


def _seed(pg_url: str) -> None:
    with psycopg.connect(pg_url) as conn:
        seed_pg.seed(conn)
        conn.commit()


def _run(pg_url: str, sqlite_path: str) -> object:
    cfg = AnalyzeConfig(pg_url=pg_url, sqlite_path=sqlite_path, jobs=1, floor_bits=_FLOOR_BITS)
    return run(cfg)


def _scope_count(sqlite_path: str) -> int:
    db = store.connect(sqlite_path)
    try:
        return db.execute("SELECT count(*) FROM key_scope").fetchone()[0]
    finally:
        db.close()


def test_second_run_is_fully_incremental(pg_url: str, tmp_path: pathlib.Path) -> None:
    _seed(pg_url)
    sqlite_path = str(tmp_path / "dash.sqlite")
    first = _run(pg_url, sqlite_path)
    assert first.analyzed == first.total_scopes > 0
    assert first.skipped == 0
    second = _run(pg_url, sqlite_path)
    assert second.analyzed == 0
    assert second.skipped == second.total_scopes == first.total_scopes


def test_partial_build_streams_completed_scopes_and_resumes(
    pg_url: str, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import analysis.analyze.build as build_mod

    _seed(pg_url)
    sqlite_path = str(tmp_path / "dash.sqlite")

    real_compute = build_mod._compute_scope
    calls = {"n": 0}

    def _boom_on_second(task: object) -> object:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("simulated worker failure mid-build")
        return real_compute(task)

    monkeypatch.setattr(build_mod, "_compute_scope", _boom_on_second)
    with pytest.raises(RuntimeError, match="simulated worker failure"):
        _run(pg_url, sqlite_path)

    assert _scope_count(sqlite_path) == 1, "the finished scope must be committed before the crash"

    monkeypatch.setattr(build_mod, "_compute_scope", real_compute)
    resumed = _run(pg_url, sqlite_path)
    assert resumed.skipped >= 1
    assert resumed.analyzed == resumed.total_scopes - resumed.skipped
    assert _scope_count(sqlite_path) == resumed.total_scopes
