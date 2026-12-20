from __future__ import annotations

import pytest

from analysis.analyze.config import AnalyzeConfig
from analysis.correlate import build, store
from analysis.correlate.build import _guard_floor_change
from analysis.correlate.errors import CorrelateError


def _cfg(path: str, *, floor_bits: int, rebuild: bool = False) -> AnalyzeConfig:
    return AnalyzeConfig(
        pg_url="postgres://unused",
        sqlite_path=path,
        jobs=1,
        floor_bits=floor_bits,
        rebuild=rebuild,
    )


def _finalized(tmp_path, floor_bits: int):
    path = str(tmp_path / "correlations.sqlite")
    db = store.connect(path)
    store.ensure_schema(db)
    store.finalize(db, built_at="2026-01-01T00:00:00+00:00", floor_bits=floor_bits)
    return path, db


def test_guard_raises_on_changed_floor(tmp_path) -> None:
    path, db = _finalized(tmp_path, floor_bits=16)
    with pytest.raises(CorrelateError) as exc:
        _guard_floor_change(db, _cfg(path, floor_bits=32))
    msg = str(exc.value)
    assert "16" in msg and "32" in msg and "--rebuild" in msg


def test_guard_allows_matching_floor(tmp_path) -> None:
    path, db = _finalized(tmp_path, floor_bits=32)
    _guard_floor_change(db, _cfg(path, floor_bits=32))


def test_guard_allows_fresh_file_without_prior_floor(tmp_path) -> None:
    path = str(tmp_path / "correlations.sqlite")
    db = store.connect(path)
    store.ensure_schema(db)
    _guard_floor_change(db, _cfg(path, floor_bits=32))


def test_guard_allows_rebuild_even_on_changed_floor(tmp_path) -> None:
    path, db = _finalized(tmp_path, floor_bits=16)
    _guard_floor_change(db, _cfg(path, floor_bits=32, rebuild=True))


def test_guard_fires_after_crash_resume_at_changed_floor(tmp_path) -> None:
    path = str(tmp_path / "correlations.sqlite")
    db = store.connect(path)
    store.ensure_schema(db)
    store.stamp_floor(db, floor_bits=16, built_at="2026-01-01T00:00:00+00:00")
    with pytest.raises(CorrelateError) as exc:
        _guard_floor_change(db, _cfg(path, floor_bits=32))
    assert "16" in str(exc.value) and "32" in str(exc.value)


def test_run_enforces_guard_before_touching_postgres(tmp_path) -> None:
    path, db = _finalized(tmp_path, floor_bits=16)
    db.close()
    cfg = AnalyzeConfig(
        pg_url="postgresql://unused@127.0.0.1:1/nodb",
        sqlite_path=path,
        jobs=1,
        floor_bits=32,
    )
    with pytest.raises(CorrelateError):
        build.run(cfg)
