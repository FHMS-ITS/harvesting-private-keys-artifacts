from __future__ import annotations

import logging
import os
import pathlib

import pytest

from analysis.eval_viewer.__main__ import (
    DEFAULT_CORRELATIONS,
    DEFAULT_FUNDS_DIR,
    DEFAULT_KNOWN_NONCES,
    DEFAULT_REVIEW_DB,
    _resolve_funds_dir,
    _resolve_optional_file,
    _resolve_review_db,
    _resolve_sqlite,
    build_parser,
    main,
)


def test_work_dir_positional_defaults_to_none() -> None:
    args = build_parser().parse_args([])
    assert args.work_dir is None


def test_work_dir_positional_captured() -> None:
    args = build_parser().parse_args(["artifacts_2026-08-18-153428/"])
    assert args.work_dir == "artifacts_2026-08-18-153428/"


def test_explicit_flags_default_to_none() -> None:
    args = build_parser().parse_args([])
    assert args.sqlite is None
    assert args.correlations is None
    assert args.funds_dir is None
    assert args.known_nonces is None
    assert args.review_db is None


def test_resolve_sqlite_uses_module_default(tmp_path) -> None:
    from analysis.eval_viewer.__main__ import DEFAULT_SQLITE_PATH

    if pathlib.Path(DEFAULT_SQLITE_PATH).is_file():
        assert _resolve_sqlite(None, None) == DEFAULT_SQLITE_PATH
    else:
        with pytest.raises(SystemExit, match="--sqlite not found"):
            _resolve_sqlite(None, None)


def test_resolve_sqlite_uses_work_dir(tmp_path) -> None:
    with pytest.raises(SystemExit, match="dashboard.sqlite"):
        _resolve_sqlite(None, str(tmp_path))
    (tmp_path / "dashboard.sqlite").write_bytes(b"")
    assert _resolve_sqlite(None, str(tmp_path)) == str(tmp_path / "dashboard.sqlite")


def test_resolve_sqlite_explicit_wins_over_work_dir(tmp_path) -> None:
    (tmp_path / "dashboard.sqlite").write_bytes(b"")
    explicit = tmp_path / "elsewhere.sqlite"
    explicit.write_bytes(b"")
    assert _resolve_sqlite(str(explicit), str(tmp_path)) == str(explicit)


def test_resolve_sqlite_explicit_missing_fails_loud(tmp_path) -> None:
    with pytest.raises(SystemExit, match="--sqlite not found"):
        _resolve_sqlite(str(tmp_path / "missing.sqlite"), None)


def test_resolve_sqlite_blank_explicit_fails_loud() -> None:
    with pytest.raises(SystemExit, match="blank"):
        _resolve_sqlite("", None)


def test_resolve_optional_explicit_missing_fails_loud(tmp_path) -> None:
    with pytest.raises(SystemExit, match="correlations file not found"):
        _resolve_optional_file(
            str(tmp_path / "missing.sqlite"),
            None,
            "correlations",
            DEFAULT_CORRELATIONS,
            "correlations",
        )


def test_resolve_optional_work_dir_missing_warns_off(tmp_path, caplog) -> None:
    with caplog.at_level(logging.WARNING, logger="analysis.eval_viewer"):
        result = _resolve_optional_file(
            None, str(tmp_path), "correlations", DEFAULT_CORRELATIONS, "correlations"
        )
    assert result is None
    assert any("correlations" in r.message for r in caplog.records)


def test_resolve_optional_work_dir_present(tmp_path) -> None:
    corr = tmp_path / "correlations.sqlite"
    corr.write_bytes(b"")
    assert _resolve_optional_file(
        None, str(tmp_path), "correlations", DEFAULT_CORRELATIONS, "correlations"
    ) == str(corr)


def test_resolve_optional_explicit_wins_over_work_dir(tmp_path) -> None:
    (tmp_path / "correlations.sqlite").write_bytes(b"")
    explicit = tmp_path / "elsewhere.sqlite"
    explicit.write_bytes(b"")
    assert _resolve_optional_file(
        str(explicit), str(tmp_path), "correlations", DEFAULT_CORRELATIONS, "correlations"
    ) == str(explicit)


def test_resolve_optional_known_nonces_not_work_dir_based(tmp_path) -> None:
    (tmp_path / "known-nonces.json").write_bytes(b"")
    with pytest.raises(SystemExit, match="known-nonces file not found"):
        _resolve_optional_file(
            str(tmp_path / "missing.json"),
            str(tmp_path),
            "known-nonces",
            DEFAULT_KNOWN_NONCES,
            "known-nonces",
        )


def test_resolve_funds_dir_uses_work_dir(tmp_path) -> None:
    assert _resolve_funds_dir(None, str(tmp_path)) == os.path.join(str(tmp_path), "funds")


def test_resolve_funds_dir_explicit_wins(tmp_path) -> None:
    assert _resolve_funds_dir("/elsewhere", str(tmp_path)) == "/elsewhere"


def test_resolve_funds_dir_default() -> None:
    assert _resolve_funds_dir(None, None) == DEFAULT_FUNDS_DIR


def test_resolve_funds_dir_blank_explicit_fails_loud() -> None:
    with pytest.raises(SystemExit, match="blank"):
        _resolve_funds_dir("", None)


def test_resolve_review_db_uses_work_dir(tmp_path) -> None:
    assert _resolve_review_db(None, str(tmp_path)) == str(tmp_path / "manual-eval.sqlite")


def test_resolve_review_db_explicit_wins(tmp_path) -> None:
    assert (
        _resolve_review_db("/elsewhere/review.sqlite", str(tmp_path)) == "/elsewhere/review.sqlite"
    )


def test_resolve_review_db_default() -> None:
    assert _resolve_review_db(None, None) == DEFAULT_REVIEW_DB


def test_resolve_review_db_blank_explicit_fails_loud() -> None:
    with pytest.raises(SystemExit, match="blank"):
        _resolve_review_db("", None)


def test_main_work_dir_missing_dashboard_fails_loud(tmp_path) -> None:
    with pytest.raises(SystemExit, match="dashboard.sqlite"):
        main([str(tmp_path)])


def test_main_blank_work_dir_fails_loud() -> None:
    with pytest.raises(SystemExit, match="blank"):
        main([""])


def test_main_explicit_sqlite_missing_fails_loud(tmp_path) -> None:
    (tmp_path / "dashboard.sqlite").write_bytes(b"")
    with pytest.raises(SystemExit, match="--sqlite not found"):
        main([str(tmp_path), "--sqlite", str(tmp_path / "missing.sqlite")])
