from __future__ import annotations

import pytest

from analysis.dashboard.__main__ import build_parser, main


def test_parser_accepts_correlations_flag() -> None:
    args = build_parser().parse_args(["--sqlite", "x.sqlite", "--correlations", "c.sqlite"])
    assert args.correlations == "c.sqlite"
    assert build_parser().parse_args(["--sqlite", "x.sqlite"]).correlations is None


def test_missing_correlations_file_fails_loud(tmp_path) -> None:
    dash = tmp_path / "dash.sqlite"
    dash.write_bytes(b"")
    with pytest.raises(SystemExit, match="correlations file not found"):
        main(["--sqlite", str(dash), "--correlations", str(tmp_path / "missing.sqlite")])
