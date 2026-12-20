from __future__ import annotations

import logging

import pytest

from analysis.figures.__main__ import main
from analysis.figures.tests.test_figures import _db, _scope


def test_main_writes_figures_from_a_sqlite(tmp_path, caplog) -> None:
    db = _db(tmp_path, [_scope(b"\x02" + b"\xa0" * 32, "bitcoin", 800_000, "zero-prefix")])
    db.close()
    out = tmp_path / "figs"
    rc = main(["--sqlite", str(tmp_path / "dash.sqlite"), "--out", str(out), "--formats", "png"])
    assert rc == 0
    assert (out / "keys-by-bias-over-blockheight.png").is_file()


def test_main_blank_sqlite_fails_loud(tmp_path) -> None:
    with pytest.raises(SystemExit, match="--sqlite was given but is blank"):
        main(["--sqlite", "", "--out", str(tmp_path)])


def test_main_reports_per_source_placement(tmp_path, caplog) -> None:
    db = _db(
        tmp_path,
        [
            _scope(b"\x02" + b"\xa0" * 32, "bitcoin", 800_000, "zero-prefix"),
            _scope(b"\x03" + b"\xb0" * 32, "eth-mainnet", None, "reuse"),
        ],
    )
    db.close()
    out = tmp_path / "figs"
    with caplog.at_level(logging.INFO):
        rc = main([
            "--sqlite",
            str(tmp_path / "dash.sqlite"),
            "--out",
            str(out),
            "--formats",
            "png",
        ])
    assert rc == 0
    messages = [r.getMessage() for r in caplog.records]
    assert any("bitcoin: 1/1" in m for m in messages)
    assert any("eth-mainnet: 0/1" in m for m in messages)


def test_main_reports_when_nothing_is_placed(tmp_path, caplog) -> None:
    db = _db(tmp_path, [_scope(b"\x02" + b"\xcc" * 32, "dnssec", None, "reuse")])
    db.close()
    out = tmp_path / "figs"
    with caplog.at_level(logging.WARNING):
        rc = main([
            "--sqlite",
            str(tmp_path / "dash.sqlite"),
            "--out",
            str(out),
            "--formats",
            "png",
        ])
    assert rc == 0
    assert not (out / "keys-by-bias-over-blockheight.png").exists()
    assert any("nothing to plot" in r.message for r in caplog.records)
