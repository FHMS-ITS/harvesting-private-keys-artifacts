from __future__ import annotations

from analysis.funds.build import _fmt_duration, _format_build_progress


def test_fmt_duration_seconds_minutes_hours() -> None:
    assert _fmt_duration(9.4) == "9s"
    assert _fmt_duration(192) == "3m12s"
    assert _fmt_duration(3872) == "1h04m"


def test_progress_line_has_counts_pct_elapsed_and_eta() -> None:
    line = _format_build_progress(
        "ethereum", done_total=250, total=1000, processed_this_run=250, elapsed_seconds=100.0
    )
    assert line == "ethereum: 250/1,000 keys (25.0%) · elapsed 1m40s · ETA 5m00s"


def test_eta_is_unknown_before_any_key_is_processed_this_run() -> None:
    line = _format_build_progress(
        "bitcoin", done_total=40, total=100, processed_this_run=0, elapsed_seconds=0.0
    )
    assert "ETA ?" in line
    assert "bitcoin: 40/100 keys (40.0%)" in line
