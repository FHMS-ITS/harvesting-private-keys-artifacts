import io

import pytest
from backfill_estimate import cli
from backfill_estimate.report import CAVEAT_CONTENTION, CAVEAT_POOLED
from conftest import TESTDATA


def _argv(cache_dir):
    return [
        "--histogram",
        str(TESTDATA / "tiny-histogram.json"),
        "--timing",
        str(TESTDATA / "tiny-timing.json"),
        "--config",
        str(TESTDATA / "tiny-params.json"),
        "--curve",
        "SECP256K1",
        "--normalized",
        "false",
        "--workers",
        "100",
        "--ingest-rate",
        "50000",
        "--relay-rate",
        "8000",
        "--result-rate",
        "4000",
        "--cache-dir",
        str(cache_dir),
        "--no-progress",
    ]


def test_cli_renders_report_with_caveats(tmp_path):
    out = io.StringIO()
    rc = cli.main(_argv(tmp_path), stream=out)
    assert rc == 0
    text = out.getvalue()
    assert "FLEET CORE-HOURS (intrinsic floor)" in text
    assert "controller plane" in text
    assert "binding constraint" in text
    assert CAVEAT_CONTENTION in text
    assert CAVEAT_POOLED in text


def test_cli_slide_window_mode_multiplies_and_caveats(tmp_path):
    argv = [*_argv(tmp_path), "--window-mode", "slide"]
    out = io.StringIO()
    rc = cli.main(argv, stream=out)
    assert rc == 0
    text = out.getvalue()
    assert "window mode:       slide" in text
    assert "total attempts:    50" in text
    assert "CAVEAT (windowing)" in text
    default_out = io.StringIO()
    cli.main(_argv(tmp_path), stream=default_out)
    assert "CAVEAT (windowing)" not in default_out.getvalue()


def test_cli_rejects_curve_mismatch(tmp_path):
    argv = _argv(tmp_path)
    argv[argv.index("SECP256K1")] = "SECP256R1"
    with pytest.raises(cli.InputError):
        cli.main(argv, stream=io.StringIO())


def _drop_rate(argv, flag):
    i = argv.index(flag)
    del argv[i : i + 2]


def test_cli_partial_rates_fails_loud(tmp_path):
    argv = _argv(tmp_path)
    _drop_rate(argv, "--result-rate")
    with pytest.raises(cli.InputError):
        cli.main(argv, stream=io.StringIO())


def test_cli_omitting_all_rates_skips_controller(tmp_path):
    argv = _argv(tmp_path)
    for flag in ("--ingest-rate", "--relay-rate", "--result-rate"):
        _drop_rate(argv, flag)
    out = io.StringIO()
    rc = cli.main(argv, stream=out)
    assert rc == 0
    text = out.getvalue()
    assert "FLEET CORE-HOURS (intrinsic floor)" in text
    assert "controller plane: not checked" in text
    assert "binding constraint" not in text
