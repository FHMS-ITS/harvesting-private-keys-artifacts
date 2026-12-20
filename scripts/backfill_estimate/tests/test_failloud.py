import io
import json

import pytest
from backfill_estimate import cli, feasible
from backfill_estimate.model import MissingOverheadError, TimingTable, estimate
from conftest import TESTDATA


def _hist(**overrides) -> dict:
    h = json.loads((TESTDATA / "tiny-histogram.json").read_text())
    h.update(overrides)
    return h


def _run_with_hist(tmp_path, hist: dict, *, source_normalized="false", extra=()) -> str:
    p = tmp_path / "hist.json"
    p.write_text(json.dumps(hist))
    argv = [
        "--histogram",
        str(p),
        "--timing",
        str(TESTDATA / "tiny-timing.json"),
        "--config",
        str(TESTDATA / "tiny-params.json"),
        "--curve",
        "SECP256K1",
        "--normalized",
        source_normalized,
        "--workers",
        "100",
        "--ingest-rate",
        "1000",
        "--relay-rate",
        "1000",
        "--result-rate",
        "1000",
        "--cache-dir",
        str(tmp_path / "cache"),
        "--no-progress",
        *extra,
    ]
    return cli.main(argv, stream=io.StringIO())


def test_rejects_truncated_histogram(tmp_path):
    with pytest.raises(cli.InputError, match="truncated"):
        _run_with_hist(tmp_path, _hist(truncated=True))


def test_rejects_algo_mismatch(tmp_path):
    with pytest.raises(cli.InputError, match="algo"):
        _run_with_hist(tmp_path, _hist(algo="SCHNORR"))


def test_rejects_normalized_mismatch(tmp_path):
    with pytest.raises(cli.InputError, match="normalized"):
        _run_with_hist(tmp_path, _hist(normalized=False), source_normalized="true")


def test_rejects_self_check_failure(tmp_path):
    with pytest.raises(cli.InputError, match="self-check"):
        _run_with_hist(tmp_path, _hist(pubkeys=999))


def test_rejects_step_window_mode_without_stride(tmp_path):
    with pytest.raises(cli.InputError, match="step requires --stride"):
        _run_with_hist(tmp_path, _hist(), extra=["--window-mode", "step"])


def test_rejects_stride_on_non_step_mode(tmp_path):
    with pytest.raises(cli.InputError, match="takes no --stride"):
        _run_with_hist(tmp_path, _hist(), extra=["--window-mode", "tile", "--stride", "3"])


def test_missing_overhead_fails_loud():
    data = json.loads((TESTDATA / "tiny-timing.json").read_text())
    data["per_job_overhead"] = [o for o in data["per_job_overhead"] if o["snapshot_size"] != 3]
    timing = TimingTable(data)
    cfg = feasible.Config.load_bytes((TESTDATA / "tiny-params.json").read_bytes())
    histogram = json.loads((TESTDATA / "tiny-histogram.json").read_text())
    with pytest.raises(MissingOverheadError, match="snapshot size 3"):
        estimate(histogram, cfg, timing, "SECP256K1", "ECDSA", source_normalized=False)
