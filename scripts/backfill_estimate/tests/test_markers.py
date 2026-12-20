import io
import json

import pytest
from backfill_estimate import cli
from backfill_estimate.model import MEASURED_ON, MEASURED_ON_PARALLEL, TimingError, TimingTable
from conftest import TESTDATA


def _timing(measured_on: str, jobs: int | None) -> dict:
    data = json.loads((TESTDATA / "tiny-timing.json").read_text())
    data["provenance"]["measured_on"] = measured_on
    if jobs is not None:
        data["provenance"]["jobs"] = jobs
    return data


def test_accepts_intrinsic_marker():
    t = TimingTable(_timing(MEASURED_ON, jobs=1))
    assert t.measured_on == MEASURED_ON


def test_accepts_parallel_contended_marker():
    t = TimingTable(_timing(MEASURED_ON_PARALLEL, jobs=160))
    assert t.measured_on == MEASURED_ON_PARALLEL
    assert t.jobs == 160


def test_rejects_unknown_marker():
    with pytest.raises(TimingError, match="measured_on"):
        TimingTable(_timing("garbage-marker", jobs=1))


def _run(tmp_path, timing: dict) -> str:
    tp = tmp_path / "timing.json"
    tp.write_text(json.dumps(timing))
    out = io.StringIO()
    cli.main(
        [
            "--histogram",
            str(TESTDATA / "tiny-histogram.json"),
            "--timing",
            str(tp),
            "--config",
            str(TESTDATA / "tiny-params.json"),
            "--curve",
            "SECP256K1",
            "--normalized",
            "false",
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
        ],
        stream=out,
    )
    return out.getvalue()


def test_report_reframes_for_a_contended_table(tmp_path):
    text = _run(tmp_path, _timing(MEASURED_ON_PARALLEL, jobs=160))
    assert "FLEET CORE-HOURS (intrinsic floor)" not in text
    assert "FLEET CORE-HOURS (contended @ jobs=160)" in text
    assert "contended" in text.lower()


def test_report_keeps_intrinsic_framing_for_a_single_process_table(tmp_path):
    text = _run(tmp_path, _timing(MEASURED_ON, jobs=1))
    assert "FLEET CORE-HOURS (intrinsic floor)" in text
