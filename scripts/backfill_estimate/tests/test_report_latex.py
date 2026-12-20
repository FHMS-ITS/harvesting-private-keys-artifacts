import io
import json

from backfill_estimate import cli, report
from backfill_estimate.model import MEASURED_ON, MEASURED_ON_PARALLEL
from conftest import TESTDATA


def _run(tmp_path, *, latex: bool, measured_on=MEASURED_ON, jobs=1) -> str:
    data = json.loads((TESTDATA / "tiny-timing.json").read_text())
    data["provenance"]["measured_on"] = measured_on
    data["provenance"]["jobs"] = jobs
    tp = tmp_path / "timing.json"
    tp.write_text(json.dumps(data))
    argv = [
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
    ]
    if latex:
        argv.append("--latex")
    out = io.StringIO()
    cli.main(argv, stream=out)
    return out.getvalue()


def test_tex_escape_covers_the_special_chars():
    assert report.tex_escape("a_b") == "a\\_b"
    assert report.tex_escape("100%") == "100\\%"
    assert report.tex_escape("a & b # c $ d") == "a \\& b \\# c \\$ d"
    assert report.tex_escape("x{y}z") == "x\\{y\\}z"
    assert (
        report.tex_escape(r"a~b^c\d")
        == "a\\textasciitilde{}b\\textasciicircum{}c\\textbackslash{}d"
    )


def test_default_output_is_plain_text(tmp_path):
    text = _run(tmp_path, latex=False)
    assert "=== Backfill core-hour estimate ===" in text
    assert "\\begin{tabular}" not in text


def test_latex_emits_booktabs_tabulars(tmp_path):
    text = _run(tmp_path, latex=True)
    assert "=== Backfill core-hour estimate" not in text
    assert text.count("\\begin{tabular}") == text.count("\\end{tabular}")
    assert text.count("\\begin{tabular}") == 4
    for rule in ("\\toprule", "\\midrule", "\\bottomrule"):
        assert rule in text


def test_latex_escapes_special_chars_in_data(tmp_path):
    text = _run(tmp_path, latex=True)
    assert "result\\_handler" in text
    assert "result_handler" not in text
    assert "msg\\_hash" in text
    assert "msg_hash" not in text
    assert "\\%" in text


def test_latex_carries_the_scalars_and_class_rows(tmp_path):
    text = _run(tmp_path, latex=True)
    assert "total attempts & 40" in text
    assert "signatures & 35" in text
    assert "zero-prefix" in text
    assert "common-prefix" in text


def test_latex_caveats_are_comments(tmp_path):
    text = _run(tmp_path, latex=True)
    for line in text.splitlines():
        if "CAVEAT" in line:
            assert line.lstrip().startswith("%"), f"caveat not a LaTeX comment: {line!r}"
    assert "CAVEAT (contention)" in text
    assert "CAVEAT (scope)" in text


def test_latex_reframes_for_contended_table(tmp_path):
    text = _run(tmp_path, latex=True, measured_on=MEASURED_ON_PARALLEL, jobs=160)
    assert "contended" in text.lower()
    assert "jobs=160" in text
