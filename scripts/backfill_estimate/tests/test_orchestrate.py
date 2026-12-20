import io
import stat

from backfill_estimate import cli
from conftest import TESTDATA

FAKE_TOOLS = """#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
ml = json.load(open(a[a.index("--cells") + 1]))
out = a[a.index("--out") + 1]
json.dump({
    "schema": "bn.backfill.timing/v1", "curve": "SECP256K1", "algo": "ECDSA",
    "reduction": "flatter", "reduction_params": {}, "units": "seconds",
    "provenance": {"measured_on": "x", "reps": 1, "jobs": 1, "openblas_threads": None},
    "per_job_overhead": [{"snapshot_size": s, "t_overhead_seconds": 0.01}
                          for s in ml["overhead_sizes"]],
    "cells": [{**c, "t_full_seconds": 1.0} for c in ml["cells"]],
}, open(out, "w"))
"""

FAKE_BN = """#!/usr/bin/env python3
import json, sys
a = sys.argv[1:]
out = a[a.index("--out") + 1]
json.dump({
    "schema": "bn.backfill.histogram/v1", "file": "x", "file_size_bytes": 0,
    "curve": "SECP256K1", "algo": "ECDSA", "normalized": False, "scanned_at": "now",
    "pubkeys": 2, "signatures": 5, "max_signature_count": 3, "elapsed_sec": 0.0,
    "truncated": False, "hist": {"2": 1, "3": 1},
}, open(out, "w"))
sys.stderr.write('msg="backfill progress" percent=100 bytes=1 total=1\\n')
"""


def _exe(path, body):
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _base_argv(tmp_path, tools, *, jobs):
    return [
        "--histogram",
        str(TESTDATA / "tiny-histogram.json"),
        "--config",
        str(TESTDATA / "tiny-params.json"),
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
        "--jobs",
        str(jobs),
        "--reps",
        "1",
        "--tools-bin",
        str(tools),
        "--cache-dir",
        str(tmp_path / "cache"),
        "--no-progress",
    ]


def test_measure_cache_miss_then_hit(tmp_path):
    good = _exe(tmp_path / "tools", FAKE_TOOLS)
    out = io.StringIO()
    assert cli.main(_base_argv(tmp_path, good, jobs=2), stream=out) == 0
    assert "FLEET CORE-HOURS" in out.getvalue()

    bad = _exe(tmp_path / "tools_bad", "#!/usr/bin/env bash\nexit 1\n")
    out2 = io.StringIO()
    assert cli.main(_base_argv(tmp_path, bad, jobs=2), stream=out2) == 0
    assert "FLEET CORE-HOURS" in out2.getvalue()


def test_jobs1_renders_intrinsic_floor(tmp_path):
    good = _exe(tmp_path / "tools", FAKE_TOOLS)
    out = io.StringIO()
    assert cli.main(_base_argv(tmp_path, good, jobs=1), stream=out) == 0
    assert "FLEET CORE-HOURS (intrinsic floor)" in out.getvalue()


def test_jobs_gt1_renders_contended(tmp_path):
    good = _exe(tmp_path / "tools", FAKE_TOOLS)
    out = io.StringIO()
    assert cli.main(_base_argv(tmp_path, good, jobs=4), stream=out) == 0
    assert "contended @ jobs=4" in out.getvalue()


def test_scan_then_measure_with_fake_binaries(tmp_path):
    bn = _exe(tmp_path / "bn", FAKE_BN)
    tools = _exe(tmp_path / "tools", FAKE_TOOLS)
    msg = tmp_path / "in.msgpack"
    msg.write_bytes(b"\x00")
    argv = [
        "--from",
        str(msg),
        "--config",
        str(TESTDATA / "tiny-params.json"),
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
        "--jobs",
        "2",
        "--reps",
        "1",
        "--bn-bin",
        str(bn),
        "--tools-bin",
        str(tools),
        "--cache-dir",
        str(tmp_path / "cache"),
        "--no-progress",
    ]
    out = io.StringIO()
    assert cli.main(argv, stream=out) == 0
    assert "FLEET CORE-HOURS" in out.getvalue()

    bad_bn = _exe(tmp_path / "bn_bad", "#!/usr/bin/env bash\nexit 1\n")
    argv[argv.index(str(bn))] = str(bad_bn)
    out2 = io.StringIO()
    assert cli.main(argv, stream=out2) == 0
