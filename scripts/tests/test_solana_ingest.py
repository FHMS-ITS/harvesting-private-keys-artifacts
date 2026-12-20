import argparse
import importlib.util
import pathlib
import sys
import types
import urllib.error

import pytest

_MOD_PATH = pathlib.Path(__file__).resolve().parents[1] / "solana-ingest.py"
_spec = importlib.util.spec_from_file_location("solana_ingest", _MOD_PATH)
si = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = si
_spec.loader.exec_module(si)


def test_rate_limit_delay_schedule():
    assert [si.rate_limit_delay(a) for a in range(1, 8)] == [10, 20, 40, 80, 120, 120, 120]


def _raise_http(code):
    def _urlopen(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, code, f"HTTP {code}", {}, None)

    return _urlopen


def test_head_car_surfaces_429(monkeypatch):
    monkeypatch.setattr(si.urllib.request, "urlopen", _raise_http(429))
    assert si.head_car(700) == (429, None)


def test_head_car_surfaces_404(monkeypatch):
    monkeypatch.setattr(si.urllib.request, "urlopen", _raise_http(404))
    assert si.head_car(700) == (404, None)


def test_head_car_other_status_dies(monkeypatch):
    monkeypatch.setattr(si.urllib.request, "urlopen", _raise_http(500))
    with pytest.raises(SystemExit):
        si.head_car(700)


def test_resolve_availability_retries_429_then_succeeds(monkeypatch, capsys):
    statuses = [(429, None), (429, None), (200, 12345)]
    monkeypatch.setattr(si, "head_car", lambda epoch: statuses.pop(0))
    slept = []
    monkeypatch.setattr(si.time, "sleep", slept.append)

    assert si.resolve_availability(700) == 12345
    assert slept == [10, 20]
    out = capsys.readouterr().out
    assert "429" in out and "retrying in 10s" in out


def test_resolve_availability_404_returns_not_archived(monkeypatch):
    monkeypatch.setattr(si, "head_car", lambda epoch: (404, None))
    assert si.resolve_availability(700) is si._NOT_ARCHIVED


def _fake_curl(fail_times, car_size, calls):
    def _run(argv, *, cwd=None, env=None, what, check=True):
        calls.append(argv)
        if len(calls) <= fail_times:
            return 1
        out = pathlib.Path(next(a for a in argv if a.endswith(".car") and not a.startswith("http")))
        out.write_bytes(b"x" * car_size)
        return 0

    return _run


def test_download_car_retries_429_then_succeeds(monkeypatch, capsys, tmp_path):
    car_size = 4096
    calls = []
    monkeypatch.setattr(si, "run_cmd", _fake_curl(2, car_size, calls))
    monkeypatch.setattr(si, "head_car", lambda epoch: (429, None))
    slept = []
    monkeypatch.setattr(si.time, "sleep", slept.append)

    car = si.download_car(700, tmp_path, car_size)
    assert car.exists() and car.stat().st_size == car_size
    assert len(calls) == 3
    assert slept == [10, 20]
    out = capsys.readouterr().out
    assert "429" in out and "retrying in 10s" in out


def test_download_car_non_429_failure_dies(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(si, "run_cmd", _fake_curl(99, 4096, calls))
    monkeypatch.setattr(si, "head_car", lambda epoch: (200, 4096))
    monkeypatch.setattr(si.time, "sleep", lambda _d: None)
    with pytest.raises(SystemExit):
        si.download_car(700, tmp_path, 4096)


def test_download_car_curl_silences_the_meter(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(si, "run_cmd", _fake_curl(0, 4096, calls))
    si.download_car(700, tmp_path, 4096)
    assert calls[0][0] == "curl"
    assert "--no-progress-meter" in calls[0]
    assert "bash" not in calls[0] and "tr" not in calls[0]


def test_download_genesis_curl_silences_the_meter(monkeypatch, tmp_path):
    calls = []

    def _run(argv, *, cwd=None, env=None, what, check=True):
        calls.append(argv)
        return 0

    monkeypatch.setattr(si, "run_cmd", _run)
    si.download_genesis(tmp_path)
    assert calls[0][0] == "curl"
    assert "--no-progress-meter" in calls[0]
    assert "bash" not in calls[0] and "tr" not in calls[0]
    assert si.GENESIS_URL in calls[0]


def test_format_download_progress_mid_download():
    line = si.format_download_progress(
        700, 100 * 2**30, 700 * 2**30, 100.0 * 2**20
    )
    assert "epoch 700:" in line
    assert "100.0 GB / 700.0 GB" in line
    assert "(14.3%)" in line
    assert "100.0 MB/s" in line
    assert "ETA 1h42m" in line


def test_format_download_progress_eta_unknown_before_a_rate():
    line = si.format_download_progress(700, 0, 700 * 2**30, 0.0)
    assert "0.0 GB / 700.0 GB" in line
    assert "(0.0%)" in line
    assert "ETA unknown" in line


def test_format_download_progress_complete():
    line = si.format_download_progress(700, 700 * 2**30, 700 * 2**30, 100.0 * 2**20)
    assert "(100.0%)" in line
    assert "ETA 0s" in line


def test_format_duration_units():
    assert si._format_duration(45) == "45s"
    assert si._format_duration(90) == "1m30s"
    assert si._format_duration(6144) == "1h42m"
    assert si._format_duration(7500) == "2h05m"


def _fake_index(seen, *, fail=False):
    def _run(argv, *, cwd=None, env=None, what, check=True):
        seen["argv"] = argv
        tmp = pathlib.Path(argv[argv.index("--tmp-dir") + 1])
        seen["tmp"] = tmp
        seen["tmp_existed"] = tmp.is_dir()
        (tmp / "keys-0").write_bytes(b"x")
        if fail:
            raise SystemExit(1)
        indexes = pathlib.Path(argv[-1])
        for glob in si.INDEX_GLOBS.values():
            (indexes / glob.replace("*", "epoch-800.")).write_bytes(b"i")
        return 0

    return _run


def test_build_indexes_places_tmp_dir_inside_scratch(monkeypatch, tmp_path):
    epoch_dir = tmp_path / "epoch-800"
    epoch_dir.mkdir()
    car = epoch_dir / "epoch-800.car"
    car.write_bytes(b"x")
    seen = {}
    monkeypatch.setattr(si, "run_cmd", _fake_index(seen))

    indexes = si.build_indexes(800, pathlib.Path("/fake/faithful-cli"), car, epoch_dir)

    assert "--tmp-dir" in seen["argv"]
    tmp_dir = pathlib.Path(seen["argv"][seen["argv"].index("--tmp-dir") + 1])
    assert str(tmp_dir).startswith(str(tmp_path))
    assert seen["tmp_existed"]
    assert not tmp_dir.exists()
    assert indexes == epoch_dir / "indexes"
    assert (indexes / si.INDEX_COMPLETE_MARKER).exists()


def test_build_indexes_reclaims_tmp_dir_on_failure(monkeypatch, tmp_path):
    epoch_dir = tmp_path / "epoch-800"
    epoch_dir.mkdir()
    car = epoch_dir / "epoch-800.car"
    car.write_bytes(b"x")
    seen = {}
    monkeypatch.setattr(si, "run_cmd", _fake_index(seen, fail=True))

    with pytest.raises(SystemExit):
        si.build_indexes(800, pathlib.Path("/fake/faithful-cli"), car, epoch_dir)

    assert not seen["tmp"].exists()


_GB = 2**30


def _mock_free(monkeypatch, gb):
    monkeypatch.setattr(
        si.shutil, "disk_usage", lambda _p: types.SimpleNamespace(free=int(gb * _GB))
    )


def test_check_disk_rejects_when_only_index_scratch_would_not_fit(monkeypatch, tmp_path, capsys):
    _mock_free(monkeypatch, 130)
    with pytest.raises(SystemExit):
        si.check_disk(tmp_path, 100 * _GB, 10)
    assert "index-build scratch" in capsys.readouterr().err


def test_check_disk_passes_with_full_footprint_headroom(monkeypatch, tmp_path):
    _mock_free(monkeypatch, 140)
    si.check_disk(tmp_path, 100 * _GB, 10)


def test_open_schedule_starts_empty(tmp_path):
    conn = si.open_schedule(tmp_path)
    assert si.done_epochs(conn) == []
    assert si.scheduled_epochs(conn) == []


def test_open_schedule_persists_across_reopen(tmp_path):
    conn = si.open_schedule(tmp_path)
    si.schedule_epochs(conn, [800, 900])
    si.mark_done(conn, 800)
    conn.close()
    conn2 = si.open_schedule(tmp_path)
    assert si.done_epochs(conn2) == [800]
    assert si.scheduled_epochs(conn2) == [900]


def test_open_schedule_creates_table_in_empty_file(tmp_path):
    import sqlite3

    tmp_path.mkdir(parents=True, exist_ok=True)
    sqlite3.connect(si.schedule_db_path(tmp_path)).close()
    conn = si.open_schedule(tmp_path)
    si.schedule_epochs(conn, [800])
    assert si.scheduled_epochs(conn) == [800]


def test_schedule_epochs_added_and_idempotent(tmp_path):
    conn = si.open_schedule(tmp_path)
    si.schedule_epochs(conn, [900])
    si.schedule_epochs(conn, [700])
    si.mark_done(conn, 700)
    res = si.schedule_epochs(conn, [900, 1100, 1200])
    assert res["added"] == [1100, 1200]
    assert res["already_scheduled"] == [900]
    assert res["already_done"] == []
    res2 = si.schedule_epochs(conn, [700, 1100])
    assert res2["added"] == []
    assert res2["already_done"] == [700]
    assert res2["already_scheduled"] == [1100]
    assert 700 in si.done_epochs(conn)


def test_mark_done_moves_status(tmp_path):
    conn = si.open_schedule(tmp_path)
    si.schedule_epochs(conn, [800])
    si.mark_done(conn, 800)
    assert 800 in si.done_epochs(conn)
    assert 800 not in si.scheduled_epochs(conn)


def test_next_scheduled_lowest_excluding_dispatched(tmp_path):
    conn = si.open_schedule(tmp_path)
    si.schedule_epochs(conn, [800, 900, 1000])
    assert si.next_scheduled(conn, set()) == 800
    assert si.next_scheduled(conn, {800}) == 900
    assert si.next_scheduled(conn, {800, 900, 1000}) is None
    si.mark_done(conn, 800)
    assert si.next_scheduled(conn, set()) == 900


def test_next_scheduled_picks_up_newly_scheduled(tmp_path):
    conn = si.open_schedule(tmp_path)
    assert si.next_scheduled(conn, set()) is None
    si.schedule_epochs(conn, [1500])
    assert si.next_scheduled(conn, set()) == 1500


def test_schedule_counts(tmp_path):
    conn = si.open_schedule(tmp_path)
    si.schedule_epochs(conn, [800, 900, 1000])
    si.mark_done(conn, 800)
    done, scheduled = si.schedule_counts(conn)
    assert done == 1 and scheduled == 2


def test_parse_epoch_csv_ok():
    assert si.parse_epoch_csv("800,900,1000") == [800, 900, 1000]
    assert si.parse_epoch_csv(" 800 , 900 ") == [800, 900]
    assert si.parse_epoch_csv("800,,900,") == [800, 900]


def test_parse_epoch_csv_rejects_bad():
    for bad in ["", "   ", "800,x", "-5", "abc"]:
        with pytest.raises(SystemExit):
            si.parse_epoch_csv(bad)


def test_metrics_render():
    m = si.Metrics()
    m.set_counts(done=10, scheduled=3)
    m.set_current(800)
    m.inc_completed()
    m.inc_completed()
    out = m.render()
    assert "# TYPE solana_ingest_epochs_done gauge" in out
    assert "solana_ingest_epochs_done 10" in out
    assert "solana_ingest_epochs_scheduled 3" in out
    assert "solana_ingest_current_epoch 800" in out
    assert "# TYPE solana_ingest_epochs_completed_total counter" in out
    assert "solana_ingest_epochs_completed_total 2" in out


def test_metrics_idle_current_epoch_is_negative_one():
    assert "solana_ingest_current_epoch -1" in si.Metrics().render()


def test_do_run_processes_lowest_epoch_marks_done_and_reclaims_disk(monkeypatch, tmp_path):
    si._SHUTDOWN.clear()
    state = tmp_path / "state"
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    conn0 = si.open_schedule(state)
    si.schedule_epochs(conn0, [800, 900])
    conn0.close()
    faithful = tmp_path / "faithful-cli"
    extractor = tmp_path / "solana-extractor"
    faithful.write_text("")
    extractor.write_text("")
    monkeypatch.setattr(si, "faithful_cli_path", lambda _a: faithful)
    monkeypatch.setattr(si, "extractor_path", lambda _a: extractor)

    created = {}

    def fake_prepare(epoch, args, faithful_cli):
        d = scratch / f"epoch-{epoch}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "epoch.car").write_bytes(b"x")
        created[epoch] = d
        return si.Prepared(epoch=epoch, epoch_dir=d, config=d / "cfg.yml")

    served = []

    def fake_serve(prepared, args, faithful_cli, extractor):
        served.append(prepared.epoch)
        si._SHUTDOWN.set()

    monkeypatch.setattr(si, "prepare_epoch", fake_prepare)
    monkeypatch.setattr(si, "serve_and_extract", fake_serve)

    args = argparse.Namespace(
        scratch_dir=str(scratch), state_dir=str(state), metrics_addr="",
        idle_poll_interval=1, faithful_cli=None, extractor=None, tools_dir=".",
    )
    try:
        si.do_run(args)
    finally:
        si._SHUTDOWN.clear()

    assert served == [800]
    conn = si.open_schedule(state)
    assert 800 in si.done_epochs(conn)
    assert not created[800].exists()


def test_run_extractor_scrubs_bn_metrics_addr_from_child(monkeypatch, tmp_path):
    monkeypatch.setenv("BN_METRICS_ADDR", "0.0.0.0:9100")

    captured = {}

    class _FakeProc:
        returncode = 0

        def wait(self):
            return 0

    def _fake_popen(argv, *, env=None, **kwargs):
        captured["argv"] = list(argv)
        captured["env"] = dict(env) if env is not None else None
        return _FakeProc()

    class _FakeWatchdog:
        def __init__(self, *a, **k):
            self.stalled = False

        def start(self):
            pass

        def stop(self):
            pass

    monkeypatch.setattr(si.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(si, "StallWatchdog", _FakeWatchdog)
    monkeypatch.setattr(si, "_register_child", lambda _proc: None)

    args = argparse.Namespace(
        state_dir=str(tmp_path),
        bn_api_url="http://bn-api:50051",
        max_sigs_per_key=1000,
        checkpoint_every=None,
        submit_concurrency=4,
        max_sigs_per_sec=None,
        stall_timeout=300,
    )
    si.run_extractor(800, args, pathlib.Path("/usr/local/bin/solana-extractor"), grpc_port=18900)

    assert "BN_METRICS_ADDR" not in captured["env"]
    assert "--metrics-addr" not in captured["argv"]
