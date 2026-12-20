import os
import stat

import pytest
from backfill_estimate.runners import RunnerError, ensure_bin, run_measure, run_scan


def _fake(path, body: str):
    path.write_text("#!/usr/bin/env bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def _never_build(tmp_path):
    return [str(_fake(tmp_path / "never", 'echo "build should not run" >&2\nexit 99\n'))]


def test_ensure_explicit_honored_without_building(tmp_path):
    explicit = _fake(tmp_path / "explicit", "exit 0")
    out = tmp_path / "should-not-exist"
    got = ensure_bin(
        "tools",
        explicit=str(explicit),
        build_argv=_never_build(tmp_path),
        build_cwd=tmp_path,
        build_output=out,
    )
    assert got == explicit
    assert not out.exists()


def test_ensure_env_honored_without_building(tmp_path, monkeypatch):
    env = _fake(tmp_path / "env", "exit 0")
    monkeypatch.setenv("BN_TOOLS_BIN", str(env))
    out = tmp_path / "should-not-exist"
    got = ensure_bin(
        "tools",
        env_var="BN_TOOLS_BIN",
        build_argv=_never_build(tmp_path),
        build_cwd=tmp_path,
        build_output=out,
    )
    assert got == env
    assert not out.exists()


def test_ensure_explicit_missing_fails_loud(tmp_path):
    with pytest.raises(RunnerError, match="not an executable file"):
        ensure_bin(
            "tools",
            explicit=str(tmp_path / "nope"),
            build_argv=_never_build(tmp_path),
            build_cwd=tmp_path,
            build_output=tmp_path / "o",
        )


def test_ensure_autobuilds_and_returns_output(tmp_path):
    out = tmp_path / "bn"
    builder = _fake(
        tmp_path / "builder",
        f'printf "#!/usr/bin/env bash\\nexit 0\\n" > "{out}"\nchmod +x "{out}"\n',
    )
    announced: list[str] = []
    got = ensure_bin(
        "bn",
        build_argv=[str(builder)],
        build_cwd=tmp_path,
        build_output=out,
        announce=announced.append,
    )
    assert got == out
    assert os.access(out, os.X_OK)
    assert any("bn" in m for m in announced)


def test_ensure_autobuild_failure_fails_loud(tmp_path):
    builder = _fake(tmp_path / "builder", 'echo "compile error: boom" >&2\nexit 2\n')
    with pytest.raises(RunnerError, match="compile error: boom"):
        ensure_bin(
            "bn",
            build_argv=[str(builder)],
            build_cwd=tmp_path,
            build_output=tmp_path / "bn",
        )


def test_ensure_autobuild_no_artifact_fails_loud(tmp_path):
    builder = _fake(tmp_path / "builder", "exit 0")
    with pytest.raises(RunnerError, match="not an executable file"):
        ensure_bin(
            "bn",
            build_argv=[str(builder)],
            build_cwd=tmp_path,
            build_output=tmp_path / "bn",
        )


def test_run_scan_parses_progress_and_writes_out(tmp_path):
    bn = _fake(
        tmp_path / "bn",
        'out=""; all=("$@"); for ((i=0;i<${#all[@]};i++)); do '
        '[[ "${all[i]}" == "--out" ]] && out="${all[i+1]}"; done\n'
        "echo 'level=INFO msg=\"backfill progress\" percent=42 bytes=1 total=2' >&2\n"
        'echo \'{"schema":"x"}\' > "$out"\n',
    )
    out = tmp_path / "h.json"
    seen: list[float] = []
    run_scan(bn, msgpack="f.msgpack", normalized=True, out=out, on_progress=seen.append)
    assert seen == [42.0]
    assert out.read_text().startswith('{"schema"')


def test_run_scan_nonzero_raises_with_stderr(tmp_path):
    bn = _fake(tmp_path / "bn", 'echo "boom: bad curve" >&2\nexit 3\n')
    with pytest.raises(RunnerError, match="boom: bad curve"):
        run_scan(bn, msgpack="f.msgpack", normalized=False, out=tmp_path / "h.json")


def test_run_measure_argv_shape_and_writes(tmp_path):
    tools = _fake(
        tmp_path / "tools",
        'out=""; all=("$@"); for ((i=0;i<${#all[@]};i++)); do '
        '[[ "${all[i]}" == "--out" ]] && out="${all[i+1]}"; done\n'
        'printf "%s\\n" "${all[@]}" > "$out"\n',
    )
    out = tmp_path / "timing.json"
    run_measure(
        tools,
        config="params.json",
        curve="SECP256K1",
        algo="ECDSA",
        reduction="bkz",
        reduction_params={"block_size": 20},
        reps=5,
        jobs=160,
        cells=tmp_path / "miss.json",
        out=out,
        shards=1024,
    )
    argv = out.read_text().splitlines()
    assert "measure-backfill-timing" in argv
    assert "--cells" in argv and "--jobs" in argv and "160" in argv
    assert "--block-size" in argv and "20" in argv
    assert "--shards" in argv and "1024" in argv


def test_run_measure_nonzero_raises(tmp_path):
    tools = _fake(tmp_path / "tools", 'echo "unknown cell" >&2\nexit 1\n')
    with pytest.raises(RunnerError, match="unknown cell"):
        run_measure(
            tools,
            config="p.json",
            curve="SECP256K1",
            algo="ECDSA",
            reduction="bkz",
            reduction_params={"block_size": 20},
            reps=5,
            jobs=1,
            cells=tmp_path / "miss.json",
            out=tmp_path / "t.json",
        )
