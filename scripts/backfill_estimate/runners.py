from __future__ import annotations

import os
import re
import subprocess  # noqa: S404
from collections import deque
from collections.abc import Callable
from pathlib import Path

_SCAN_PERCENT = re.compile(r"percent=(\d+)")


class RunnerError(Exception):
    pass


def _executable(p: Path) -> bool:
    return p.is_file() and os.access(p, os.X_OK)


def ensure_bin(
    name: str,
    *,
    explicit: str | None = None,
    env_var: str | None = None,
    build_argv: list[str],
    build_cwd: str | Path,
    build_output: str | Path,
    announce: Callable[[str], None] | None = None,
) -> Path:
    flag = f"--{name}-bin"
    if explicit is not None:
        p = Path(explicit)
        if not _executable(p):
            raise RunnerError(f"{flag} {explicit!r} is not an executable file")
        return p
    if env_var and os.environ.get(env_var):
        val = os.environ[env_var]
        p = Path(val)
        if not _executable(p):
            raise RunnerError(f"${env_var}={val!r} is not an executable file")
        return p
    if announce is not None:
        announce(f"Building {name} (incremental)")
    _run(list(build_argv), cwd=build_cwd)
    out = Path(build_output)
    if not _executable(out):
        raise RunnerError(
            f"building {name} exited 0 but {out} is not an executable file "
            f"(build: {' '.join(map(str, build_argv))})"
        )
    return out


def _run(
    argv: list[str],
    on_progress: Callable[[float], None] | None = None,
    *,
    cwd: str | Path | None = None,
) -> None:
    proc = subprocess.Popen(  # noqa: S603
        argv,
        cwd=None if cwd is None else str(cwd),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    tail: deque[str] = deque(maxlen=50)
    for raw in proc.stderr:
        line = raw.decode(errors="replace").rstrip("\n")
        tail.append(line)
        if on_progress is not None:
            m = _SCAN_PERCENT.search(line)
            if m:
                on_progress(float(m.group(1)))
    rc = proc.wait()
    if rc != 0:
        joined = "\n".join(tail)
        raise RunnerError(f"{Path(argv[0]).name} exited with code {rc}:\n{joined}")


def run_scan(
    bn: Path,
    *,
    msgpack: str | Path,
    normalized: bool,
    out: str | Path,
    curve: str | None = None,
    algo: str | None = None,
    on_progress: Callable[[float], None] | None = None,
) -> None:
    argv = [
        str(bn),
        "scan",
        "--from",
        str(msgpack),
        f"--normalized={'true' if normalized else 'false'}",
        "--out",
        str(out),
    ]
    if curve:
        argv += ["--curve", curve]
    if algo:
        argv += ["--algo", algo]
    _run(argv, on_progress)


def run_measure(
    tools: Path,
    *,
    config: str | Path,
    curve: str,
    algo: str,
    reduction: str,
    reduction_params: dict,
    reps: int,
    jobs: int,
    cells: str | Path,
    out: str | Path,
    shards: int | None = None,
) -> None:
    argv = [
        str(tools),
        "measure-backfill-timing",
        "--curve",
        curve,
        "--algo",
        algo,
        "--reduction",
        reduction,
        "--config",
        str(config),
        "--reps",
        str(reps),
        "--jobs",
        str(jobs),
        "--cells",
        str(cells),
        "--out",
        str(out),
    ]
    for key, value in reduction_params.items():
        argv += [f"--{key.replace('_', '-')}", str(value)]
    if shards is not None:
        argv += ["--shards", str(shards)]
    _run(argv)
