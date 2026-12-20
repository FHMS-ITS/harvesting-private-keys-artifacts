#!/usr/bin/env python3
"""Drive the Solana extractor over a sqlite-scheduled set of Old Faithful epochs.

Automates the otherwise-manual per-epoch cycle documented in
docs/extractors/solana.md: download an epoch's CAR from Old Faithful, index
it, serve it locally via `faithful-cli rpc`, run `solana-extractor` bounded to
exactly that epoch, then delete the CAR + indexes and move to the next epoch.

Which epochs get processed is driven by a tiny sqlite schedule (one row per
epoch, `scheduled` or `done`) under `--state-dir`, NOT by CLI flags — so the
same long-lived `run` service can be fed new epochs at any time:

    ./scripts/solana-ingest.py run --scratch-dir /scratch          # process the schedule, then idle
    ./scripts/solana-ingest.py schedule-epochs 800,900,1000        # enqueue epochs
    ./scripts/solana-ingest.py progress                            # done / scheduled report

`run` processes the lowest scheduled epoch first, marks it `done` only once its
extractor exits cleanly, then idle-polls (`--idle-poll-interval`) for more —
staying up so `schedule-epochs` can feed it. The next epoch is downloaded and
indexed IN THE BACKGROUND while the current one is served and extracted, so the
extractor never idles on a multi-hour download/index; peak transient disk holds
TWO epochs' CAR + indexes at once.

Correctness stance (CLAUDE.md): every step fails loud. A non-zero extractor
exit is treated as a parser bug and aborts the whole run rather than skipping
the epoch; insufficient disk aborts rather than silently overfilling the volume.
A 404 (epoch not yet archived) is NOT fatal — a schedule may name a future
epoch — so `run` idles and retries that same epoch later. The other retryable
transient is Old Faithful's HTTP 429 (per-IP rate limit): the availability HEAD
and the CAR download back off exponentially (capped) and retry indefinitely
until it clears, logging each wait — a 429 must never be mistaken for anything
terminal.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

CAR_URL = "https://files.old-faithful.net/{epoch}/epoch-{epoch}.car"
GENESIS_URL = "https://api.mainnet-beta.solana.com/genesis.tar.bz2"
FAITHFUL_REPO = "https://github.com/rpcpool/yellowstone-faithful.git"

CAR_UA = "curl/8.18.0"

SLOTS_PER_EPOCH = 432_000

SOURCE_NAME = "solana"
SOURCE_DESCRIPTION = "Solana (Ed25519)"

EXTRACTOR_PROGRESS_SUBPATH = Path(SOURCE_NAME) / "progress.json"

INDEX_GLOBS = {
    "cid_to_offset_and_size": "*cid-to-offset-and-size.index",
    "slot_to_cid": "*slot-to-cid.index",
    "sig_to_cid": "*sig-to-cid.index",
    "sig_exists": "*sig-exists.index",
    "slot_to_blocktime": "*slot-to-blocktime.index",
}

INDEX_COMPLETE_MARKER = ".index-complete"


def log(msg: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print(f"[solana-ingest {stamp}] {msg}", flush=True)


def die(msg: str) -> "None":
    print(f"[solana-ingest] FATAL: {msg}", file=sys.stderr, flush=True)
    sys.exit(1)


_CHILDREN: list[subprocess.Popen] = []
_CHILDREN_LOCK = threading.Lock()
_SHUTDOWN = threading.Event()


def _register_child(proc: subprocess.Popen) -> None:
    _CHILDREN.append(proc)


def _unregister_child(proc: subprocess.Popen) -> None:
    if proc in _CHILDREN:
        _CHILDREN.remove(proc)


def _kill(proc: subprocess.Popen | None, name: str, grace: float = 10.0) -> None:
    if proc is None or proc.poll() is not None:
        return
    log(f"stopping {name} (pid {proc.pid})")
    proc.terminate()
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        log(f"{name} did not exit in {grace:.0f}s — killing")
        proc.kill()
        proc.wait()


def _teardown_all() -> None:
    with _CHILDREN_LOCK:
        _SHUTDOWN.set()
        children = list(_CHILDREN)
    for proc in children:
        _kill(proc, f"child pid {proc.pid}")
    _CHILDREN.clear()


_TEARDOWN_STARTED = False


def _install_signal_handlers() -> None:
    def handler(signum, _frame):
        global _TEARDOWN_STARTED
        if _TEARDOWN_STARTED:
            log(f"second signal {signum} — force-killing remaining children now")
            for proc in _CHILDREN:
                if proc.poll() is None:
                    proc.kill()
            os._exit(128 + signum)
        _TEARDOWN_STARTED = True
        log(f"received signal {signum} — tearing down (Ctrl+C again to force-kill)")
        _teardown_all()
        sys.exit(128 + signum)

    signal.signal(signal.SIGINT, handler)
    signal.signal(signal.SIGTERM, handler)


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict | None = None,
    what: str,
    check: bool = True,
) -> int:
    log(f"$ {' '.join(argv)}")
    with _CHILDREN_LOCK:
        if _SHUTDOWN.is_set():
            die(f"{what} not started — teardown already in progress")
        proc = subprocess.Popen(argv, cwd=cwd, env=env)
        _register_child(proc)
    try:
        proc.wait()
    finally:
        _unregister_child(proc)
    if check and proc.returncode != 0:
        die(f"{what} failed (exit {proc.returncode})")
    return proc.returncode


SCHEDULE_DB_NAME = "schedule.db"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def schedule_db_path(state_dir: Path) -> Path:
    return state_dir / SCHEDULE_DB_NAME


def open_schedule(state_dir: Path) -> sqlite3.Connection:
    state_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(schedule_db_path(state_dir), timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")
    with conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS epochs ("
            "  epoch INTEGER PRIMARY KEY,"
            "  status TEXT NOT NULL CHECK (status IN ('scheduled','done')),"
            "  scheduled_at TEXT NOT NULL,"
            "  done_at TEXT)"
        )
    return conn


def schedule_epochs(conn: sqlite3.Connection, epochs: list[int]) -> dict:
    added, already_scheduled, already_done = [], [], []
    now = _now_iso()
    with conn:
        for e in epochs:
            row = conn.execute("SELECT status FROM epochs WHERE epoch=?", (e,)).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO epochs (epoch, status, scheduled_at) VALUES (?, 'scheduled', ?)",
                    (e, now),
                )
                added.append(e)
            elif row[0] == "done":
                already_done.append(e)
            else:
                already_scheduled.append(e)
    return {"added": added, "already_scheduled": already_scheduled, "already_done": already_done}


def mark_done(conn: sqlite3.Connection, epoch: int) -> None:
    with conn:
        conn.execute(
            "UPDATE epochs SET status='done', done_at=? WHERE epoch=?", (_now_iso(), epoch)
        )


def next_scheduled(conn: sqlite3.Connection, exclude: set[int]) -> int | None:
    for (e,) in conn.execute("SELECT epoch FROM epochs WHERE status='scheduled' ORDER BY epoch"):
        if e not in exclude:
            return e
    return None


def scheduled_epochs(conn: sqlite3.Connection) -> list[int]:
    return [e for (e,) in conn.execute(
        "SELECT epoch FROM epochs WHERE status='scheduled' ORDER BY epoch")]


def done_epochs(conn: sqlite3.Connection) -> list[int]:
    return [e for (e,) in conn.execute(
        "SELECT epoch FROM epochs WHERE status='done' ORDER BY epoch")]


def schedule_counts(conn: sqlite3.Connection) -> tuple[int, int]:
    done = conn.execute("SELECT COUNT(*) FROM epochs WHERE status='done'").fetchone()[0]
    scheduled = conn.execute("SELECT COUNT(*) FROM epochs WHERE status='scheduled'").fetchone()[0]
    return done, scheduled


def parse_epoch_csv(raw: str) -> list[int]:
    epochs = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            n = int(part)
        except ValueError:
            die(f"schedule-epochs: {part!r} is not an integer")
        if n < 0:
            die(f"schedule-epochs: epoch {n} is negative")
        epochs.append(n)
    if not epochs:
        die("schedule-epochs: no epochs given")
    return sorted(set(epochs))


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._done = 0
        self._scheduled = 0
        self._current = -1
        self._completed = 0

    def set_counts(self, done: int, scheduled: int) -> None:
        with self._lock:
            self._done, self._scheduled = done, scheduled

    def set_current(self, epoch: int) -> None:
        with self._lock:
            self._current = epoch

    def inc_completed(self) -> None:
        with self._lock:
            self._completed += 1

    def render(self) -> str:
        with self._lock:
            done, scheduled, current, completed = (
                self._done, self._scheduled, self._current, self._completed)
        return (
            "# HELP solana_ingest_epochs_done Epochs recorded done in the schedule.\n"
            "# TYPE solana_ingest_epochs_done gauge\n"
            f"solana_ingest_epochs_done {done}\n"
            "# HELP solana_ingest_epochs_scheduled Epochs still scheduled (remaining).\n"
            "# TYPE solana_ingest_epochs_scheduled gauge\n"
            f"solana_ingest_epochs_scheduled {scheduled}\n"
            "# HELP solana_ingest_current_epoch Epoch being processed now (-1 when idle).\n"
            "# TYPE solana_ingest_current_epoch gauge\n"
            f"solana_ingest_current_epoch {current}\n"
            "# HELP solana_ingest_epochs_completed_total Epochs completed since process start.\n"
            "# TYPE solana_ingest_epochs_completed_total counter\n"
            f"solana_ingest_epochs_completed_total {completed}\n"
        )


def start_metrics_server(addr: str, metrics: Metrics) -> None:
    host, sep, port = addr.rpartition(":")
    if not sep or not host or not port:
        die(f"--metrics-addr {addr!r} is not host:port")
    try:
        port_n = int(port)
    except ValueError:
        die(f"--metrics-addr {addr!r}: {port!r} is not a port")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = metrics.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a):
            pass

    server = ThreadingHTTPServer((host, port_n), _Handler)
    threading.Thread(target=server.serve_forever, name="metrics", daemon=True).start()
    log(f"metrics: serving Prometheus /metrics on {addr}")


RATE_LIMIT_BASE_DELAY = 10
RATE_LIMIT_MAX_DELAY = 120


def rate_limit_delay(attempt: int) -> int:
    return min(RATE_LIMIT_BASE_DELAY * 2 ** (attempt - 1), RATE_LIMIT_MAX_DELAY)


def head_car(epoch: int) -> tuple[int, int | None]:
    url = CAR_URL.format(epoch=epoch)
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": CAR_UA})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            length = resp.headers.get("Content-Length")
            return resp.status, (int(length) if length is not None else None)
    except urllib.error.HTTPError as exc:
        if exc.code in (404, 429):
            return exc.code, None
        die(f"epoch {epoch}: HEAD {url} returned HTTP {exc.code} — refusing to treat as end-of-archive")
    except urllib.error.URLError as exc:
        die(f"epoch {epoch}: HEAD {url} failed ({exc.reason}) — refusing to treat as end-of-archive")


def human_gb(n_bytes: int) -> str:
    return f"{n_bytes / 2**30:.1f} GB"


def _format_duration(seconds: float) -> str:
    total = int(seconds)
    hours, rem = divmod(total, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h{minutes:02d}m"
    if minutes:
        return f"{minutes}m{secs:02d}s"
    return f"{secs}s"


def format_download_progress(epoch: int, downloaded: int, total: int, rate_bps: float) -> str:
    pct = (100.0 * downloaded / total) if total else 0.0
    remaining = total - downloaded
    if remaining <= 0:
        eta = "0s"
    elif rate_bps > 0:
        eta = _format_duration(remaining / rate_bps)
    else:
        eta = "unknown"
    return (
        f"epoch {epoch}: {human_gb(downloaded)} / {human_gb(total)} "
        f"({pct:.1f}%) at {rate_bps / 2**20:.1f} MB/s, ETA {eta}"
    )


INDEX_OUTPUT_FRAC = 0.15
INDEX_SCRATCH_FRAC = 0.10


def check_disk(scratch_dir: Path, car_size: int, min_free_gb: int) -> None:
    required = int(car_size * (1 + INDEX_OUTPUT_FRAC + INDEX_SCRATCH_FRAC)) + min_free_gb * 2**30
    free = shutil.disk_usage(scratch_dir).free
    if free < required:
        die(
            f"insufficient disk at {scratch_dir}: need ~{human_gb(required)} "
            f"(CAR {human_gb(car_size)} + output indexes + index-build scratch "
            f"+ {min_free_gb} GB margin), have {human_gb(free)} free. Free space "
            f"or point --scratch-dir at a bigger volume, then re-run (finished "
            f"epochs are skipped)."
        )


DOWNLOAD_PROGRESS_INTERVAL = 30


class DownloadProgress:
    def __init__(self, epoch: int, car: Path, car_size: int, interval: float = DOWNLOAD_PROGRESS_INTERVAL):
        self.epoch = epoch
        self.car = car
        self.car_size = car_size
        self.interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name=f"download-progress-{epoch}", daemon=True
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join()

    def _size(self) -> int:
        try:
            return self.car.stat().st_size
        except FileNotFoundError:
            return 0

    def _run(self) -> None:
        last_size = self._size()
        last_time = time.monotonic()
        while not self._stop.wait(self.interval):
            now = time.monotonic()
            size = self._size()
            elapsed = now - last_time
            rate = (size - last_size) / elapsed if elapsed > 0 else 0.0
            log(format_download_progress(self.epoch, size, self.car_size, rate))
            last_size, last_time = size, now


_CURL_QUIET = ["curl", "--no-progress-meter", "-fL", "--retry", "5", "--retry-delay", "5"]


def download_car(epoch: int, epoch_dir: Path, car_size: int) -> Path:
    car = epoch_dir / f"epoch-{epoch}.car"
    if car.exists() and car.stat().st_size == car_size:
        log(f"epoch {epoch}: CAR already present and complete ({human_gb(car_size)}) — skipping download")
        return car
    log(f"epoch {epoch}: downloading CAR ({human_gb(car_size)})")
    rl_attempt = 0
    while True:
        progress = DownloadProgress(epoch, car, car_size)
        progress.start()
        try:
            rc = run_cmd(
                [*_CURL_QUIET, "--retry-connrefused", "-C", "-", "-o", str(car),
                 CAR_URL.format(epoch=epoch)],
                what=f"epoch {epoch} CAR download",
                check=False,
            )
        finally:
            progress.stop()
        if rc == 0:
            break
        status, _ = head_car(epoch)
        if status != 429:
            die(f"epoch {epoch}: CAR download failed (curl exit {rc}, Old Faithful HTTP {status}) — not a rate limit, aborting")
        rl_attempt += 1
        delay = rate_limit_delay(rl_attempt)
        log(f"epoch {epoch}: Old Faithful returned HTTP 429 (rate limited) during CAR download; retrying in {delay}s")
        time.sleep(delay)
    got = car.stat().st_size
    if got != car_size:
        die(f"epoch {epoch}: CAR size mismatch after download (got {got}, expected {car_size}) — truncated")
    log(f"epoch {epoch}: CAR download complete ({human_gb(got)})")
    return car


def download_genesis(epoch_dir: Path) -> Path:
    genesis = epoch_dir / "genesis.tar.bz2"
    log("epoch 0: fetching genesis.tar.bz2 (required to serve epoch 0)")
    run_cmd(
        [*_CURL_QUIET, "-o", str(genesis), GENESIS_URL],
        what="genesis download",
    )
    return genesis


def index_is_complete(indexes: Path) -> bool:
    if not (indexes / INDEX_COMPLETE_MARKER).exists():
        return False
    return all(len(sorted(indexes.glob(glob))) == 1 for glob in INDEX_GLOBS.values())


def build_indexes(epoch: int, faithful_cli: Path, car: Path, epoch_dir: Path) -> Path:
    indexes = epoch_dir / "indexes"
    if index_is_complete(indexes):
        log(f"epoch {epoch}: complete index set already present — skipping indexing")
        return indexes
    if indexes.exists():
        shutil.rmtree(indexes)
    indexes.mkdir(parents=True)
    tmp_dir = epoch_dir / "index-tmp"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir()
    log(f"epoch {epoch}: indexing CAR")
    try:
        run_cmd(
            [
                str(faithful_cli), "index", "all", "--network", "mainnet",
                "--tmp-dir", str(tmp_dir),
                "--car", str(car), "--epoch", str(epoch), str(indexes),
            ],
            what=f"epoch {epoch} indexing",
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    for glob in INDEX_GLOBS.values():
        resolve_one(indexes, glob, epoch)
    (indexes / INDEX_COMPLETE_MARKER).write_text(
        f"{datetime.now(timezone.utc).isoformat()}\n"
    )
    return indexes


def resolve_one(indexes: Path, glob: str, epoch: int) -> Path:
    matches = sorted(indexes.glob(glob))
    if len(matches) != 1:
        die(f"epoch {epoch}: expected exactly one {glob} in {indexes}, found {len(matches)}")
    return matches[0]


def write_epoch_config(epoch: int, car: Path, indexes: Path, epoch_dir: Path, genesis: Path | None) -> Path:
    idx = {name: resolve_one(indexes, glob, epoch) for name, glob in INDEX_GLOBS.items()}
    lines = [
        f"epoch: {epoch}",
        "version: 1",
        "data:",
        "  car:",
        f'    uri: "{car}"',
        "indexes:",
    ]
    for name in INDEX_GLOBS:
        lines.append(f"  {name}:")
        lines.append(f'    uri: "{idx[name]}"')
    if genesis is not None:
        lines.append("genesis:")
        lines.append(f'  uri: "{genesis}"')
    config = epoch_dir / "epoch-config.yml"
    config.write_text("\n".join(lines) + "\n")
    return config


def start_faithful(faithful_cli: Path, config: Path, epoch_dir: Path, rpc_port: int, grpc_port: int) -> subprocess.Popen:
    log_path = epoch_dir / "faithful-cli.log"
    log_file = open(log_path, "w")  # noqa: SIM115
    proc = subprocess.Popen(
        [
            str(faithful_cli), "rpc",
            "--listen", f"127.0.0.1:{rpc_port}",
            "--grpc-listen", f"127.0.0.1:{grpc_port}",
            str(config),
        ],
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )
    _register_child(proc)
    return proc


def wait_ready(proc: subprocess.Popen, rpc_port: int, grpc_port: int, timeout: int, log_path: Path) -> None:
    deadline = time.monotonic() + timeout
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getVersion"}).encode()
    url = f"http://127.0.0.1:{rpc_port}"
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            die(f"faithful-cli exited during startup (code {proc.returncode}); see {log_path}")
        try:
            req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                if resp.status == 200 and b"result" in resp.read():
                    with socket.socket() as s:
                        s.settimeout(2)
                        s.connect(("127.0.0.1", grpc_port))
                    log("faithful-cli is serving")
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(1)
    die(f"faithful-cli not ready within {timeout}s; see {log_path}")


def read_progress_slot(progress_path: Path) -> int | None:
    try:
        data = json.loads(progress_path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return None
    return data.get("last_extracted_slot")


class StallWatchdog:
    def __init__(self, proc: subprocess.Popen, progress_path: Path, timeout: int):
        self.proc = proc
        self.progress_path = progress_path
        self.timeout = timeout
        self.stalled = False
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join()

    def _run(self) -> None:
        last_slot = None
        last_advance = time.monotonic()
        while not self._stop.wait(30):
            slot = read_progress_slot(self.progress_path)
            if slot is not None and slot != last_slot:
                last_slot = slot
                last_advance = time.monotonic()
                continue
            if time.monotonic() - last_advance > self.timeout:
                self.stalled = True
                log(f"extractor made no progress for {self.timeout}s (watermark stuck at {last_slot}) — killing")
                _kill(self.proc, "extractor")
                return


def run_extractor(epoch: int, args: argparse.Namespace, extractor: Path, grpc_port: int) -> None:
    epoch_state = Path(args.state_dir).resolve() / f"epoch-{epoch}"
    progress_path = epoch_state / EXTRACTOR_PROGRESS_SUBPATH
    argv = [
        str(extractor),
        "--old-faithful-url", f"http://127.0.0.1:{grpc_port}",
        "--bn-api-url", args.bn_api_url,
        "--state-dir", str(epoch_state),
        "--min-epoch", str(epoch),
        "--max-epoch", str(epoch),
    ]
    if args.max_sigs_per_key is not None:
        argv += ["--max-sigs-per-key", str(args.max_sigs_per_key)]
    if args.checkpoint_every is not None:
        argv += ["--checkpoint-every", str(args.checkpoint_every)]
    if args.submit_concurrency is not None:
        argv += ["--submit-concurrency", str(args.submit_concurrency)]
    if args.max_sigs_per_sec is not None:
        argv += ["--max-sigs-per-sec", str(args.max_sigs_per_sec)]

    env = dict(os.environ)
    env.setdefault("RUST_LOG", "info")
    env.pop("BN_METRICS_ADDR", None)

    log(f"epoch {epoch}: running extractor")
    log(f"$ {' '.join(argv)}")
    proc = subprocess.Popen(argv, env=env)
    _register_child(proc)
    watchdog = StallWatchdog(proc, progress_path, args.stall_timeout)
    watchdog.start()
    proc.wait()
    watchdog.stop()

    if watchdog.stalled:
        die(f"epoch {epoch}: extractor stalled (no progress for {args.stall_timeout}s)")
    if proc.returncode != 0:
        die(
            f"epoch {epoch}: extractor exited {proc.returncode} — a VerifyMismatch here means a "
            f"parser bug, not bad data (docs/extractors/solana.md); aborting rather than skipping."
        )


_NOT_ARCHIVED = object()


@dataclass
class Prepared:
    epoch: int
    epoch_dir: Path
    config: Path


def resolve_availability(epoch: int):
    rl_attempt = 0
    while not _SHUTDOWN.is_set():
        status, car_size = head_car(epoch)
        if status == 200:
            return car_size
        if status == 429:
            rl_attempt += 1
            delay = rate_limit_delay(rl_attempt)
            log(f"epoch {epoch}: Old Faithful returned HTTP 429 (rate limited); retrying in {delay}s")
            time.sleep(delay)
            continue
        return _NOT_ARCHIVED
    return _NOT_ARCHIVED


def prepare_epoch(epoch: int, args: argparse.Namespace, faithful_cli: Path):
    car_size = resolve_availability(epoch)
    if car_size is _NOT_ARCHIVED:
        return _NOT_ARCHIVED
    scratch = Path(args.scratch_dir).resolve()
    epoch_dir = scratch / f"epoch-{epoch}"
    epoch_dir.mkdir(parents=True, exist_ok=True)

    check_disk(scratch, car_size, args.min_free_gb)
    car = download_car(epoch, epoch_dir, car_size)
    genesis = download_genesis(epoch_dir) if epoch == 0 else None
    indexes = build_indexes(epoch, faithful_cli, car, epoch_dir)
    config = write_epoch_config(epoch, car, indexes, epoch_dir, genesis)
    log(f"epoch {epoch}: prepared and on deck")
    return Prepared(epoch=epoch, epoch_dir=epoch_dir, config=config)


def serve_and_extract(
    prepared: Prepared, args: argparse.Namespace, faithful_cli: Path, extractor: Path
) -> None:
    faithful = None
    try:
        faithful = start_faithful(faithful_cli, prepared.config, prepared.epoch_dir, args.rpc_port, args.grpc_port)
        wait_ready(faithful, args.rpc_port, args.grpc_port, args.serve_ready_timeout, prepared.epoch_dir / "faithful-cli.log")
        run_extractor(prepared.epoch, args, extractor, args.grpc_port)
    finally:
        _kill(faithful, "faithful-cli")
        if faithful in _CHILDREN:
            _CHILDREN.remove(faithful)


def finalize_epoch(prepared: Prepared) -> None:
    log(f"epoch {prepared.epoch}: done — reclaiming disk")
    shutil.rmtree(prepared.epoch_dir)


class _Prefetch:
    def __init__(self, epoch: int, args: argparse.Namespace, faithful_cli: Path):
        self.epoch = epoch
        self._value = None
        self._exc: BaseException | None = None
        self._thread = threading.Thread(
            target=self._run,
            args=(epoch, args, faithful_cli),
            name=f"prefetch-epoch-{epoch}",
            daemon=True,
        )
        self._thread.start()

    def _run(self, epoch: int, args: argparse.Namespace, faithful_cli: Path) -> None:
        try:
            self._value = prepare_epoch(epoch, args, faithful_cli)
        except BaseException as exc:  # noqa: BLE001
            self._exc = exc

    def result(self):
        self._thread.join()
        if self._exc is not None:
            raise self._exc
        return self._value


def faithful_cli_path(args: argparse.Namespace) -> Path:
    if args.faithful_cli:
        return Path(args.faithful_cli).resolve()
    return Path(args.tools_dir).resolve() / "yellowstone-faithful" / "bin" / "faithful-cli"


def extractor_path(args: argparse.Namespace) -> Path:
    if args.extractor:
        return Path(args.extractor).resolve()
    return REPO_ROOT / "extractors" / "solana" / "target" / "release" / "solana-extractor"


def do_setup(args: argparse.Namespace) -> None:
    tools_dir = Path(args.tools_dir).resolve()
    clone_dir = tools_dir / "yellowstone-faithful"
    faithful_cli = clone_dir / "bin" / "faithful-cli"

    if faithful_cli.exists() and not args.force:
        log(f"faithful-cli already built at {faithful_cli} — skipping (use --force to rebuild)")
    else:
        if shutil.which("go") is None:
            die("`go` is not on PATH — the Go toolchain is required to build faithful-cli (see go.dev/dl)")
        tools_dir.mkdir(parents=True, exist_ok=True)
        if not clone_dir.exists():
            run_cmd(["git", "clone", "--depth", "1", FAITHFUL_REPO, str(clone_dir)], what="clone yellowstone-faithful")
        sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=clone_dir, capture_output=True, text=True
        ).stdout.strip()
        log(f"building faithful-cli from yellowstone-faithful @ {sha}")
        run_cmd(["make", "compile"], cwd=clone_dir, what="make compile (faithful-cli)")
        if not faithful_cli.exists():
            die(f"faithful-cli build reported success but {faithful_cli} is missing")

    log("building solana-extractor (release)")
    run_cmd(
        [
            "cargo", "build", "--release",
            "--manifest-path", str(REPO_ROOT / "extractors" / "solana" / "Cargo.toml"),
        ],
        what="cargo build --release (solana-extractor)",
    )

    log("registering the solana source (needs the controller stack up)")
    run_cmd(
        [
            "docker", "compose", "--profile", "controller", "run", "--rm", "bn-migrate",
            "register-source", "--name", SOURCE_NAME, "--no-normalized",
            "--description", SOURCE_DESCRIPTION,
        ],
        cwd=REPO_ROOT,
        what="register-source (is the controller stack up?)",
    )
    log("setup complete")


def do_run(args: argparse.Namespace) -> None:
    faithful_cli = faithful_cli_path(args)
    extractor = extractor_path(args)
    if not faithful_cli.exists():
        die(f"faithful-cli not found at {faithful_cli} — run `{sys.argv[0]} setup` first")
    if not extractor.exists():
        die(f"solana-extractor not found at {extractor} — run `{sys.argv[0]} setup` first")

    scratch = Path(args.scratch_dir).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    conn = open_schedule(Path(args.state_dir).resolve())

    metrics = Metrics()
    if args.metrics_addr:
        start_metrics_server(args.metrics_addr, metrics)

    def refresh_counts() -> None:
        done, scheduled = schedule_counts(conn)
        metrics.set_counts(done, scheduled)

    refresh_counts()
    processed = 0
    dispatched: set[int] = set()
    inflight: _Prefetch | None = None

    while not _SHUTDOWN.is_set():
        if inflight is None:
            nxt = next_scheduled(conn, dispatched)
            if nxt is None:
                metrics.set_current(-1)
                if _SHUTDOWN.wait(args.idle_poll_interval):
                    break
                refresh_counts()
                continue
            dispatched.add(nxt)
            inflight = _Prefetch(nxt, args, faithful_cli)

        prepared = inflight.result()
        epoch = inflight.epoch
        inflight = None

        if prepared is _NOT_ARCHIVED:
            dispatched.discard(epoch)
            metrics.set_current(-1)
            log(f"epoch {epoch}: not yet archived by Old Faithful — retrying in "
                f"{args.idle_poll_interval}s")
            if _SHUTDOWN.wait(args.idle_poll_interval):
                break
            continue

        metrics.set_current(epoch)
        nxt = next_scheduled(conn, dispatched)
        if nxt is not None:
            dispatched.add(nxt)
            inflight = _Prefetch(nxt, args, faithful_cli)

        serve_and_extract(prepared, args, faithful_cli, extractor)
        mark_done(conn, epoch)
        finalize_epoch(prepared)
        dispatched.discard(epoch)
        processed += 1
        metrics.inc_completed()
        refresh_counts()

    _summary(processed)


def _summary(processed: int) -> None:
    log(f"run stopping: {processed} epoch(s) ingested this session")


def _fmt_epochs(epochs: list[int]) -> str:
    return ", ".join(str(e) for e in epochs) if epochs else "(none)"


def do_schedule_epochs(args: argparse.Namespace) -> None:
    conn = open_schedule(Path(args.state_dir).resolve())
    res = schedule_epochs(conn, parse_epoch_csv(args.epochs))
    log(f"scheduled: {_fmt_epochs(res['added'])}")
    if res["already_scheduled"]:
        log(f"already scheduled (unchanged): {_fmt_epochs(res['already_scheduled'])}")
    if res["already_done"]:
        log(f"already done (not re-scheduled): {_fmt_epochs(res['already_done'])}")


def do_progress(args: argparse.Namespace) -> None:
    conn = open_schedule(Path(args.state_dir).resolve())
    done = done_epochs(conn)
    scheduled = scheduled_epochs(conn)
    log(f"done ({len(done)}): {_fmt_epochs(done)}")
    log(f"scheduled ({len(scheduled)}): {_fmt_epochs(scheduled)}")


def _add_state_dir(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--state-dir",
        default=os.environ.get("BN_EXTRACTOR_STATE_DIR", "./solana-extractor-state"),
        help="persistent schedule.db + per-epoch progress.json "
        "(default $BN_EXTRACTOR_STATE_DIR or ./solana-extractor-state)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Drive the Solana extractor over sqlite-scheduled Old Faithful epochs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="one-time: build faithful-cli + extractor, register the source")
    p_setup.add_argument("--tools-dir", default="./solana-tools", help="where faithful-cli is cloned/built (default ./solana-tools)")
    p_setup.add_argument("--force", action="store_true", help="rebuild faithful-cli even if already present")
    p_setup.set_defaults(func=do_setup)

    p_run = sub.add_parser("run", help="process scheduled epochs (download → index → serve → extract), then idle for more")
    loc = p_run.add_argument_group("locations")
    loc.add_argument("--scratch-dir", required=True, help="disposable big-disk volume for per-epoch CAR + indexes (required)")
    _add_state_dir(loc)
    loc.add_argument("--tools-dir", default="./solana-tools", help="where to find faithful-cli (default ./solana-tools)")
    loc.add_argument("--faithful-cli", help="explicit path to the faithful-cli binary (overrides --tools-dir)")
    loc.add_argument("--extractor", help="explicit path to the solana-extractor binary (overrides the release default)")

    net = p_run.add_argument_group("endpoints & ports")
    net.add_argument("--bn-api-url", default=os.environ.get("BN_API_URL", "http://127.0.0.1:50051"), help="bn api gRPC endpoint (default $BN_API_URL or http://127.0.0.1:50051)")
    net.add_argument("--metrics-addr", default=os.environ.get("BN_METRICS_ADDR", "0.0.0.0:9100"), help="host:port for the driver's Prometheus /metrics (default $BN_METRICS_ADDR or 0.0.0.0:9100; empty disables)")
    net.add_argument("--rpc-port", type=int, default=18899, help="faithful-cli JSON-RPC port on 127.0.0.1 (default 18899)")
    net.add_argument("--grpc-port", type=int, default=18900, help="faithful-cli gRPC port on 127.0.0.1 (default 18900)")

    tun = p_run.add_argument_group("tuning")
    tun.add_argument("--idle-poll-interval", type=int, default=60, help="seconds to wait for newly-scheduled (or not-yet-archived) epochs when the queue is empty (default 60)")
    tun.add_argument("--min-free-gb", type=int, default=10, help="absolute free-space margin beyond CAR + indexes + index-build scratch (default 10)")
    tun.add_argument("--serve-ready-timeout", type=int, default=600, help="seconds to wait for faithful-cli to start serving (default 600)")
    tun.add_argument("--stall-timeout", type=int, default=3600, help="kill the extractor after this many seconds of no watermark progress (default 3600)")
    tun.add_argument("--max-sigs-per-key", type=int, help="passthrough: per-process per-pubkey emission cap")
    tun.add_argument("--checkpoint-every", type=int, help="passthrough: slots between progress.json flushes")
    tun.add_argument("--submit-concurrency", type=int, help="passthrough: slots submitted to bn api concurrently (extractor default 16; 1 = serial)")
    tun.add_argument("--max-sigs-per-sec", type=float, help="passthrough: cap submitted signatures per second so a big backfill can't flood ingest (omit for uncapped)")
    p_run.set_defaults(func=do_run)

    p_sched = sub.add_parser("schedule-epochs", help="enqueue epochs for `run` to fetch, e.g. schedule-epochs 800,900,1000")
    p_sched.add_argument("epochs", help="comma-separated epoch list, e.g. 800,900,1000")
    _add_state_dir(p_sched)
    p_sched.set_defaults(func=do_schedule_epochs)

    p_prog = sub.add_parser("progress", help="show the schedule: which epochs are done and which are still scheduled")
    _add_state_dir(p_prog)
    p_prog.set_defaults(func=do_progress)

    return parser


def main() -> None:
    _install_signal_handlers()
    args = build_parser().parse_args()
    try:
        args.func(args)
    finally:
        _teardown_all()


if __name__ == "__main__":
    main()
