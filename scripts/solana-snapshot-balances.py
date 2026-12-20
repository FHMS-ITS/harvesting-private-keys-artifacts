#!/usr/bin/env python3
"""Select or build the Solana current-balance funds-report artifact for a given slot.

The Solana funds report (``analysis.funds``) has two modes: an archive-RPC fold
over a full validator we do not run, and a CURRENT-balance-only mode that reads a local
``solana-balances-<slot>.sqlite`` artifact. This script produces/selects that artifact.

Artifacts are slot-suffixed (``solana-balances-<slot>.sqlite``) so several slots can coexist
in the work-dir; the stable ``solana-balances.sqlite`` symlink is repointed at whichever slot
this run selects — the single path the funds report reads. Three modes:

  * ``--slot N`` — pin: use the local ``solana-balances-<N>.sqlite`` and never download (fail
    loud if absent; the public entrypoints cannot serve an arbitrary historical slot).
  * ``--no-download`` — use the newest LOCAL artifact (for a dated run), fail loud if none.
  * default — resolve the newest full snapshot the entrypoints serve and (re)build only when
    its slot exceeds the newest local artifact; otherwise reuse the newest local.

A build: ensure the pinned agave-ledger-tool (download + SHA256-verify), download the snapshot
(rotating entrypoints, size-verified), derive the recovered-key address population from bn
Postgres, dump those accounts via batched indexed ``--account`` reads, read the Clock sysvar's
unix timestamp from the unpacked append-vec (the authoritative as-of), and write the artifact
(exact lamports, fail-loud).

Heavy deps (psycopg, analysis.funds) are imported lazily inside the functions that use them so
the pure parsing logic imports — and unit-tests — under the standard library alone
(``pixi run scripts-test`` runs in the default env). At runtime the script runs under the
``analysis-writeback`` pixi env, which carries those deps.
"""

from __future__ import annotations

import argparse
import datetime
import glob
import hashlib
import mmap
import os
import re
import resource
import sqlite3
import struct
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from decimal import Decimal
from pathlib import Path

LAMPORTS_PER_SOL = Decimal(10) ** 9
F64_EXACT_LAMPORTS = 2**52


_SNAPSHOT_RE = re.compile(r"^snapshot-(\d+)-([1-9A-HJ-NP-Za-km-z]+)\.tar\.zst$")


def parse_snapshot_filename(fname: str) -> tuple[int, str]:
    m = _SNAPSHOT_RE.match(fname)
    if m is None:
        raise ValueError(f"not a full-snapshot archive name: {fname!r}")
    return int(m.group(1)), m.group(2)


def lamports_from_sol(sol_str: str, pubkey: str) -> int:
    lamports = Decimal(sol_str) * LAMPORTS_PER_SOL
    if lamports != lamports.to_integral_value():
        raise ValueError(
            f"non-integral lamports for {pubkey}: {sol_str!r} SOL -> {lamports} "
            "(printed SOL lost sub-lamport precision; refusing to guess)"
        )
    val = int(lamports)
    if val >= F64_EXACT_LAMPORTS:
        raise ValueError(
            f"balance for {pubkey} is {val} lamports (>= 2**52); the printed SOL float is "
            "not integer-exact this large — refusing to record a possibly-truncated value"
        )
    return val


_PK = "Public Key: "
_BAL = "Balance: "
_OWN = "Owner: "
_SOL_SUFFIX = " SOL"


def parse_and_filter(lines, wanted: set[str]) -> dict[str, tuple[int, str]]:
    out: dict[str, tuple[int, str]] = {}
    cur_pk: str | None = None
    cur_bal: int | None = None
    for line in lines:
        if line.startswith(_PK):
            pk = line[len(_PK) :].rstrip("\n")
            cur_pk = pk if pk in wanted else None
            cur_bal = None
        elif cur_pk is not None:
            if line.startswith(_BAL):
                sol = line[len(_BAL) :].rstrip("\n")
                if not sol.endswith(_SOL_SUFFIX):
                    raise ValueError(f"unexpected Balance line for {cur_pk}: {line!r}")
                cur_bal = lamports_from_sol(sol[: -len(_SOL_SUFFIX)], cur_pk)
            elif line.startswith(_OWN):
                if cur_bal is None:
                    raise ValueError(f"Owner before Balance for {cur_pk}: {line!r}")
                owner = line[len(_OWN) :].rstrip("\n")
                if cur_pk in out:
                    raise ValueError(
                        f"duplicate account block for {cur_pk} in dump "
                        "(latest-version resolution failed upstream)"
                    )
                out[cur_pk] = (cur_bal, owner)
                cur_pk = None
                cur_bal = None
    if cur_pk is not None:
        raise ValueError(
            f"dump ended mid-block for wanted account {cur_pk} "
            f"(Balance {'seen' if cur_bal is not None else 'missing'}, Owner missing) — "
            "truncated accounts dump; refusing to read it as an absent account"
        )
    return out


_CLOCK_PUBKEY_BYTES = bytes.fromhex(
    "06a7d51718c774c928566398691d5eb68b5eb8a39b4b6d5c73555b2100000000"
)
_SYSVAR_OWNER_BYTES = bytes.fromhex(
    "06a7d5171875f729c73d93408f216120067ed88c76e08c287fc1946000000000"
)
_CLOCK_EXPECT_LAMPORTS = 1_169_280
_CLOCK_EXPECT_DATA_LEN = 40


def decode_clock_unix_ts(buf, pk_pos: int, slot: int) -> int | None:
    sm_start = pk_pos - 16
    if sm_start < 0 or sm_start + 104 > len(buf):
        return None
    data_len = struct.unpack_from("<Q", buf, sm_start + 8)[0]
    if data_len != _CLOCK_EXPECT_DATA_LEN:
        return None
    lamports = struct.unpack_from("<Q", buf, sm_start + 48)[0]
    owner = bytes(buf[sm_start + 64 : sm_start + 96])
    if lamports != _CLOCK_EXPECT_LAMPORTS or owner != _SYSVAR_OWNER_BYTES:
        return None
    for data_start in (sm_start + 104, sm_start + 136):
        if data_start + _CLOCK_EXPECT_DATA_LEN > len(buf):
            continue
        if struct.unpack_from("<Q", buf, data_start)[0] != slot:
            continue
        return struct.unpack_from("<q", buf, data_start + 32)[0]
    return None


def needs_refresh(newest_slot: int, existing_slot: int | None) -> bool:
    return existing_slot is None or newest_slot > existing_slot


_ARTIFACT_RE = re.compile(r"^solana-balances-(\d+)\.sqlite$")
_STABLE_ALIAS = "solana-balances.sqlite"


def artifact_for_slot(work_dir, slot: int) -> Path:
    return Path(work_dir) / f"solana-balances-{slot}.sqlite"


def latest_local_slot(work_dir) -> int | None:
    best: int | None = None
    for p in Path(work_dir).glob("solana-balances-*.sqlite"):
        m = _ARTIFACT_RE.match(p.name)
        if m is None:
            continue
        slot = int(m.group(1))
        if best is None or slot > best:
            best = slot
    return best


def refresh_stable_alias(work_dir, canonical: Path) -> Path:
    alias = Path(work_dir) / _STABLE_ALIAS
    tmp = Path(work_dir) / (_STABLE_ALIAS + ".tmp")
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    tmp.symlink_to(canonical.name)
    os.replace(tmp, alias)
    return alias


ENTRYPOINTS = (
    "entrypoint2.mainnet-beta.solana.com",
    "entrypoint3.mainnet-beta.solana.com",
    "entrypoint4.mainnet-beta.solana.com",
)
_SNAPSHOT_PATH = "/snapshot.tar.bz2"

_TOOL_VERSION = "v4.2.0"
_TOOL_ASSET = "solana-release-x86_64-unknown-linux-gnu.tar.bz2"
_TOOL_URL = f"https://github.com/anza-xyz/agave/releases/download/{_TOOL_VERSION}/{_TOOL_ASSET}"
_TOOL_SHA256 = "1f5eb13bcf3694dbd3cf634602aee5edcf8eab519acac75778391c979c3002b0"
_TOOL_RELPATH = "solana-release/bin/agave-ledger-tool"

_ACCOUNT_BATCH = 80_000
_STACK_RLIMIT = 1024 * 1024 * 1024


def log(msg: str) -> None:
    print(f"{datetime.datetime.now():%H:%M:%S} {msg}", file=sys.stderr, flush=True)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _resolve_location(host: str, timeout: int = 20) -> str | None:
    url = f"http://{host}:8899{_SNAPSHOT_PATH}"
    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, method="HEAD")
    try:
        resp = opener.open(req, timeout=timeout)
        resp.close()
        return None
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            return exc.headers.get("Location")
        return None
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def resolve_newest_snapshot() -> tuple[int, str, str, str]:
    best: tuple[int, str, str, str] | None = None
    for host in ENTRYPOINTS:
        loc = _resolve_location(host)
        if not loc:
            log(f"  {host}: no snapshot")
            continue
        fname = os.path.basename(loc)
        slot, bank_hash = parse_snapshot_filename(fname)
        log(f"  {host}: serving slot {slot} ({fname})")
        if best is None or slot > best[0]:
            best = (slot, bank_hash, host, loc)
    if best is None:
        raise RuntimeError(
            "no mainnet entrypoint served a snapshot (tried: " + ", ".join(ENTRYPOINTS) + ")"
        )
    return best


def _content_length(url: str, timeout: int = 20) -> int | None:
    req = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            cl = resp.headers.get("Content-Length")
            return int(cl) if cl is not None else None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None


def download_snapshot(snapdir: Path, attempts: int = 12) -> tuple[Path, int, str]:
    snapdir.mkdir(parents=True, exist_ok=True)
    for attempt in range(1, attempts + 1):
        host = ENTRYPOINTS[(attempt - 1) % len(ENTRYPOINTS)]
        log(f"[snapshot attempt {attempt}/{attempts}] {host}")
        loc = _resolve_location(host)
        if not loc:
            log(f"  {host}: no snapshot — next node")
            time.sleep(10)
            continue
        fname = os.path.basename(loc)
        slot, bank_hash = parse_snapshot_filename(fname)
        url = f"http://{host}:8899{loc}"
        expected = _content_length(url)
        dest = snapdir / fname
        log(f"  fetching {fname} (expect {expected if expected is not None else '?'} bytes)")
        for stale in snapdir.glob("snapshot-*.tar.zst"):
            if stale.name != fname:
                log(f"  rm stale {stale.name}")
                stale.unlink()
        if expected is not None and dest.exists() and dest.stat().st_size == expected:
            log(f"  already complete: {fname}")
            return dest, slot, bank_hash
        try:
            with urllib.request.urlopen(url, timeout=120) as resp, open(dest, "wb") as out:
                copied = 0
                next_mark = 10 * 2**30
                while True:
                    chunk = resp.read(8 * 2**20)
                    if not chunk:
                        break
                    out.write(chunk)
                    copied += len(chunk)
                    if copied >= next_mark:
                        log(f"  {copied // 2**30} GiB")
                        next_mark += 10 * 2**30
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            log(f"  download error: {exc} — retrying")
            continue
        size = dest.stat().st_size if dest.exists() else 0
        if expected is None:
            log("  no Content-Length to verify against — refusing a possibly-truncated file")
            continue
        if size == expected:
            log(f"  COMPLETE: {fname} = {size} bytes")
            return dest, slot, bank_hash
        log(f"  incomplete: {size} / {expected} — retrying")
    raise RuntimeError(f"snapshot download failed after {attempts} attempts")


def ensure_ledger_tool(tools_dir: Path) -> Path:
    tool = tools_dir / _TOOL_RELPATH
    if tool.exists():
        return tool
    tools_dir.mkdir(parents=True, exist_ok=True)
    tarball = tools_dir / _TOOL_ASSET
    if not (tarball.exists() and _sha256(tarball) == _TOOL_SHA256):
        log(f"downloading agave-ledger-tool {_TOOL_VERSION}")
        _download_to(_TOOL_URL, tarball)
        got = _sha256(tarball)
        if got != _TOOL_SHA256:
            raise RuntimeError(
                f"agave-ledger-tool SHA256 mismatch: got {got}, expected {_TOOL_SHA256} "
                f"({_TOOL_URL}) — refusing to run an unverified binary"
            )
    log(f"extracting {tarball.name}")
    with tarfile.open(tarball, "r:bz2") as tf:
        tf.extractall(tools_dir, filter="data")
    if not tool.exists():
        raise RuntimeError(f"{tarball.name} did not contain {_TOOL_RELPATH}")
    tool.chmod(0o755)
    return tool


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_to(url: str, dest: Path, timeout: int = 120) -> None:
    with urllib.request.urlopen(url, timeout=timeout) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)


def derive_addresses(pg_url: str) -> list[str]:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import psycopg

    from analysis.funds.addresses import solana_address
    from analysis.funds.report import SOLANA, population_for_chain, recovered_keys

    with psycopg.connect(pg_url) as conn:
        keys = population_for_chain(recovered_keys(conn), SOLANA)
    addrs = sorted({solana_address(k.pubkey) for k in keys})
    log(f"population: {len(keys)} edwards25519 keys, {len(addrs)} distinct addresses")
    return addrs


def run_accounts_batches(
    tool: Path, ledger: Path, snapdir: Path, addresses: list[str], out_path: Path
) -> None:
    (ledger / "accounts").mkdir(parents=True, exist_ok=True)
    (ledger / "accounts_index").mkdir(parents=True, exist_ok=True)
    soft, hard = resource.getrlimit(resource.RLIMIT_STACK)
    target = _STACK_RLIMIT if hard in (resource.RLIM_INFINITY,) or hard >= _STACK_RLIMIT else hard
    resource.setrlimit(resource.RLIMIT_STACK, (target, hard))
    common = [
        str(tool),
        "accounts",
        "--ledger",
        str(ledger),
        "--snapshots",
        str(snapdir),
        "--accounts",
        str(ledger / "accounts"),
        "--accounts-index-path",
        str(ledger / "accounts_index"),
        "--use-snapshot-archives-at-startup",
        "always",
        "--no-account-data",
        "--no-accounts-db-snapshots-direct-io",
        "--force-update-to-open",
        "--ignore-ulimit-nofile-error",
    ]
    n_batches = (len(addresses) + _ACCOUNT_BATCH - 1) // _ACCOUNT_BATCH
    with open(out_path, "w", encoding="ascii") as out:
        for b in range(n_batches):
            batch = addresses[b * _ACCOUNT_BATCH : (b + 1) * _ACCOUNT_BATCH]
            argv = list(common)
            for a in batch:
                argv += ["--account", a]
            log(f"  batch {b + 1}/{n_batches}: {len(batch)} addresses")
            proc = subprocess.run(argv, stdout=out, stderr=subprocess.PIPE, text=True)
            if proc.returncode != 0:
                sys.stderr.write(proc.stderr[-4000:])
                raise RuntimeError(f"agave-ledger-tool batch {b + 1} failed rc={proc.returncode}")
            out.flush()


def read_clock_as_of(ledger: Path, slot: int) -> datetime.date:
    run_dir = ledger / "accounts" / "run"
    files = sorted(glob.glob(f"{run_dir}/{slot}.*")) + sorted(glob.glob(f"{run_dir}/*"))
    seen: set[str] = set()
    for path in files:
        if path in seen:
            continue
        seen.add(path)
        with open(path, "rb") as fh:
            mm = mmap.mmap(fh.fileno(), 0, prot=mmap.PROT_READ)
            try:
                pos = 0
                while True:
                    i = mm.find(_CLOCK_PUBKEY_BYTES, pos)
                    if i < 0:
                        break
                    ts = decode_clock_unix_ts(mm, i, slot)
                    if ts is not None:
                        return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).date()
                    pos = i + 1
            finally:
                mm.close()
    raise RuntimeError(f"Clock sysvar for slot {slot} not found/validated in any append-vec")


def build_sqlite(
    out_path: Path,
    slot: int,
    as_of_date: datetime.date,
    snapshot_hash: str,
    found: dict[str, tuple[int, str]],
) -> None:
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    if tmp.exists():
        tmp.unlink()
    conn = sqlite3.connect(tmp)
    try:
        conn.execute(
            "CREATE TABLE balance (address TEXT PRIMARY KEY, lamports INTEGER NOT NULL, "
            "owner TEXT NOT NULL)"
        )
        conn.execute(
            "CREATE TABLE meta (id INTEGER PRIMARY KEY, slot INTEGER NOT NULL, "
            "as_of_date TEXT NOT NULL, snapshot_hash TEXT NOT NULL, produced_at TEXT NOT NULL, "
            "extractor TEXT NOT NULL)"
        )
        conn.executemany(
            "INSERT INTO balance (address, lamports, owner) VALUES (?, ?, ?)",
            [(a, lam, own) for a, (lam, own) in found.items()],
        )
        conn.execute(
            "INSERT INTO meta (id, slot, as_of_date, snapshot_hash, produced_at, extractor) "
            "VALUES (1, ?, ?, ?, ?, ?)",
            (
                slot,
                as_of_date.isoformat(),
                snapshot_hash,
                datetime.datetime.now(datetime.timezone.utc).isoformat(),
                f"agave-ledger-tool {_TOOL_VERSION} accounts --no-account-data",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    os.replace(tmp, out_path)


def _select_pinned(work: Path, slot: int) -> Path:
    canonical = artifact_for_slot(work, slot)
    if not canonical.exists():
        raise RuntimeError(
            f"pinned slot {slot} has no local artifact ({canonical}); the public entrypoints "
            "cannot fetch a historical slot, so build it when it is the chain head (an "
            "unpinned run) or pin a slot you already have"
        )
    log(f"pinned slot {slot}: using local {canonical.name} (no download)")
    return canonical


def _select_latest_local(work: Path) -> Path:
    existing = latest_local_slot(work)
    if existing is None:
        raise RuntimeError(
            f"no local solana-balances-<slot>.sqlite artifact in {work} to use without "
            "downloading; run an unpinned build first to fetch the current snapshot"
        )
    log(f"no-download: using newest local slot {existing}")
    return artifact_for_slot(work, existing)


def _build_newest(work: Path, pg_url: str) -> Path:
    existing = latest_local_slot(work)
    log(f"newest local artifact slot: {existing if existing is not None else '(none)'}")
    log("resolving newest snapshot from entrypoints")
    newest_slot, _, _, _ = resolve_newest_snapshot()
    if not needs_refresh(newest_slot, existing):
        log(f"local slot {existing} >= newest available {newest_slot} — up to date")
        return artifact_for_slot(work, existing)

    log(f"newest {newest_slot} > local {existing} — rebuilding")
    tool = ensure_ledger_tool(work / "tools")
    addresses = derive_addresses(pg_url)
    snap_path, slot, bank_hash = download_snapshot(work / "snapshots")
    log(f"downloaded slot {slot} ({snap_path.name})")
    if not needs_refresh(slot, existing):
        log(f"downloaded slot {slot} not newer than local {existing} — keeping existing")
        return artifact_for_slot(work, existing)
    ledger = work / "ledger"
    dump_path = work / "accounts-filtered.txt"
    run_accounts_batches(tool, ledger, work / "snapshots", addresses, dump_path)
    as_of = read_clock_as_of(ledger, slot)
    log(f"as-of date (Clock sysvar): {as_of.isoformat()}")
    with open(dump_path, encoding="ascii") as fh:
        found = parse_and_filter(fh, set(addresses))
    total = sum(v[0] for v in found.values())
    log(f"present: {len(found)}/{len(addresses)} addresses; {total} lamports")
    canonical = artifact_for_slot(work, slot)
    build_sqlite(canonical, slot, as_of, bank_hash, found)
    log(f"wrote {canonical} (slot {slot}, as-of {as_of.isoformat()})")
    return canonical


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--work-dir",
        required=True,
        help="dir holding the slot-suffixed artifacts, the stable solana-balances.sqlite "
        "alias, and the snapshot download / unpacked accounts / ledger tool (hundreds of GB)",
    )
    ap.add_argument(
        "--slot",
        type=int,
        default=None,
        help="pin to this snapshot slot: use the local solana-balances-<slot>.sqlite and never "
        "download (fails loud if absent — a historical slot cannot be fetched)",
    )
    ap.add_argument(
        "--no-download",
        action="store_true",
        help="use the newest LOCAL artifact without downloading (for a dated run); fails loud "
        "if none exist",
    )
    ap.add_argument(
        "--pg-url",
        default=os.environ.get("BN_PG_URL"),
        help="bn Postgres DSN for the recovered-key population (default: $BN_PG_URL)",
    )
    args = ap.parse_args()
    if args.slot is not None and args.no_download:
        ap.error("--slot and --no-download are mutually exclusive")

    work = Path(args.work_dir)
    if args.slot is not None:
        canonical = _select_pinned(work, args.slot)
    elif args.no_download:
        canonical = _select_latest_local(work)
    else:
        if not args.pg_url:
            ap.error("no Postgres DSN: pass --pg-url or set $BN_PG_URL")
        canonical = _build_newest(work, args.pg_url)

    alias = refresh_stable_alias(work, canonical)
    log(f"stable alias {alias} -> {canonical.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
