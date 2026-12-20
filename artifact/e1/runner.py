import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from artifact.e1.verify import (
    TAMPER_CASES,
    EmittedSig,
    Expected,
    ExpectedRow,
    LoadError,
    NotCovered,
    PlantedSig,
    RowResult,
    SourceResult,
    SourceSpec,
    compare,
    load_capture,
    load_expected,
    load_manifest,
    self_test,
    verify_all,
)

PROC_TIMEOUT_S = 120.0
ADDR_TIMEOUT_S = 10.0
STOP_TIMEOUT_S = 10.0

DNSSEC_DROP_REASONS = frozenset({
    "no-dnskey-at-signer",
    "keytag-miss",
    "verify-failed",
    "reconstruction-error",
    "missing-rrset",
    "unsupported-type",
    "deferred-nsec",
    "deferred-nsec3",
    "unsupported-dnskey-algo",
    "deduped",
})


class RunError(RuntimeError):
    pass


def scrubbed_env() -> dict[str, str]:
    env = {"LANG": "C.UTF-8", "RUST_BACKTRACE": "1", "RUST_LOG": "info"}
    for name in ("PATH", "HOME", "TMPDIR"):
        if name in os.environ:
            env[name] = os.environ[name]
    return env


class Proc:
    def __init__(self, name: str, argv: list[str], log: Path, env: Mapping[str, str]) -> None:
        self.name = name
        self.log = log
        self.deadline = time.monotonic() + PROC_TIMEOUT_S
        self._logf = log.open("wb")
        try:
            self.p = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=self._logf,
                stderr=subprocess.STDOUT,
                env=dict(env),
                start_new_session=True,
            )
        except OSError:
            self._logf.close()
            raise

    def _kill(self) -> None:
        try:
            os.killpg(self.p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.p.wait()

    def wait(self) -> None:
        try:
            rc = self.p.wait(timeout=max(0.0, self.deadline - time.monotonic()))
        except subprocess.TimeoutExpired as exc:
            self._kill()
            self._logf.close()
            raise RunError(
                f"{self.name} timed out after {PROC_TIMEOUT_S:.0f} s (log {self.log})"
            ) from exc
        self._logf.close()
        if rc != 0:
            raise RunError(f"{self.name} exited {rc} (log {self.log})")

    def stop(self) -> None:
        if self.p.poll() is None:
            os.killpg(self.p.pid, signal.SIGTERM)
        try:
            rc = self.p.wait(timeout=STOP_TIMEOUT_S)
        except subprocess.TimeoutExpired as exc:
            self._kill()
            self._logf.close()
            raise RunError(f"{self.name} did not stop within {STOP_TIMEOUT_S:.0f} s") from exc
        self._logf.close()
        if rc != 0:
            raise RunError(f"{self.name} exited {rc} on stop (log {self.log})")

    def kill(self) -> None:
        if self.p.poll() is None:
            self._kill()
        if not self._logf.closed:
            self._logf.close()


def wait_addr(proc: Proc, addr_file: Path) -> str:
    deadline = time.monotonic() + ADDR_TIMEOUT_S
    while time.monotonic() < deadline:
        if addr_file.exists():
            addr = addr_file.read_text().strip()
            if not addr:
                raise RunError(f"{proc.name}: empty addr file {addr_file}")
            return addr
        if proc.p.poll() is not None:
            raise RunError(f"{proc.name} exited {proc.p.returncode} before listening ({proc.log})")
        time.sleep(0.02)
    raise RunError(f"{proc.name}: no addr file after {ADDR_TIMEOUT_S:.0f} s")


def read_json(path: Path) -> dict[str, object]:
    if not path.exists():
        raise RunError(f"missing output {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RunError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise RunError(f"{path}: expected a JSON object")
    return doc


def _int_field(doc: Mapping[str, object], key: str, where: Path) -> int:
    v = doc.get(key)
    if type(v) is not int:
        raise RunError(f"{where}: {key} must be an integer, got {v!r}")
    return v


def _int_map_field(doc: Mapping[str, object], key: str, where: Path) -> dict[str, int]:
    v = doc.get(key)
    if not isinstance(v, dict) or not all(type(n) is int for n in v.values()):
        raise RunError(f"{where}: {key} must be an object of integers, got {v!r}")
    return dict(v)


@dataclass
class Ctx:
    samples: Path
    bin: Path
    work: Path
    sources_json: Path
    env: dict[str, str]
    verify_workers: int


@dataclass
class Extraction:
    reported_drops: dict[str, int]
    problems: list[str] = field(default_factory=list)
    counted_by_kind: dict[str, int] | None = None


@dataclass(frozen=True)
class SourcePlan:
    sample_dir: str
    bins: tuple[str, ...]
    code_path: str
    spec: SourceSpec
    extract: Callable[[Ctx, Path, str], Extraction]


def extract_dnssec(ctx: Ctx, work: Path, cap_addr: str) -> Extraction:
    summary = work / "dnssec.summary.json"
    argv = [
        str(ctx.bin / "openintel"), "run",
        "--data-dir", str(ctx.samples / "dnssec"),
        "--state-dir", str(work / "oi-state"),
        "--api-addr", cap_addr,
        "-j", "1",
        "--summary-json", str(summary),
    ]  # fmt: skip
    Proc("openintel", argv, work / "openintel.log", ctx.env).wait()
    doc = read_json(summary)
    drops = _int_map_field(doc, "dropped_by_reason", summary)
    deduped = _int_field(doc, "deduped", summary)
    if "deduped" in drops:
        raise RunError(f"{summary}: drop reason named 'deduped' collides with the dedup counter")
    if deduped:
        drops["deduped"] = deduped
    return Extraction(reported_drops={k: v for k, v in drops.items() if v})


SOLANA_SLOTS_PER_EPOCH = 432_000
SOLANA_EPOCHS = (0, 100)
SOLANA_MAX_SIGS_PER_KEY = 1000


def _slots_by_epoch(slots_file: Path) -> dict[int, list[int]]:
    out: dict[int, list[int]] = {}
    with slots_file.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            try:
                slot = json.loads(line)["slot"]
            except (json.JSONDecodeError, KeyError) as exc:
                raise RunError(f"{slots_file}:{lineno}: {exc}") from exc
            if type(slot) is not int:
                raise RunError(f"{slots_file}:{lineno}: slot must be an integer")
            out.setdefault(slot // SOLANA_SLOTS_PER_EPOCH, []).append(slot)
    return out


def extract_solana(ctx: Ctx, work: Path, cap_addr: str) -> Extraction:
    slots_file = ctx.samples / "solana" / "slots.jsonl"
    by_epoch = _slots_by_epoch(slots_file)
    reported = {"precompile_invalid": 0, "precompile_verify_failed": 0}
    problems: list[str] = []
    for epoch in SOLANA_EPOCHS:
        summary = work / f"solana-epoch{epoch}.summary.json"
        argv = [
            str(ctx.bin / "solana-ae-replay"),
            "--slots-file", str(slots_file),
            "--bn-api-url", f"http://{cap_addr}",
            "--state-dir", str(work / f"state-epoch{epoch}"),
            "--min-epoch", str(epoch),
            "--max-epoch", str(epoch),
            "--stride", "1",
            "--max-sigs-per-key", str(SOLANA_MAX_SIGS_PER_KEY),
            "--summary-json", str(summary),
        ]  # fmt: skip
        Proc(
            f"solana-ae-replay epoch {epoch}", argv, work / f"solana-epoch{epoch}.log", ctx.env
        ).wait()
        doc = read_json(summary)
        for k in reported:
            reported[k] += _int_field(doc, k, summary)
        lo, hi = epoch * SOLANA_SLOTS_PER_EPOCH, (epoch + 1) * SOLANA_SLOTS_PER_EPOCH - 1
        calls = doc.get("stream_calls")
        if not isinstance(calls, list) or not calls:
            raise RunError(f"{summary}: stream_calls must be a non-empty list")
        for call in calls:
            if (
                not isinstance(call, list)
                or len(call) != 2
                or type(call[0]) is not int
                or type(call[1]) is not int
            ):
                raise RunError(f"{summary}: malformed stream call {call!r}")
            if not (lo <= call[0] <= call[1] <= hi):
                problems.append(f"epoch {epoch}: stream window {call} outside [{lo}, {hi}]")
        if epoch not in by_epoch:
            raise RunError(f"{slots_file}: no slot in selected epoch {epoch}")
        want_last = max(by_epoch[epoch])
        last = _int_field(doc, "last_extracted_slot", summary)
        if last != want_last:
            problems.append(f"epoch {epoch}: last_extracted_slot {last}, want {want_last}")
    return Extraction(reported_drops={k: v for k, v in reported.items() if v}, problems=problems)


BITCOIN_ORPHAN_REASONS = frozenset({
    "missing_prevout",
    "no_candidate_verified",
    "bad_der",
    "bad_schnorr_sig",
    "invalid_hashtype",
    "sighash_error",
    "empty_witness",
    "non_tapscript_leaf",
    "no_sig_on_script_path",
    "empty_p2sh_scriptsig",
    "empty_p2wsh_witness",
    "malformed_p2wpkh_witness",
})


def _start_fakenode(
    ctx: Ctx, work: Path, mode: str, data_flag: str, data: Path
) -> tuple[Proc, str]:
    addr_file = work / "fakenode.addr"
    argv = [
        str(ctx.bin / "ae-fakenode"), mode,
        data_flag, str(data),
        "--listen", "127.0.0.1:0",
        "--addr-file", str(addr_file),
        "--summary", str(work / "fakenode.summary.json"),
    ]  # fmt: skip
    node = Proc(f"ae-fakenode {mode}", argv, work / "fakenode.log", ctx.env)
    try:
        return node, wait_addr(node, addr_file)
    except BaseException:
        node.kill()
        raise


def _fakenode_problems(work: Path) -> list[str]:
    path = work / "fakenode.summary.json"
    doc = read_json(path)
    problems = []
    for k in ("missing_tx", "unknown_method", "unknown_block", "unknown_code"):
        n = _int_field(doc, k, path)
        if n:
            problems.append(f"fake node {k} = {n}")
    if not _int_map_field(doc, "requests", path):
        problems.append("fake node served no request")
    return problems


def _count_orphan_reasons(path: Path) -> dict[str, int]:
    if not path.exists():
        raise RunError(f"missing output {path}")
    counts: dict[str, int] = {}
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            try:
                reason = json.loads(line)["reason"]
            except (json.JSONDecodeError, KeyError) as exc:
                raise RunError(f"{path}:{lineno}: {exc!r}") from exc
            if reason not in BITCOIN_ORPHAN_REASONS:
                raise RunError(f"{path}:{lineno}: unknown orphan reason {reason!r}")
            counts[reason] = counts.get(reason, 0) + 1
    return counts


BITCOIN_TIP = 106


def extract_bitcoin(ctx: Ctx, work: Path, cap_addr: str) -> Extraction:
    blocks = ctx.samples / "bitcoin" / "blocks.hex"
    node, node_addr = _start_fakenode(ctx, work, "bitcoind", "--blocks", blocks)
    out_dir = work / "extractor-out"
    try:
        argv = [
            str(ctx.bin / "bitcoin_sig_extract"),
            "--source", "bitcoin",
            "--rpc-url", f"http://{node_addr}",
            "--grpc-endpoint", f"http://{cap_addr}",
            "--output-dir", str(out_dir),
            "--start-height", "0",
            "--end-height", str(BITCOIN_TIP),
            "--resume", "none",
            "--checkpoint-every", "50",
        ]  # fmt: skip
        Proc("bitcoin_sig_extract", argv, work / "bitcoin_sig_extract.log", ctx.env).wait()
    except BaseException:
        node.kill()
        raise
    node.stop()
    return Extraction(
        reported_drops=_count_orphan_reasons(out_dir / "bitcoin_orphans.jsonl"),
        problems=_fakenode_problems(work),
    )


ETHEREUM_TIP = 12


def extract_ethereum(ctx: Ctx, work: Path, cap_addr: str) -> Extraction:
    rpc = ctx.samples / "ethereum" / "rpc.json"
    node, node_addr = _start_fakenode(ctx, work, "eth", "--rpc", rpc)
    try:
        argv = [
            str(ctx.bin / "ethereum-extractor"),
            "--chain", "ethereum",
            "--rpc-url", f"http://{node_addr}",
            "--bn-api-url", f"http://{cap_addr}",
            "--state-dir", str(work / "eth-state"),
            "--start-block", "1",
            "--end-block", str(ETHEREUM_TIP),
            "--resume", "none",
        ]  # fmt: skip
        Proc("ethereum-extractor", argv, work / "ethereum-extractor.log", ctx.env).wait()
    except BaseException:
        node.kill()
        raise
    node.stop()
    return Extraction(reported_drops={}, problems=_fakenode_problems(work))


CARDANO_KINDS = (
    "tx_vkey",
    "tx_bootstrap",
    "byron_tx",
    "opcert",
    "kes_leaf",
    "byron_block",
    "byron_dlgcert",
)


def _cardano_block_count(blocks_file: Path) -> int:
    with blocks_file.open(encoding="utf-8") as f:
        return sum(1 for _ in f)


def extract_cardano(ctx: Ctx, work: Path, cap_addr: str) -> Extraction:
    blocks_file = ctx.samples / "cardano" / "blocks.hex"
    summary = work / "cardano.summary.json"
    argv = [
        str(ctx.bin / "cardano-ae-replay"),
        "--blocks-file", str(blocks_file),
        "--bn-api-url", f"http://{cap_addr}",
        "--state-dir", str(work / "cardano-state"),
        "--summary-json", str(summary),
    ]  # fmt: skip
    Proc("cardano-ae-replay", argv, work / "cardano-ae-replay.log", ctx.env).wait()
    doc = read_json(summary)
    problems: list[str] = []
    want_blocks = _cardano_block_count(blocks_file)
    blocks = _int_field(doc, "blocks_decoded", summary)
    if blocks != want_blocks:
        problems.append(f"cardano blocks_decoded {blocks}, want {want_blocks}")
    kinds = _int_map_field(doc, "sigs_extracted", summary)
    if set(kinds) != set(CARDANO_KINDS):
        problems.append(f"cardano sigs_extracted kinds {sorted(kinds)}")
    return Extraction(reported_drops={}, problems=problems, counted_by_kind=kinds)


SOURCES: dict[str, SourcePlan] = {
    "eth-mainnet": SourcePlan(
        sample_dir="ethereum",
        bins=("ae-capture", "ae-fakenode", "ethereum-extractor"),
        code_path="ethereum-extractor (prod) + fake RPC",
        spec=SourceSpec(
            source="eth-mainnet",
            check="keymatch",
            reported_reasons=frozenset(),
            meta_keys=frozenset({"id", "blk", "a", "c"}),
        ),
        extract=extract_ethereum,
    ),
    "bitcoin": SourcePlan(
        sample_dir="bitcoin",
        bins=("ae-capture", "ae-fakenode", "bitcoin_sig_extract"),
        code_path="bitcoin_sig_extract (prod) + fake bitcoind",
        spec=SourceSpec(
            source="bitcoin",
            check="verify",
            reported_reasons=BITCOIN_ORPHAN_REASONS,
            meta_keys=frozenset({"txid", "blk", "sp", "ht"}),
        ),
        extract=extract_bitcoin,
    ),
    "dnssec": SourcePlan(
        sample_dir="dnssec",
        bins=("ae-capture", "openintel"),
        code_path="openintel (prod)",
        spec=SourceSpec(
            source="dnssec",
            check="verify",
            reported_reasons=DNSSEC_DROP_REASONS,
            meta_keys=frozenset({"name", "type_covered", "m"}),
        ),
        extract=extract_dnssec,
    ),
    "cardano": SourcePlan(
        sample_dir="cardano",
        bins=("ae-capture", "cardano-ae-replay"),
        code_path="cardano run() + file source (ae bin)",
        spec=SourceSpec(
            source="cardano",
            check="verify",
            reported_reasons=frozenset(),
            meta_keys=frozenset({"k", "s", "tx", "m"}),
        ),
        extract=extract_cardano,
    ),
    "solana": SourcePlan(
        sample_dir="solana",
        bins=("ae-capture", "solana-ae-replay"),
        code_path="solana run() + file source (ae bin)",
        spec=SourceSpec(
            source="solana",
            check="verify",
            reported_reasons=frozenset({"precompile_invalid", "precompile_verify_failed"}),
            meta_keys=frozenset({"t", "s", "k", "i", "m"}),
        ),
        extract=extract_solana,
    ),
}


@dataclass(frozen=True)
class SourceReport:
    result: SourceResult
    code_path: str
    api_rejected: int
    run_problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return self.result.ok and not self.run_problems and self.api_rejected == 0


COLUMNS = (
    ("Dataset", "<", 16),
    ("Code path", "<", 44),
    ("Keys", ">", 5),
    ("Sigs", ">", 6),
    (">=2", ">", 4),
    ("Planted", ">", 8),
    ("Emitted", ">", 8),
    ("Check", "<", 15),
    ("Miss", ">", 5),
    ("Extra", ">", 6),
    ("HashMM", ">", 7),
    ("MetaMM", ">", 7),
    ("Reported", ">", 9),
    ("Inferred", ">", 9),
    ("API-rej", ">", 8),
    ("Status", "<", 6),
)


def _line(values: list[str]) -> str:
    cells = []
    for (_, align, width), val in zip(COLUMNS, values, strict=True):
        cells.append(f"{val:{align}{width}}")
    return "  ".join(cells).rstrip()


def _row_values(rep: SourceReport, rr: RowResult) -> list[str]:
    check = f"{rr.check} {rr.checked_ok}"
    reported = sum(rr.planted_reported.values())
    inferred = sum(rr.planted_inferred.values())
    status = "ok" if rr.ok and rep.ok else "FAIL"
    return [
        rr.row.label,
        rep.code_path,
        str(rr.keys),
        str(rr.signatures),
        str(rr.keys_ge2),
        str(rr.planted),
        str(rr.emitted),
        check,
        str(rr.missing),
        str(rr.extra),
        str(rr.hash_mismatch),
        str(rr.meta_mismatch),
        str(reported) if reported else "-",
        str(inferred) if inferred else "-",
        str(rep.api_rejected),
        status,
    ]


def _fmt_counts(d: dict[str, int]) -> str:
    return ", ".join(f"{k} {v}" for k, v in sorted(d.items()))


def render_table(
    reports: list[SourceReport],
    missing_rows: list[tuple[str, str]],
    not_covered: tuple[NotCovered, ...],
) -> str:
    out = [_line([c[0] for c in COLUMNS])]
    for rep in reports:
        for rr in rep.result.rows:
            out.append(_line(_row_values(rep, rr)))
    for label, why in missing_rows:
        out.append(f"{label:<16}  not run — {why}")
    for nc in not_covered:
        out.append(f"{nc.label:<16}  not covered — {nc.why}")
    out.append("")
    for rep in reports:
        res = rep.result
        kinds = " | ".join(f"{rr.row.id}: {_fmt_counts(rr.kinds)}" for rr in res.rows if rr.kinds)
        out.append(f"Coverage   {res.source:<9} {kinds}")
    for rep in reports:
        res = rep.result
        if res.planted_reported or res.reported:
            pairs = []
            for k in sorted(set(res.planted_reported) | set(res.reported)):
                pairs.append(f"{k} {res.reported.get(k, 0)}={res.planted_reported.get(k, 0)}")
            out.append(f"Reported   {res.source:<9} (extractor=planted) {', '.join(pairs)}")
    for rep in reports:
        inferred: dict[str, int] = {}
        for rr in rep.result.rows:
            for k, v in rr.planted_inferred.items():
                inferred[k] = inferred.get(k, 0) + v
        if inferred:
            present = sum(rr.inferred_present for rr in rep.result.rows)
            out.append(
                f"Inferred   {rep.result.source:<9} {_fmt_counts(inferred)} "
                f"(planted, not emitted; found in capture: {present})"
            )
    problems: list[str] = []
    for rep in reports:
        for p in rep.run_problems:
            problems.append(f"{rep.result.source}: {p}")
        for p in rep.result.problems:
            problems.append(f"{rep.result.source}: {p}")
        for rr in rep.result.rows:
            for p in rr.problems:
                problems.append(f"{rr.row.id}: {p}")
            for f in rr.verify_failures[:5]:
                problems.append(f"{rr.row.id}: verify failure {f}")
    if problems:
        out.append("")
        out.append("Problems")
        out.extend(f"  {p}" for p in problems)
    return "\n".join(out)


@dataclass
class SourceRun:
    report: SourceReport
    emitted: list[EmittedSig]
    verify_results: list[str | None]
    planted: list[PlantedSig]
    rows: list[ExpectedRow]


def _failed_result(source: str, rows: list[ExpectedRow]) -> SourceResult:
    rrs = []
    for r in rows:
        rr = RowResult(row=r, check=SOURCES[source].spec.check)
        rr.problems.append("source run failed")
        rrs.append(rr)
    return SourceResult(source=source, rows=rrs, reported={}, planted_reported={})


def run_source(ctx: Ctx, source: str, rows: list[ExpectedRow]) -> SourceRun:
    plan = SOURCES[source]
    work = ctx.work / source
    capture = work / f"{source}.capture.jsonl"
    cap_summary = work / f"{source}.capture.summary.json"
    problems: list[str] = []
    api_rejected = 0
    try:
        work.mkdir(parents=True)
        addr_file = work / "capture.addr"
        cap = Proc(
            "ae-capture",
            [
                str(ctx.bin / "ae-capture"),
                "--listen",
                "127.0.0.1:0",
                "--addr-file",
                str(addr_file),
                "--sources",
                str(ctx.sources_json),
                "--out",
                str(capture),
                "--summary",
                str(cap_summary),
            ],  # fmt: skip
            work / "ae-capture.log",
            ctx.env,
        )
        try:
            cap_addr = wait_addr(cap, addr_file)
            ex = plan.extract(ctx, work, cap_addr)
        except BaseException:
            cap.kill()
            raise
        cap.stop()
        problems += ex.problems
        cs = read_json(cap_summary)
        api_rejected = _int_field(cs, "rejected", cap_summary)
        requests = _int_map_field(cs, "requests", cap_summary)
        if not requests:
            problems.append("ae-capture recorded no requests")
        bad = {k: v for k, v in requests.items() if not k.endswith("/OK")}
        if bad:
            problems.append(f"ae-capture non-OK requests {bad}")
        if api_rejected:
            problems.append(
                f"ae-capture rejected {api_rejected} bundle(s): {cs.get('reject_reasons')}"
            )
        emitted = load_capture(capture)
        if ex.counted_by_kind is not None:
            unkinded = sum(1 for e in emitted if "k" not in e.metadata)
            if unkinded:
                raise LoadError(f"{capture}: {unkinded} signature(s) without metadata k")
            captured = Counter(e.metadata["k"] for e in emitted)
            for kind in sorted(set(ex.counted_by_kind) | set(captured)):
                if ex.counted_by_kind.get(kind, 0) != captured.get(kind, 0):
                    problems.append(
                        f"extractor counted {ex.counted_by_kind.get(kind, 0)} {kind}, "
                        f"capture holds {captured.get(kind, 0)}"
                    )
        if _int_field(cs, "accepted", cap_summary) == 0:
            problems.append("ae-capture accepted no bundle")
        planted = load_manifest(ctx.samples / plan.sample_dir / "manifest.jsonl")
    except (RunError, LoadError, OSError) as exc:
        problems.append(str(exc))
        report = SourceReport(
            _failed_result(source, rows), plan.code_path, api_rejected, tuple(problems)
        )
        return SourceRun(report, [], [], [], rows)
    if plan.spec.check == "verify":
        vres = verify_all(emitted, ctx.verify_workers)
    else:
        vres = [None] * len(emitted)
    result = compare(plan.spec, emitted, vres, planted, ex.reported_drops, rows)
    report = SourceReport(result, plan.code_path, api_rejected, tuple(problems))
    return SourceRun(report, emitted, vres, planted, rows)


NOT_CHECKSUMMED = frozenset({"SHA256SUMS", "NOTICE"})


def check_sums(samples: Path) -> tuple[int, list[str]]:
    sums = samples / "SHA256SUMS"
    if not sums.exists():
        return 0, [f"missing {sums}"]
    problems = []
    listed: set[str] = set()
    for lineno, line in enumerate(sums.read_text().splitlines(), 1):
        parts = line.split("  ", 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            problems.append(f"{sums}:{lineno}: malformed line")
            continue
        digest, rel = parts
        listed.add(rel)
        p = samples / rel
        if not p.is_file():
            problems.append(f"{rel}: listed but missing")
            continue
        if hashlib.sha256(p.read_bytes()).hexdigest() != digest:
            problems.append(f"{rel}: SHA-256 mismatch")
    for p in sorted(samples.rglob("*")):
        rel = p.relative_to(samples).as_posix()
        if p.is_file() and rel not in NOT_CHECKSUMMED and rel not in listed:
            problems.append(f"{rel}: present but not in SHA256SUMS")
    return len(listed), problems


def aggregate_self_test(runs: list[SourceRun]) -> tuple[dict[str, str], list[str]]:
    per_case: dict[str, list[str]] = {c.name: [] for c in TAMPER_CASES}
    problems: list[str] = []
    for run in runs:
        if not run.report.ok:
            continue
        r = run.report.result
        out = self_test(
            SOURCES[r.source].spec,
            run.emitted,
            run.verify_results,
            run.planted,
            r.reported,
            run.rows,
        )
        for case, verdict in out.items():
            per_case[case].append(f"{r.source}:{verdict}")
    verdicts = {}
    for c in TAMPER_CASES:
        results = per_case[c.name]
        applied = [x for x in results if not x.split(":", 1)[1].startswith("n/a")]
        if not applied:
            verdicts[c.name] = "not applicable to any passing source"
            problems.append(f"self-test case {c.name} ({c.description}) ran on no source")
        elif all(x.endswith(":rejected") for x in applied):
            verdicts[c.name] = "rejected (" + ", ".join(x.split(":")[0] for x in applied) + ")"
        else:
            verdicts[c.name] = "NOT REJECTED: " + ", ".join(applied)
            problems.append(f"self-test case {c.name} ({c.description}) not rejected")
    return verdicts, problems


def execute(
    samples: Path,
    expected_path: Path,
    bin_dir: Path,
    work: Path,
    sources_json: Path,
) -> bool:
    t0 = time.monotonic()
    expected: Expected = load_expected(expected_path)
    rows = list(expected.rows)
    print(f"E1 gather — real extractor code over self-generated samples (seed {expected.seed})")
    global_problems: list[str] = []
    if not rows:
        global_problems.append("no in-scope row")
    unknown = sorted({r.source for r in rows} - set(SOURCES))
    if unknown:
        global_problems.append(f"expected rows name sources this runner cannot run: {unknown}")
    sources = sorted({r.source for r in rows} & set(SOURCES))
    needed = sorted({b for s in sources for b in SOURCES[s].bins})
    missing_bins = [b for b in needed if not (bin_dir / b).is_file()]
    if missing_bins:
        global_problems.append(
            f"missing binaries {missing_bins} in {bin_dir}: "
            "rebuild the image: artifact/run.sh build"
        )
    nfiles, sum_problems = check_sums(samples)
    global_problems += sum_problems
    sums_state = "ok" if not sum_problems else "FAIL"
    print(f"bin  {bin_dir}      samples  SHA256SUMS {sums_state} ({nfiles} files)")
    print()

    runs: list[SourceRun] = []
    if not global_problems:
        if work.exists():
            shutil.rmtree(work)
        work.mkdir(parents=True)
        cpus = os.cpu_count()
        if cpus is None:
            raise RunError("os.cpu_count() cannot determine the CPU count for the verify pool")
        ctx = Ctx(samples, bin_dir, work, sources_json, scrubbed_env(), cpus)
        for source in sources:
            src_rows = [r for r in rows if r.source == source]
            runs.append(run_source(ctx, source, src_rows))

    missing_rows: list[tuple[str, str]] = []
    if global_problems:
        missing_rows = [(r.label, "global check failed") for r in rows]
    print(render_table([r.report for r in runs], missing_rows, expected.not_covered))

    verdicts, st_problems = aggregate_self_test(runs) if runs else ({}, [])
    if runs:
        rejected = sum(1 for v in verdicts.values() if v.startswith("rejected"))
        print(f"Self-test  {rejected}/{len(TAMPER_CASES)} tamper cases rejected")
        for c in TAMPER_CASES:
            print(f"           ({c.name}) {c.description}: {verdicts[c.name]}")
    all_ok = (
        not global_problems and not st_problems and bool(runs) and all(r.report.ok for r in runs)
    )
    if global_problems or st_problems:
        print()
        print("Problems")
        for p in global_problems + st_problems:
            print(f"  {p}")
    print(f"elapsed {time.monotonic() - t0:.1f} s")
    print(f"RESULT: {'PASS' if all_ok else 'FAIL'}")
    return all_ok


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m artifact.e1.runner")
    ap.add_argument("--samples", type=Path, required=True, help="artifact/samples/e1")
    ap.add_argument("--expected", type=Path, required=True, help="artifact/expected/e1.json")
    ap.add_argument("--bin", type=Path, required=True, help="directory of the E1 binaries")
    ap.add_argument("--work", type=Path, required=True, help="output directory (wiped by run)")
    ap.add_argument("--sources", type=Path, required=True, help="config/sources.json")
    args = ap.parse_args(argv)
    ok = execute(
        samples=args.samples,
        expected_path=args.expected,
        bin_dir=args.bin,
        work=args.work,
        sources_json=args.sources,
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
