"""E2 scorer: joins the blind detector outputs with the secret labels, re-verifies every recovered
key against the dataset's public key, and decides the pass criteria 2-8 (criterion 1, determinism,
is the orchestrator's)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path

from artifact.e2 import plants
from artifact.e2.plants import BIAS_CLASSES

ALGEBRAIC_SCHEMA = "bn.ae.e2-algebraic/v1"
JOBS_SCHEMA = "bn.ae.e2-lattice-jobs/v1"
LATTICE_SCHEMA = "bn.ae.e2-lattice/v1"
LABELS_SCHEMA = "bn.ae.e2-labels/v1"
DATASET_SCHEMA = "bn.ae.e2-dataset/v1"
REPORT_SCHEMA = "bn.ae.e2-report/v1"

MISS_ALLOWANCE = {"full": 3, "smoke": 0}

BIAS_TYPE_CODE = {"zero": 1, "common": 2}
POSITION_CODE = {"prefix": 1, "suffix": 2}
POSITION_OFFSET_BASE = 1000

LEVER_KEY = frozenset({"ingest/k_eq_d"})
EXPECTED_DETECTORS: dict[str, tuple[frozenset[str], ...]] = {
    "dup_nonce": (frozenset({"ingest/dup_nonce", "reuse/dup_nonce"}),),
    "k_eq_d": (frozenset({"ingest/k_eq_d"}),),
    "k_eq_h": (frozenset({"ingest/k_eq_h"}),),
    "k_eq_qx": (frozenset({"ingest/k_eq_qx"}),),
    "k_eq_qy": (frozenset({"ingest/k_eq_qy"}),),
    "small_nonce": (frozenset({"ingest/small_nonce"}),),
    "xkey_cycle2": (frozenset({"reuse/shared_nonce"}),),
    "xkey_cycle3": (frozenset({"reuse/shared_nonce"}),),
    "xkey_lever": (LEVER_KEY, frozenset({"reuse/shared_nonce"})),
}


class ScoreError(Exception):
    pass


@dataclass(frozen=True)
class Winning:
    bias_type: int
    bias_position: int
    bias_size: int
    signature_count: int
    normalized: bool
    reconcile_orientation: bool


@dataclass(frozen=True)
class KeyOutcome:
    key_id: str
    role: str
    kind: str
    cell: str
    rung: str | None
    expect: str
    recovered_by: tuple[str, ...]
    group: str | None
    status: str
    winner: str | None
    ladder_cells: int
    attempts_run: int
    bias_size: int | None
    signature_count: int


@dataclass(frozen=True)
class Row:
    cell: str
    kind: str
    rung: str | None
    planted: int
    recovered: int
    wrong: int
    invalid: int
    class_mismatch: int
    detectors: str
    ladder_cells: int | None


@dataclass(frozen=True)
class Verdict:
    passed: bool
    failures: tuple[str, ...]


def _read_jsonl(path: Path) -> tuple[bytes, list[dict]]:
    raw = path.read_bytes()
    lines = [json.loads(line) for line in raw.decode().splitlines() if line]
    if not lines:
        raise ScoreError(f"{path}: empty")
    return raw, lines


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _schema(path: Path, header: dict, want: str) -> None:
    if header.get("schema") != want:
        raise ScoreError(f"{path}: schema {header.get('schema')!r}, want {want!r}")


def verify_key(curve: str, algo: str, pubkey: bytes, priv: bytes) -> bool:
    d = int.from_bytes(priv, "big")
    if not 1 <= d < plants.order(curve):
        return False
    return plants.pubkey(curve, algo, d) == pubkey


def winner_label(w: Winning) -> str:
    bt = {1: "zero", 2: "common"}.get(w.bias_type, f"type{w.bias_type}")
    if w.bias_position == 1:
        pos = "prefix"
    elif w.bias_position == 2:
        pos = "suffix"
    else:
        pos = f"offset{w.bias_position - POSITION_OFFSET_BASE}"
    orient = "norm" if w.normalized else "raw"
    return f"{bt}/{pos}/{orient} {w.bias_size}@{w.signature_count}"


def class_ok(planted: str, offset: int | None, w: Winning) -> bool:
    bc = BIAS_CLASSES[planted]
    if bc.position == "offset":
        if offset is None:
            raise ScoreError(f"offset class {planted} without a planted offset")
        pos = POSITION_OFFSET_BASE + offset
    else:
        pos = POSITION_CODE[bc.position]
    if w.bias_position != pos:
        return False
    if w.bias_type == BIAS_TYPE_CODE[bc.bias_type] and w.normalized == bc.normalized:
        return True
    return bc.bias_type == "zero" and w.bias_type == BIAS_TYPE_CODE["common"] and not w.normalized


def _planted_class(cell: str) -> str:
    return cell.split("/")[2].split("@")[0]


@dataclass
class _Inputs:
    dataset: dict[str, dict]
    labels: dict[str, dict]
    findings: dict[str, list[tuple[str, bytes]]]
    summary: dict
    jobs: dict[str, dict]
    lattice: dict[str, dict]
    subset: str


def load(dataset: Path, labels: Path, algebraic: Path, jobs: Path, lattice: Path) -> _Inputs:
    ds_raw, ds_lines = _read_jsonl(dataset)
    _schema(dataset, ds_lines[0], DATASET_SCHEMA)
    ds_sha = _sha(ds_raw)
    _, lab_lines = _read_jsonl(labels)
    _schema(labels, lab_lines[0], LABELS_SCHEMA)
    _, alg_lines = _read_jsonl(algebraic)
    _schema(algebraic, alg_lines[0], ALGEBRAIC_SCHEMA)
    jobs_raw, jobs_lines = _read_jsonl(jobs)
    _schema(jobs, jobs_lines[0], JOBS_SCHEMA)
    _, lat_lines = _read_jsonl(lattice)
    _schema(lattice, lat_lines[0], LATTICE_SCHEMA)
    for path, hdr in (
        (labels, lab_lines[0]),
        (algebraic, alg_lines[0]),
        (jobs, jobs_lines[0]),
        (lattice, lat_lines[0]),
    ):
        if hdr.get("dataset_sha256") != ds_sha:
            raise ScoreError(f"{path}: dataset_sha256 does not match {dataset}")
    if lat_lines[0].get("jobs_sha256") != _sha(jobs_raw):
        raise ScoreError(f"{lattice}: jobs_sha256 does not match {jobs}")

    def by_id(lines: list[dict], what: str) -> dict[str, dict]:
        out: dict[str, dict] = {}
        for line in lines:
            kid = line["key_id"]
            if kid in out:
                raise ScoreError(f"{what}: duplicate key {kid}")
            out[kid] = line
        return out

    ds = by_id(ds_lines[1:], "dataset")
    labs = by_id(lab_lines[1:], "labels")
    jb = by_id(jobs_lines[1:], "jobs")
    lat = by_id(lat_lines[1:], "lattice")
    for what, m in (("labels", labs), ("jobs", jb), ("lattice", lat)):
        if set(m) != set(ds):
            raise ScoreError(f"{what} key set differs from the dataset's")
    if not alg_lines[-1].keys() == {"summary"}:
        raise ScoreError(f"{algebraic}: last line must be the summary")
    findings: dict[str, list[tuple[str, bytes]]] = defaultdict(list)
    for line in alg_lines[1:-1]:
        if line["key_id"] not in ds:
            raise ScoreError(f"{algebraic}: finding for unknown key {line['key_id']}")
        findings[line["key_id"]].append((line["detector"], bytes.fromhex(line["private_key"])))
    for kid, r in lat.items():
        if r["ladder_cells"] != jb[kid]["ladder_cells"]:
            raise ScoreError(f"lattice result for {kid} disagrees with the jobs file's ladder")
        if r["outcome"] == "recovered":
            findings[kid].append(("lattice", bytes.fromhex(r["private_key"])))
        elif r["outcome"] != "not_recovered":
            raise ScoreError(f"lattice result for {kid}: unknown outcome {r['outcome']!r}")
    return _Inputs(
        ds, labs, dict(findings), alg_lines[-1]["summary"], jb, lat, ds_lines[0]["subset"]
    )


def _leaks(curve: str, signing_key: str | None, priv: bytes) -> bool:
    if signing_key is None:
        return False
    v = int(signing_key, 16)
    p = int.from_bytes(priv, "big")
    return p in (v, plants.order(curve) - v)


def _outcome(inp: _Inputs, kid: str) -> KeyOutcome:
    ds, lab, lat = inp.dataset[kid], inp.labels[kid], inp.lattice[kid]
    curve, algo, pub = ds["curve"], ds["algo"], bytes.fromhex(ds["pubkey"])
    truth = bytes.fromhex(lab["private_key"])
    by: list[str] = []
    statuses: set[str] = set()
    good = False
    for det, priv in inp.findings.get(kid, []):
        if _leaks(curve, lab["signing_key"], priv):
            statuses.add("leak")
        if not verify_key(curve, algo, pub, priv):
            statuses.add("invalid")
            continue
        if int.from_bytes(priv, "big") != int.from_bytes(truth, "big"):
            statuses.add("wrong")
            continue
        good = True
        if det not in by:
            by.append(det)
    winner = None
    if lat["winning"] is not None:
        winner = winner_label(Winning(**lat["winning"]))
    if statuses:
        status = next(s for s in ("leak", "invalid", "wrong") if s in statuses)
    elif lab["expect"] == "recover":
        status = "recovered" if good else "missed"
        if good and lab["kind"] == "algebraic":
            want = EXPECTED_DETECTORS.get(_planted_class(lab["cell"]))
            if want is None:
                raise ScoreError(f"label {kid}: no expected detectors for {lab['cell']}")
            if frozenset(by) not in want:
                status = "detector_mismatch"
        if good and lab["kind"] == "lattice":
            if "lattice" not in by:
                status = "recovered_non_lattice"
            elif not class_ok(
                _planted_class(lab["cell"]), lab["bias_offset"], Winning(**lat["winning"])
            ):
                status = "class_mismatch"
    elif lab["expect"] == "no_recover":
        status = "fp" if good else "ok_none"
    elif lab["expect"] == "info":
        status = "info_recovered" if good else "info_none"
    else:
        raise ScoreError(f"label {kid}: unknown expect {lab['expect']!r}")
    return KeyOutcome(
        kid,
        lab["role"],
        lab["kind"],
        lab["cell"],
        lab["rung"],
        lab["expect"],
        tuple(by),
        lab["group"],
        status,
        winner,
        lat["ladder_cells"],
        lat["attempts_run"],
        lab["bias_size"],
        lab["signature_count"],
    )


def _rows(outs: list[KeyOutcome]) -> list[Row]:
    groups: dict[tuple[str, str, str | None], list[KeyOutcome]] = defaultdict(list)
    for o in outs:
        if o.role == "planted":
            groups[(o.cell, o.kind, o.rung if o.kind == "lattice" else None)].append(o)
    rows = []
    for (cell, kind, rung), os_ in sorted(
        groups.items(), key=lambda x: (x[0][1], x[0][0], str(x[0][2]))
    ):
        dets = sorted({d for o in os_ for d in o.recovered_by})
        rows.append(
            Row(
                cell,
                kind,
                rung,
                len(os_),
                sum(
                    o.status
                    in (
                        "recovered",
                        "class_mismatch",
                        "recovered_non_lattice",
                        "detector_mismatch",
                        "fp",
                    )
                    for o in os_
                ),
                sum(o.status == "wrong" for o in os_),
                sum(o.status == "invalid" for o in os_),
                sum(o.status == "class_mismatch" for o in os_),
                " + ".join(dets) if dets else "—",
                os_[0].ladder_cells if kind == "lattice" else None,
            )
        )
    return rows


def judge(outs: list[KeyOutcome], summary: dict, subset: str) -> Verdict:
    fails: list[str] = []
    bad = [o for o in outs if o.status in ("wrong", "invalid", "leak")]
    if bad:
        fails.append(
            f"criterion 2: {len(bad)} wrong/invalid/leaked keys: "
            + ", ".join(f"{o.key_id}({o.status})" for o in bad[:10])
        )
    fps = [o for o in outs if o.role in ("control", "negative_gate") and o.status == "fp"]
    if fps:
        fails.append(
            f"criterion 3: {len(fps)} false positives: "
            + ", ".join(f"{o.key_id}({o.cell})" for o in fps[:10])
        )
    alg = [o for o in outs if o.kind == "algebraic" and o.role == "planted"]
    alg_miss = [
        o
        for o in alg
        if o.expect == "recover" and o.status not in ("recovered", "detector_mismatch")
    ]
    acyc = [o for o in alg if o.expect == "no_recover" and o.status != "ok_none"]
    if alg_miss or acyc:
        fails.append(
            f"criterion 4: algebraic misses {len(alg_miss)}, acyclic recovered "
            f"{len(acyc)}: " + ", ".join(f"{o.key_id}({o.cell})" for o in (alg_miss + acyc)[:10])
        )
    det = [o for o in alg if o.status == "detector_mismatch"]
    levers: dict[str, list[KeyOutcome]] = defaultdict(list)
    for o in alg:
        if _planted_class(o.cell) == "xkey_lever":
            if o.group is None:
                raise ScoreError(f"xkey_lever key {o.key_id} without a group")
            levers[o.group].append(o)
    bad_levers = sorted(
        g
        for g, keys in levers.items()
        if sum(frozenset(o.recovered_by) == LEVER_KEY for o in keys) != 1
    )
    if det or bad_levers:
        fails.append(
            f"criterion 4: {len(det)} keys recovered by an unexpected detector set"
            + "".join(f", {o.key_id}({o.cell}: {'+'.join(o.recovered_by)})" for o in det[:10])
            + (
                f"; {len(bad_levers)} lever groups without exactly one ingest/k_eq_d key: "
                + ", ".join(bad_levers[:10])
                if bad_levers
                else ""
            )
        )
    lat = [o for o in outs if o.kind == "lattice" and o.role == "planted"]
    missed = [o for o in lat if o.status == "missed"]
    allowance = MISS_ALLOWANCE[subset]
    if len(missed) > allowance:
        fails.append(f"criterion 5: {len(missed)} lattice misses > allowance {allowance}")
    by_cell: dict[str, bool] = defaultdict(bool)
    for o in lat:
        by_cell[o.cell] |= o.status in ("recovered", "class_mismatch")
    dead = sorted(c for c, ok in by_cell.items() if not ok)
    if dead:
        fails.append(f"criterion 5: cells recovered at no rung: {', '.join(dead)}")
    nonlat = [o for o in lat if o.status == "recovered_non_lattice"]
    if nonlat:
        fails.append(
            f"criterion 5: {len(nonlat)} lattice keys recovered only by a non-lattice detector"
        )
    mism = [o for o in outs if o.status == "class_mismatch"]
    if mism:
        fails.append(
            f"criterion 6: {len(mism)} class mismatches: "
            + ", ".join(f"{o.cell}:{o.rung}→{o.winner}" for o in mism[:10])
        )
    if summary.get("reuse_stuck") != 0 or summary.get("reuse_skipped_too_large") != 0:
        fails.append(
            f"criterion 7: reuse solver stuck={summary.get('reuse_stuck')} "
            f"skipped={summary.get('reuse_skipped_too_large')}"
        )
    short = [
        o
        for o in outs
        if o.role in ("control", "negative_gate") and o.attempts_run != o.ladder_cells
    ]
    if short:
        fails.append(
            f"criterion 8: {len(short)} control/negative keys did not run their full ladder"
        )
    return Verdict(not fails, tuple(fails))


def score(
    dataset: Path, labels: Path, algebraic: Path, lattice: Path, jobs: Path
) -> tuple[list[KeyOutcome], list[Row], Verdict, _Inputs]:
    inp = load(dataset, labels, algebraic, jobs, lattice)
    outs = [_outcome(inp, kid) for kid in sorted(inp.dataset)]
    return outs, _rows(outs), judge(outs, inp.summary, inp.subset), inp


def render(
    outs: list[KeyOutcome], rows: list[Row], verdict: Verdict, inp: _Inputs, info: list[str]
) -> str:
    lines: list[str] = []
    roles: dict[str, int] = defaultdict(int)
    for o in outs:
        roles[o.role] += 1
    lines.append(
        f"keys={len(outs)} ({', '.join(f'{v} {k}' for k, v in sorted(roles.items()))})"
        f"  signatures={inp.summary.get('signatures')}"
    )
    lines.append("")
    lines.append("LATTICE — planted at production rungs (source = scheduler orientation)")
    lines.append(f"{'cell':52} {'rung':5} {'b':>3} {'N':>3}  {'rec':4} {'winner':28} ladder")
    lat = sorted(
        (o for o in outs if o.kind == "lattice" and o.role == "planted"),
        key=lambda o: (o.cell, o.rung or ""),
    )
    for o in lat:
        rec = {"recovered": "yes", "missed": "MISS", "class_mismatch": "CLS"}.get(
            o.status, o.status
        )
        lines.append(
            f"{o.cell:52} {o.rung or '-':5} {o.bias_size or 0:>3} "
            f"{o.signature_count:>3}  {rec:4} {o.winner or '—':28} {o.ladder_cells}"
        )
    missed = [o for o in lat if o.status == "missed"]
    lines.append(
        f"planted {len(lat) - len(missed)}/{len(lat)} "
        f"(allowed misses ≤ {MISS_ALLOWANCE[inp.subset]})  misses: "
        + (", ".join(f"{o.cell}:{o.rung}" for o in missed) or "none")
    )
    for role, name in (("control", "controls"), ("negative_gate", "negative gate wrong_pubkey")):
        sel = [o for o in outs if o.role == role]
        rec = sum(o.status == "fp" for o in sel)
        full = sum(o.attempts_run == o.ladder_cells for o in sel)
        leaks = sum(o.status == "leak" for o in sel)
        lines.append(
            f"{name} ({len(sel)}): recovered {rec}  full ladder run {full}/{len(sel)}"
            f"  signing-key leaks {leaks}"
        )
    infos = [o for o in outs if o.role == "info"]
    if infos:
        rec = sum(o.status == "info_recovered" for o in infos)
        lines.append(
            f"info: low-s common prefix/suffix on normalized source: {rec}/{len(infos)} "
            "recovered (expected 0)"
        )
    lines.append("")
    lines.append("ALGEBRAIC (Go ingest checks, Bloom+BSGS, reuse component solver)")
    lines.append(f"{'cell':40} {'planted':>7} {'rec':>4} {'wrong':>5}  detectors")
    for r in rows:
        if r.kind == "algebraic":
            lines.append(f"{r.cell:40} {r.planted:>7} {r.recovered:>4} {r.wrong:>5}  {r.detectors}")
    ctrl = [o for o in outs if o.kind == "algebraic" and o.role == "control"]
    lines.append(f"algebraic controls {len(ctrl)}: recovered {sum(o.status == 'fp' for o in ctrl)}")
    s = inp.summary
    lines.append(
        f"reuse: {s.get('reuse_components')} components, stuck {s.get('reuse_stuck')}, "
        f"bloom hits {s.get('bloom_probe_hits')} confirmed {s.get('bloom_confirmed')}"
    )
    lines.append("")
    lines.extend(info)
    for f in verdict.failures:
        lines.append(f"FAIL {f}")
    return "\n".join(lines)


def info_lines(outs: list[KeyOutcome]) -> list[str]:
    noprod = sorted({o.cell for o in outs if o.cell in plants.NO_PRODUCTION_SOURCE})
    if not noprod:
        return []
    return [
        f"info: {len(noprod)} cells have no production source (raw secp256k1, "
        "normalized P-curves) — tested anyway"
    ]


def report_json(outs: list[KeyOutcome], rows: list[Row], verdict: Verdict, inp: _Inputs) -> dict:
    return {
        "schema": REPORT_SCHEMA,
        "subset": inp.subset,
        "outcomes": {o.key_id: o.status for o in outs},
        "keys": [asdict(o) for o in outs],
        "rows": [asdict(r) for r in rows],
        "summary": inp.summary,
        "verdict": asdict(verdict),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    for name in (
        "dataset",
        "labels",
        "algebraic",
        "jobs",
        "lattice",
        "report-out",
    ):
        ap.add_argument(f"--{name}", type=Path, required=True)
    a = ap.parse_args(argv)
    outs, rows, verdict, inp = score(a.dataset, a.labels, a.algebraic, a.lattice, a.jobs)
    info = info_lines(outs)
    print(render(outs, rows, verdict, inp, info))
    a.report_out.write_text(json.dumps(report_json(outs, rows, verdict, inp), indent=1) + "\n")
    print(f"SCORE: {'PASS' if verdict.passed else 'FAIL'}")
    return 0 if verdict.passed else 1


if __name__ == "__main__":
    sys.exit(main())
