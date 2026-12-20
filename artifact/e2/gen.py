"""E2 dataset generator: a blind, deterministic dataset (dataset.jsonl) plus its secret labels
(labels.jsonl). Every signature is genuine and verified; every planted nonce is checked against
its class predicate; every control is checked not to carry any bias its own ladder schedules.
Nothing is written unless every self-check passes."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from artifact.e2 import plants
from artifact.e2.plants import BIAS_CLASSES, BiasClass, DetRng, Message, Sig
from scripts.backfill_estimate import feasible as feas

DATASET_SCHEMA = "bn.ae.e2-dataset/v1"
LABELS_SCHEMA = "bn.ae.e2-labels/v1"


@dataclass
class KeyRecord:
    dataset: dict
    label: dict
    rs: list[tuple[str, str, str | None]] = field(default_factory=list)


@dataclass(frozen=True)
class PlannedSig:
    k: int
    msg: Message
    tag: str | None


def key_id(seed: int, label: str) -> str:
    return hashlib.sha256(b"e2-key-id" + seed.to_bytes(8, "big") + label.encode()).hexdigest()[:16]


@cache
def _config(path: str) -> feas.Config:
    return feas.Config.load_path(path)


def _sig_json(s: Sig) -> dict:
    out: dict = {"r": s.r.hex(), "s": s.s.hex(), "msg_hash": s.msg_hash.hex()}
    if s.m is not None:
        out["metadata"] = {"m": s.m.hex()}
    if s.eddsa_nonce_hash is not None:
        out["eddsa_nonce_hash"] = s.eddsa_nonce_hash.hex()
    return out


def _record(
    seed: int,
    label: str,
    unit: plants.Unit,
    role: str,
    cell: str,
    expect: str,
    pub: bytes,
    sigs: list[Sig],
    tags: list[str | None],
    private_key: bytes,
    signing_key: bytes | None = None,
    group: str | None = None,
    offset: int | None = None,
) -> KeyRecord:
    kid = key_id(seed, label)
    ds = {
        "key_id": kid,
        "curve": unit.curve,
        "algo": unit.algo,
        "source": unit.source,
        "pubkey": pub.hex(),
        "signatures": [_sig_json(s) for s in sigs],
    }
    lab = {
        "key_id": kid,
        "role": role,
        "kind": unit.kind,
        "cell": cell,
        "rung": unit.rung if role != "control" else None,
        "bias_size": unit.bias if role != "control" else None,
        "bias_offset": offset,
        "signature_count": len(sigs),
        "group": group,
        "expect": expect,
        "private_key": private_key.hex(),
        "signing_key": signing_key.hex() if signing_key is not None else None,
    }
    rs = [(unit.curve, s.r.hex(), t) for s, t in zip(sigs, tags, strict=True)]
    return KeyRecord(ds, lab, rs)


def _check_stored(curve: str, k: int, s: Sig) -> None:
    n = plants.order(curve)
    if s.k_stored not in (k % n, (n - k) % n):
        raise AssertionError(f"stored nonce is neither k nor n-k on {curve}")


def _sign_all(unit: plants.Unit, d: int, planned: list[PlannedSig]) -> list[Sig]:
    out = []
    for p in planned:
        s = plants.sign(unit.curve, unit.algo, d, p.k, p.msg, normalized=unit.signer_normalized)
        _check_stored(unit.curve, p.k, s)
        out.append(s)
    return out


def _offset_grid(cfg: feas.Config, unit: plants.Unit, b: int) -> list[int]:
    rc = cfg.resolve(unit.curve, unit.algo)
    loss = plants.class_loss(cfg, unit.curve, unit.algo, unit.cls or "")
    nb = plants.nbits(unit.curve)
    grid = list(range(rc.offset_step, nb - loss.min_bias, rc.offset_step))
    usable = [o for o in grid if o + b <= nb - 1]
    if not usable:
        raise ValueError(f"no offset fits b={b} on {unit.curve}")
    return usable


def _check_control_ladder(cfg: feas.Config, unit: plants.Unit, sigs: list[Sig]) -> int:
    rc = cfg.resolve(unit.curve, unit.algo)
    cells = feas.feasible(rc, unit.source_normalized, 0, len(sigs))
    ks = [s.k_stored for s in sigs]
    for c in cells:
        bt = "zero" if c.bias_type == feas.BIAS_TYPE_ZERO else "common"
        if c.bias_position == feas.BIAS_POSITION_PREFIX:
            pos, off = "prefix", None
        elif c.bias_position == feas.BIAS_POSITION_SUFFIX:
            pos, off = "suffix", None
        else:
            pos, off = "offset", c.bias_position - feas.POSITION_OFFSET_BASE
        bc = BiasClass("ladder", bt, pos, unit.source_normalized)
        if plants.all_share_window(unit.curve, bc, c.bias_size, off, ks[: c.signature_count]):
            raise AssertionError(f"control on {unit.cell} carries ladder cell {c}")
    return len(cells)


def _lattice_unit(seed: int, index: int, unit: plants.Unit, cfg: feas.Config) -> list[KeyRecord]:
    rng = DetRng(seed, f"unit:{index}")
    n = plants.order(unit.curve)
    label = f"unit:{index}"
    if unit.role == "control":
        d = rng.randrange(1, n)
        planned = [
            PlannedSig(rng.randrange(1, n), plants.draw_message(unit.curve, unit.algo, rng), None)
            for _ in range(unit.count)
        ]
        sigs = _sign_all(unit, d, planned)
        _check_control_ladder(cfg, unit, sigs)
        return [
            _record(
                seed,
                label,
                unit,
                "control",
                unit.cell,
                unit.expect,
                plants.pubkey(unit.curve, unit.algo, d),
                sigs,
                [None] * len(sigs),
                plants.recovered_key(unit.curve, unit.algo, d),
            )
        ]
    if unit.cls is None or unit.bias is None:
        raise ValueError(f"lattice unit {unit.cell} without class/bias")
    bc = BIAS_CLASSES[unit.cls]
    b = unit.bias
    offset = None
    if bc.position == "offset":
        grid = _offset_grid(cfg, unit, b)
        offset = grid[rng.randbelow(len(grid))]
    d = rng.randrange(1, n)
    fixed = plants.fixed_value(bc, b, rng)
    planned = []
    for _ in range(unit.count):
        k = plants.sample_nonce(unit.curve, bc, b, offset, fixed, rng)
        if plants.window_value(unit.curve, bc, b, offset, k) != fixed:
            raise AssertionError(f"planted nonce misses its predicate on {unit.cell}")
        planned.append(PlannedSig(k, plants.draw_message(unit.curve, unit.algo, rng), None))
    pub_d = d
    signing_key = None
    if unit.role == "negative_gate":
        d2 = rng.randrange(1, n)
        sigs = []
        for p in planned:
            s = plants.sign_cross_bound(
                unit.curve, unit.algo, d, p.k, p.msg, d2, normalized=unit.signer_normalized
            )
            _check_stored(unit.curve, p.k, s)
            sigs.append(s)
        signing_key = plants.recovered_key(unit.curve, unit.algo, d)
        pub_d = d2
    else:
        sigs = _sign_all(unit, d, planned)
    return [
        _record(
            seed,
            label,
            unit,
            unit.role,
            unit.cell,
            unit.expect,
            plants.pubkey(unit.curve, unit.algo, pub_d),
            sigs,
            [None] * len(sigs),
            plants.recovered_key(unit.curve, unit.algo, pub_d),
            signing_key,
            offset=offset,
        )
    ]


def _uniform(unit: plants.Unit, rng: DetRng) -> PlannedSig:
    n = plants.order(unit.curve)
    return PlannedSig(rng.randrange(1, n), plants.draw_message(unit.curve, unit.algo, rng), None)


def _degenerate(unit: plants.Unit, cls: str, d: int, rng: DetRng) -> PlannedSig:
    msg = plants.draw_message(unit.curve, unit.algo, rng)
    d_t, h_t, qx_t, qy_t = plants.degenerate_targets(unit.curve, unit.algo, d, msg)
    if cls == "small_nonce":
        k = rng.randrange(plants.SMALL_NONCE_LO, 1 << plants.SMALL_NONCE_BITS)
    else:
        k = {"k_eq_d": d_t, "k_eq_h": h_t, "k_eq_qx": qx_t, "k_eq_qy": qy_t}[cls]
    if k == 0:
        raise ValueError(f"degenerate target 0 for {cls} on {unit.curve}")
    return PlannedSig(k, msg, None)


def _check_algebraic_control(unit: plants.Unit, d: int, planned: list[PlannedSig]) -> None:
    n = plants.order(unit.curve)
    for p in planned:
        targets = set(plants.degenerate_targets(unit.curve, unit.algo, d, p.msg))
        if p.k in targets or (n - p.k) % n in targets:
            raise AssertionError(f"algebraic control on {unit.cell} has a degenerate nonce")
        if min(p.k, n - p.k) < 1 << plants.SMALL_NONCE_BITS:
            raise AssertionError(f"algebraic control on {unit.cell} has a small nonce")


def _algebraic_unit(seed: int, index: int, unit: plants.Unit) -> list[KeyRecord]:
    rng = DetRng(seed, f"unit:{index}")
    n = plants.order(unit.curve)
    cls = unit.cls or ""
    tag = f"u{index}"
    keys: list[tuple[int, list[PlannedSig]]] = []
    if cls == "dup_nonce":
        d = rng.randrange(1, n)
        shared = rng.randrange(1, n)
        sigs = [_uniform(unit, rng) for _ in range(4)]
        for i in (0, 2):
            sigs[i] = PlannedSig(shared, sigs[i].msg, f"{tag}:dup")
        keys.append((d, sigs))
    elif cls in plants.SINGLE_CLASSES:
        d = rng.randrange(1, n)
        sigs = [_uniform(unit, rng) for _ in range(3)]
        sigs[rng.randbelow(3)] = _degenerate(unit, cls, d, rng)
        keys.append((d, sigs))
    else:
        ds = [rng.randrange(1, n) for _ in range(unit.keys)]
        k1, k2, k3 = (rng.randrange(1, n) for _ in range(3))

        def sh(k: int, name: str) -> PlannedSig:
            return PlannedSig(k, plants.draw_message(unit.curve, unit.algo, rng), f"{tag}:{name}")

        if cls == "xkey_lever":
            a_kd = _degenerate(unit, "k_eq_d", ds[0], rng)
            layout = [
                [sh(k1, "k1"), a_kd, _uniform(unit, rng)],
                [sh(k1, "k1"), _uniform(unit, rng)],
                [_uniform(unit, rng), sh(k1, "k1")],
            ]
        elif cls == "xkey_cycle2":
            layout = [[sh(k1, "k1"), sh(k2, "k2")], [sh(k2, "k2"), sh(k1, "k1")]]
        elif cls == "xkey_cycle3":
            layout = [
                [sh(k1, "k1"), sh(k3, "k3")],
                [sh(k1, "k1"), sh(k2, "k2")],
                [sh(k2, "k2"), sh(k3, "k3")],
            ]
        elif cls == "xkey_acyclic":
            layout = [[sh(k1, "k1"), _uniform(unit, rng)], [_uniform(unit, rng), sh(k1, "k1")]]
        else:
            raise ValueError(f"unknown algebraic class {cls!r}")
        keys = list(zip(ds, layout, strict=True))

    group = f"{unit.cell}#{index}" if len(keys) > 1 else None
    out = []
    for j, (d, planned) in enumerate(keys):
        label = f"unit:{index}:{j}"
        if unit.role == "negative_gate":
            d2 = rng.randrange(1, n)
            sigs = []
            for p in planned:
                s = plants.sign_cross_bound(
                    unit.curve, unit.algo, d, p.k, p.msg, d2, normalized=unit.signer_normalized
                )
                _check_stored(unit.curve, p.k, s)
                sigs.append(s)
            out.append(
                _record(
                    seed,
                    label,
                    unit,
                    unit.role,
                    unit.cell,
                    unit.expect,
                    plants.pubkey(unit.curve, unit.algo, d2),
                    sigs,
                    [p.tag for p in planned],
                    plants.recovered_key(unit.curve, unit.algo, d2),
                    plants.recovered_key(unit.curve, unit.algo, d),
                )
            )
            continue
        sigs = _sign_all(unit, d, planned)
        out.append(
            _record(
                seed,
                label,
                unit,
                "planted",
                unit.cell,
                unit.expect,
                plants.pubkey(unit.curve, unit.algo, d),
                sigs,
                [p.tag for p in planned],
                plants.recovered_key(unit.curve, unit.algo, d),
                group=group,
            )
        )
        crng = DetRng(seed, f"unit:{index}:{j}:control")
        cd = crng.randrange(1, n)
        cplanned = [_uniform(unit, crng) for _ in planned]
        _check_algebraic_control(unit, cd, cplanned)
        csigs = _sign_all(unit, cd, cplanned)
        out.append(
            _record(
                seed,
                f"{label}:control",
                unit,
                "control",
                f"control:{unit.cell}",
                "no_recover",
                plants.pubkey(unit.curve, unit.algo, cd),
                csigs,
                [None] * len(csigs),
                plants.recovered_key(unit.curve, unit.algo, cd),
            )
        )
    return out


def gen_unit(seed: int, index: int, unit: plants.Unit, config: str) -> list[KeyRecord]:
    if unit.kind == "lattice":
        return _lattice_unit(seed, index, unit, _config(config))
    return _algebraic_unit(seed, index, unit)


def check_collisions(records: list[KeyRecord]) -> None:
    seen: dict[tuple[str, str], str | None] = {}
    for rec in records:
        for curve, r, tag in rec.rs:
            key = (curve, r)
            if key in seen and (tag is None or seen[key] != tag):
                raise AssertionError(f"unplanned r collision on {curve}: {r[:16]}…")
            seen[key] = tag


def generate(config: Path, seed: int, subset: str, procs: int) -> tuple[list[KeyRecord], str]:
    cfg_bytes = config.read_bytes()
    cfg = feas.Config.load_bytes(cfg_bytes)
    units = plants.units(cfg, subset)
    with ProcessPoolExecutor(max_workers=procs) as pool:
        futures = [pool.submit(gen_unit, seed, i, u, str(config)) for i, u in enumerate(units)]
        records = [r for f in futures for r in f.result()]
    ids = [r.dataset["key_id"] for r in records]
    if len(set(ids)) != len(ids):
        raise AssertionError("key id collision")
    pubs = [(r.dataset["curve"], r.dataset["pubkey"]) for r in records]
    if len(set(pubs)) != len(pubs):
        raise AssertionError("pubkey collision")
    check_collisions(records)
    DetRng(seed, "order").shuffle(records)
    return records, hashlib.sha256(cfg_bytes).hexdigest()


def _dump(obj: dict) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)


def write(
    records: list[KeyRecord], seed: int, subset: str, cfg_sha: str, dataset: Path, labels: Path
) -> str:
    header = {
        "schema": DATASET_SCHEMA,
        "seed": seed,
        "subset": subset,
        "config_sha256": cfg_sha,
        "small_nonce_bits": plants.SMALL_NONCE_BITS,
        "sources": list(plants.SOURCES),
        "keys": len(records),
    }
    text = "".join(_dump(x) + "\n" for x in [header] + [r.dataset for r in records])
    data = text.encode()
    sha = hashlib.sha256(data).hexdigest()
    lab = {"schema": LABELS_SCHEMA, "seed": seed, "dataset_sha256": sha}
    ltext = "".join(_dump(x) + "\n" for x in [lab] + [r.label for r in records])
    dataset.write_bytes(data)
    labels.write_text(ltext)
    return sha


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--subset", choices=("full", "smoke"), required=True)
    ap.add_argument("--procs", type=int, required=True)
    ap.add_argument("--out-dataset", type=Path, required=True)
    ap.add_argument("--out-labels", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.procs < 1:
        ap.error("--procs must be >= 1")
    records, cfg_sha = generate(a.config, a.seed, a.subset, a.procs)
    sha = write(records, a.seed, a.subset, cfg_sha, a.out_dataset, a.out_labels)
    sigs = sum(len(r.dataset["signatures"]) for r in records)
    roles: dict[str, int] = {}
    for r in records:
        roles[r.label["role"]] = roles.get(r.label["role"], 0) + 1
    print(f"keys={len(records)} signatures={sigs} roles={roles} dataset_sha256={sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
