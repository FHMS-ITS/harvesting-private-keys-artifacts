#!/usr/bin/env python

from __future__ import annotations

import json
import random
from pathlib import Path

from ecdsa import (
    BRAINPOOLP256r1,
    BRAINPOOLP384r1,
    BRAINPOOLP512r1,
    NIST256p,
    NIST384p,
    NIST521p,
    SECP256k1,
)
from ecdsa.keys import SigningKey

from biased_nonces.ecdsa_hnp import ECDSA, solve_ecdsa_hnp
from biased_nonces.schnorr_hnp import Schnorr, solve_schnorr_hnp
from biased_nonces.solvers import LLL, BKZUSVPSolver, Flatter, USVPSolver
from biased_nonces.utils import BiasPosition, BiasType, NonceBias

OUT = Path(__file__).resolve().parent / "corpus.jsonl"

CURVES = {
    "SECP256K1": SECP256k1,
    "SECP256R1": NIST256p,
    "SECP384R1": NIST384p,
    "SECP521R1": NIST521p,
    "BRAINPOOLP256R1": BRAINPOOLP256r1,
    "BRAINPOOLP384R1": BRAINPOOLP384r1,
    "BRAINPOOLP512R1": BRAINPOOLP512r1,
}

POS = {"prefix": BiasPosition.PREFIX, "suffix": BiasPosition.SUFFIX}
TYP = {"zero": BiasType.ZERO, "common": BiasType.COMMON}


def make_solver(reduction: str, params: dict):
    if reduction == "flatter":
        if "rhf" in params:
            return USVPSolver(Flatter(threads=1, rhf=params["rhf"]))
        return USVPSolver(Flatter(threads=1))
    if reduction == "lll":
        return USVPSolver(LLL(delta=params["delta"], eta=params["eta"]))
    if reduction == "bkz":
        return BKZUSVPSolver(block_size=params["block_size"], max_loops=params["max_loops"])
    raise ValueError(f"unknown reduction {reduction}")


def sig_json(sig, baselen):
    h, r, s = sig.hrs
    return {
        "h": h.to_bytes(baselen, "big").hex(),
        "r": r.to_bytes(baselen, "big").hex(),
        "s": s.to_bytes(baselen, "big").hex(),
    }


def gen_ecdsa(idx, curve_name, bias_pos, bias_type, size, count, centering, elim, reduction, rparams):
    random.seed(1000 + idx)
    curve = CURVES[curve_name]
    ec = ECDSA(curve)
    bias = NonceBias(curve, size, POS[bias_pos], TYP[bias_type])
    sk = SigningKey.generate(curve=curve)
    key = int(sk.privkey.secret_multiplier)
    samples = ec.sample(count, bias, signing_key=sk)
    solver = make_solver(reduction, rparams)
    recovered = solve_ecdsa_hnp(samples, solver, bias, centering=centering, eliminate_alpha=elim)
    if recovered is None or int(recovered.privkey.secret_multiplier) != key:
        raise RuntimeError(f"cell {idx} (ecdsa {curve_name} {bias_type}-{bias_pos}) did not recover")
    baselen = curve.baselen
    return {
        "curve": curve_name,
        "algo": "ECDSA",
        "bias_type": bias_type,
        "bias_position": bias_pos,
        "bias_size": size,
        "signature_count": count,
        "centering": centering,
        "eliminate_alpha": elim,
        "reduction": reduction,
        "reduction_params": rparams,
        "pubkey": samples.verifying_key.to_string("compressed").hex(),
        "sigs": [sig_json(s, baselen) for s in samples.sigs],
        "expected_outcome": "success",
        "expected_recovered_key": key.to_bytes(baselen, "big").hex(),
    }


def gen_schnorr(idx, bias_pos, bias_type, size, count, centering, elim, reduction, rparams):
    random.seed(5000 + idx)
    sc = Schnorr()
    bias = NonceBias(SECP256k1, size, POS[bias_pos], TYP[bias_type])
    sk = SigningKey.generate(curve=SECP256k1)
    samples = sc.sample(count, bias, signing_key=sk)
    key = int(samples._signing_key.privkey.secret_multiplier)  # noqa: SLF001
    solver = make_solver(reduction, rparams)
    recovered = solve_schnorr_hnp(samples, solver, bias, centering=centering, eliminate_alpha=elim)
    if recovered is None or int(recovered.privkey.secret_multiplier) != key:
        raise RuntimeError(f"cell {idx} (schnorr {bias_type}-{bias_pos}) did not recover")
    baselen = SECP256k1.baselen
    return {
        "curve": "SECP256K1",
        "algo": "SCHNORR",
        "bias_type": bias_type,
        "bias_position": bias_pos,
        "bias_size": size,
        "signature_count": count,
        "centering": centering,
        "eliminate_alpha": elim,
        "reduction": reduction,
        "reduction_params": rparams,
        "pubkey_x": int(samples.q_x).to_bytes(baselen, "big").hex(),
        "sigs": [sig_json(s, baselen) for s in samples.sigs],
        "expected_outcome": "success",
        "expected_recovered_key": key.to_bytes(baselen, "big").hex(),
    }


def main():
    flatter = ("flatter", {})
    lll = ("lll", {"delta": 0.99, "eta": 0.501})
    bkz = ("bkz", {"block_size": 8, "max_loops": 1, "precision": 128})
    entries = []
    idx = 0

    for bt in ("zero", "common"):
        for bp in ("prefix", "suffix"):
            for centering in (True, False):
                for elim in (True, False):
                    entries.append(
                        gen_ecdsa(idx, "SECP256K1", bp, bt, 100, 6, centering, elim, *flatter)
                    )
                    idx += 1

    half = {
        "SECP256K1": 120,
        "SECP256R1": 120,
        "SECP384R1": 190,
        "SECP521R1": 260,
        "BRAINPOOLP256R1": 120,
        "BRAINPOOLP384R1": 190,
        "BRAINPOOLP512R1": 250,
    }
    for cname in CURVES:
        entries.append(gen_ecdsa(idx, cname, "prefix", "zero", half[cname], 6, True, True, *flatter))
        idx += 1

    for bt in ("zero", "common"):
        for bp in ("prefix", "suffix"):
            entries.append(gen_schnorr(idx, bp, bt, 100, 6, True, True, *flatter))
            idx += 1

    for bp in ("prefix", "suffix"):
        entries.append(gen_ecdsa(idx, "SECP256K1", bp, "zero", 100, 6, True, True, *lll))
        idx += 1

    for bp in ("prefix", "suffix"):
        entries.append(gen_ecdsa(idx, "SECP256K1", bp, "zero", 60, 8, True, True, *bkz))
        idx += 1
    entries.append(gen_ecdsa(idx, "SECP256K1", "prefix", "common", 60, 9, True, True, *bkz))
    idx += 1

    with OUT.open("w") as f:
        for e in entries:
            f.write(json.dumps(e, separators=(",", ":"), sort_keys=True) + "\n")
    print(f"wrote {len(entries)} parity entries to {OUT}")


if __name__ == "__main__":
    main()
