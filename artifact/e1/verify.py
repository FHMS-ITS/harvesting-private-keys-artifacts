import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path

import ecdsa
import ecdsa.ecdsa
from Crypto.Signature import eddsa
from ecdsa.ellipticcurve import INFINITY, PointJacobi

ECDSA_CURVES: dict[str, ecdsa.curves.Curve] = {
    "CURVE_SECP256K1": ecdsa.SECP256k1,
    "CURVE_SECP256R1": ecdsa.NIST256p,
    "CURVE_SECP384R1": ecdsa.NIST384p,
    "CURVE_SECP521R1": ecdsa.NIST521p,
}
FIELD_WIDTH: dict[str, int] = {
    "CURVE_SECP256K1": 32,
    "CURVE_SECP256R1": 32,
    "CURVE_SECP384R1": 48,
    "CURVE_SECP521R1": 66,
    "CURVE_EDWARDS25519": 32,
    "CURVE_EDWARDS448": 57,
}
ED25519_L = 2**252 + 27742317777372353535851937790883648493
ED448_L = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
VALID_PAIRS = {("ALGO_ECDSA", c) for c in ECDSA_CURVES} | {
    ("ALGO_SCHNORR", "CURVE_SECP256K1"),
    ("ALGO_EDDSA", "CURVE_EDWARDS25519"),
    ("ALGO_EDDSA", "CURVE_EDWARDS448"),
}


class LoadError(ValueError):
    pass


@dataclass(frozen=True)
class EmittedSig:
    source: str
    curve: str
    algo: str
    pubkey: bytes
    r: bytes
    s: bytes
    msg_hash: bytes
    eddsa_nonce_hash: bytes
    metadata: Mapping[str, str]

    def identity(self) -> tuple[str, str, str, bytes, bytes, bytes]:
        return (self.source, self.curve, self.algo, self.pubkey, self.r, self.s)


@dataclass(frozen=True)
class PlantedSig:
    source: str
    curve: str
    algo: str
    pubkey: bytes
    r: bytes
    s: bytes
    msg_hash: bytes | None
    kind: str
    expect: str
    drop_reason: str | None
    truth: str
    ref: Mapping[str, str]

    def identity(self) -> tuple[str, str, str, bytes, bytes, bytes]:
        return (self.source, self.curve, self.algo, self.pubkey, self.r, self.s)


@dataclass(frozen=True)
class ExpectedRow:
    id: str
    label: str
    source: str
    algo: str
    curves: tuple[str, ...]
    keys: int
    signatures: int
    keys_ge2: int
    kinds: Mapping[str, int]
    reported_drops: Mapping[str, int]
    inferred_drops: Mapping[str, int]

    def covers(self, source: str, algo: str, curve: str) -> bool:
        return self.source == source and self.algo == algo and curve in self.curves


@dataclass(frozen=True)
class NotCovered:
    label: str
    why: str


@dataclass(frozen=True)
class Expected:
    seed: str
    rows: tuple[ExpectedRow, ...]
    not_covered: tuple[NotCovered, ...]


@dataclass(frozen=True)
class SourceSpec:
    source: str
    check: str
    reported_reasons: frozenset[str]
    meta_keys: frozenset[str]


@dataclass
class RowResult:
    row: ExpectedRow
    check: str
    planted: int = 0
    emitted: int = 0
    checked_ok: int = 0
    verify_failures: list[str] = field(default_factory=list)
    missing: int = 0
    extra: int = 0
    hash_mismatch: int = 0
    meta_mismatch: int = 0
    keys: int = 0
    signatures: int = 0
    keys_ge2: int = 0
    kinds: dict[str, int] = field(default_factory=dict)
    planted_reported: dict[str, int] = field(default_factory=dict)
    planted_inferred: dict[str, int] = field(default_factory=dict)
    inferred_present: int = 0
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


@dataclass
class SourceResult:
    source: str
    rows: list[RowResult]
    reported: dict[str, int]
    planted_reported: dict[str, int]
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems and all(r.ok for r in self.rows)


def _hex(value: object, where: str, name: str, width: int | None) -> bytes:
    if not isinstance(value, str):
        raise LoadError(f"{where}: {name} must be a hex string, got {value!r}")
    if value != value.lower():
        raise LoadError(f"{where}: {name} must be lowercase hex")
    try:
        b = bytes.fromhex(value)
    except ValueError as exc:
        raise LoadError(f"{where}: {name} is not hex: {exc}") from exc
    if width is not None and len(b) != width:
        raise LoadError(f"{where}: {name} is {len(b)} bytes, want {width}")
    return b


def _exact_keys(obj: object, keys: set[str], where: str) -> dict[str, object]:
    if not isinstance(obj, dict):
        raise LoadError(f"{where}: expected a JSON object, got {type(obj).__name__}")
    got = set(obj)
    if got != keys:
        missing = sorted(keys - got)
        unknown = sorted(got - keys)
        raise LoadError(f"{where}: missing keys {missing}, unknown keys {unknown}")
    return obj


def _str_map(obj: object, where: str) -> dict[str, str]:
    if not isinstance(obj, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in obj.items()
    ):
        raise LoadError(f"{where}: expected an object of string values, got {obj!r}")
    return dict(obj)


def _check_pair(algo: object, curve: object, where: str) -> tuple[str, str]:
    if (algo, curve) not in VALID_PAIRS:
        raise LoadError(f"{where}: unsupported algo/curve pair {algo!r}/{curve!r}")
    assert isinstance(algo, str) and isinstance(curve, str)
    return algo, curve


def _pubkey_width(algo: str, curve: str) -> int:
    fw = FIELD_WIDTH[curve]
    if algo == "ALGO_ECDSA":
        return fw + 1
    return fw


def _json_lines(path: Path) -> Iterable[tuple[str, object]]:
    with path.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            where = f"{path}:{lineno}"
            if not line.strip():
                raise LoadError(f"{where}: empty line")
            try:
                yield where, json.loads(line)
            except json.JSONDecodeError as exc:
                raise LoadError(f"{where}: invalid JSON: {exc}") from exc


CAPTURE_KEYS = {"source", "curve", "algo", "pubkey", "pubkey_metadata", "signatures"}
CAPTURE_SIG_KEYS = {"msg_hash", "r", "s", "eddsa_nonce_hash", "metadata"}
MANIFEST_KEYS = {
    "source", "curve", "algo", "pubkey", "r", "s", "msg_hash", "kind", "expect",
    "drop_reason", "truth", "ref",
}  # fmt: skip


def load_capture(path: Path) -> list[EmittedSig]:
    out: list[EmittedSig] = []
    for where, obj in _json_lines(path):
        rec = _exact_keys(obj, CAPTURE_KEYS, where)
        algo, curve = _check_pair(rec["algo"], rec["curve"], where)
        source = rec["source"]
        if not isinstance(source, str) or not source:
            raise LoadError(f"{where}: source must be a non-empty string")
        _str_map(rec["pubkey_metadata"], f"{where}: pubkey_metadata")
        pubkey = _hex(rec["pubkey"], where, "pubkey", _pubkey_width(algo, curve))
        sigs = rec["signatures"]
        if not isinstance(sigs, list) or not sigs:
            raise LoadError(f"{where}: signatures must be a non-empty list")
        fw = FIELD_WIDTH[curve]
        for i, sobj in enumerate(sigs):
            sw = f"{where}: signatures[{i}]"
            sig = _exact_keys(sobj, CAPTURE_SIG_KEYS, sw)
            nonce_width = fw if algo == "ALGO_EDDSA" else 0
            out.append(
                EmittedSig(
                    source=source,
                    curve=curve,
                    algo=algo,
                    pubkey=pubkey,
                    r=_hex(sig["r"], sw, "r", fw),
                    s=_hex(sig["s"], sw, "s", fw),
                    msg_hash=_hex(sig["msg_hash"], sw, "msg_hash", fw),
                    eddsa_nonce_hash=_hex(
                        sig["eddsa_nonce_hash"], sw, "eddsa_nonce_hash", nonce_width
                    ),
                    metadata=_str_map(sig["metadata"], f"{sw}: metadata"),
                )
            )
    return out


def load_manifest(path: Path) -> list[PlantedSig]:
    out: list[PlantedSig] = []
    for where, obj in _json_lines(path):
        rec = _exact_keys(obj, MANIFEST_KEYS, where)
        algo, curve = _check_pair(rec["algo"], rec["curve"], where)
        source, kind, expect, truth = rec["source"], rec["kind"], rec["expect"], rec["truth"]
        for name, v in (("source", source), ("kind", kind)):
            if not isinstance(v, str) or not v:
                raise LoadError(f"{where}: {name} must be a non-empty string")
        if expect not in ("emit", "drop"):
            raise LoadError(f"{where}: expect must be emit|drop, got {expect!r}")
        if truth not in ("generated", "external-sig"):
            raise LoadError(f"{where}: truth must be generated|external-sig, got {truth!r}")
        drop_reason = rec["drop_reason"]
        if expect == "drop":
            if not isinstance(drop_reason, str) or not drop_reason:
                raise LoadError(f"{where}: a drop needs a drop_reason")
        elif drop_reason is not None:
            raise LoadError(f"{where}: drop_reason must be null for expect=emit")
        fw = FIELD_WIDTH[curve]
        strict = expect == "emit"
        pubkey = _hex(
            rec["pubkey"], where, "pubkey", _pubkey_width(algo, curve) if strict else None
        )
        r = _hex(rec["r"], where, "r", fw if strict else None)
        s = _hex(rec["s"], where, "s", fw if strict else None)
        msg_hash: bytes | None
        if truth == "external-sig":
            if rec["msg_hash"] is not None:
                raise LoadError(f"{where}: external-sig rows carry msg_hash null")
            msg_hash = None
        else:
            msg_hash = _hex(rec["msg_hash"], where, "msg_hash", fw if strict else None)
        out.append(
            PlantedSig(
                source=source,
                curve=curve,
                algo=algo,
                pubkey=pubkey,
                r=r,
                s=s,
                msg_hash=msg_hash,
                kind=kind,
                expect=expect,
                drop_reason=drop_reason,
                truth=truth,
                ref=_str_map(rec["ref"], f"{where}: ref"),
            )
        )
    return out


def _int_map(obj: object, where: str) -> dict[str, int]:
    if not isinstance(obj, dict) or not all(
        isinstance(k, str) and type(v) is int and v >= 0 for k, v in obj.items()
    ):
        raise LoadError(f"{where}: expected an object of non-negative integers, got {obj!r}")
    return dict(obj)


ROW_KEYS = {
    "id", "label", "source", "algo", "curves", "keys", "signatures", "keys_ge2", "kinds",
    "reported_drops", "inferred_drops",
}  # fmt: skip


def load_expected(path: Path) -> Expected:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise LoadError(f"{path}: invalid JSON: {exc}") from exc
    top = _exact_keys(doc, {"schema", "seed", "rows", "not_covered"}, str(path))
    if top["schema"] != 1:
        raise LoadError(f"{path}: schema must be 1, got {top['schema']!r}")
    seed = top["seed"]
    if not isinstance(seed, str) or not seed:
        raise LoadError(f"{path}: seed must be a non-empty string")
    rows_raw = top["rows"]
    if not isinstance(rows_raw, list) or not rows_raw:
        raise LoadError(f"{path}: rows must be a non-empty list")
    rows: list[ExpectedRow] = []
    for i, robj in enumerate(rows_raw):
        where = f"{path}: rows[{i}]"
        r = _exact_keys(robj, ROW_KEYS, where)
        curves = r["curves"]
        if not isinstance(curves, list) or not curves:
            raise LoadError(f"{where}: curves must be a non-empty list")
        for c in curves:
            _check_pair(r["algo"], c, where)
        for name in ("id", "label", "source"):
            if not isinstance(r[name], str) or not r[name]:
                raise LoadError(f"{where}: {name} must be a non-empty string")
        for name in ("keys", "signatures", "keys_ge2"):
            if type(r[name]) is not int or r[name] < 0:
                raise LoadError(f"{where}: {name} must be a non-negative integer")
        rows.append(
            ExpectedRow(
                id=r["id"],
                label=r["label"],
                source=r["source"],
                algo=r["algo"],
                curves=tuple(curves),
                keys=r["keys"],
                signatures=r["signatures"],
                keys_ge2=r["keys_ge2"],
                kinds=_int_map(r["kinds"], f"{where}: kinds"),
                reported_drops=_int_map(r["reported_drops"], f"{where}: reported_drops"),
                inferred_drops=_int_map(r["inferred_drops"], f"{where}: inferred_drops"),
            )
        )
    ids = [r.id for r in rows]
    if len(set(ids)) != len(ids):
        raise LoadError(f"{path}: duplicate row ids {ids}")
    for a in rows:
        for b in rows:
            if a is not b and a.source == b.source and a.algo == b.algo:
                if set(a.curves) & set(b.curves):
                    raise LoadError(f"{path}: rows {a.id} and {b.id} overlap")
    nc_raw = top["not_covered"]
    if not isinstance(nc_raw, list):
        raise LoadError(f"{path}: not_covered must be a list")
    not_covered = []
    for i, nobj in enumerate(nc_raw):
        n = _exact_keys(nobj, {"label", "why"}, f"{path}: not_covered[{i}]")
        if not all(isinstance(n[k], str) and n[k] for k in ("label", "why")):
            raise LoadError(f"{path}: not_covered[{i}] needs non-empty label and why")
        not_covered.append(NotCovered(label=n["label"], why=n["why"]))
    return Expected(seed=seed, rows=tuple(rows), not_covered=tuple(not_covered))


_K1_CURVE = ecdsa.SECP256k1.curve
_K1_P = _K1_CURVE.p()
_K1_N = ecdsa.SECP256k1.order
_K1_G: PointJacobi = ecdsa.SECP256k1.generator


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _lift_x(x: int) -> PointJacobi | None:
    if x >= _K1_P:
        return None
    c = (pow(x, 3, _K1_P) + 7) % _K1_P
    y = pow(c, (_K1_P + 1) // 4, _K1_P)
    if pow(y, 2, _K1_P) != c:
        return None
    if y % 2 != 0:
        y = _K1_P - y
    return PointJacobi(_K1_CURVE, x, y, 1, _K1_N)


def bip340_verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pubkey) != 32:
        raise ValueError(f"BIP340 public key must be 32 bytes, got {len(pubkey)}")
    if len(sig) != 64:
        raise ValueError(f"BIP340 signature must be 64 bytes, got {len(sig)}")
    pk = _lift_x(int.from_bytes(pubkey, "big"))
    if pk is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _K1_P or s >= _K1_N:
        return False
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % _K1_N
    big_r = _K1_G * s + pk * (_K1_N - e)
    if big_r == INFINITY:
        return False
    affine = big_r.to_affine()
    if affine.y() % 2 != 0:
        return False
    return affine.x() == r


def _eddsa_check(sig: EmittedSig) -> str | None:
    m_hex = sig.metadata.get("m")
    if m_hex is None:
        return "EdDSA signature has no metadata m"
    try:
        m = bytes.fromhex(m_hex)
    except ValueError:
        return "metadata m is not hex"
    r_enc = sig.r
    a_enc = sig.pubkey
    if sig.curve == "CURVE_EDWARDS25519":
        e = int.from_bytes(hashlib.sha512(r_enc + a_enc + m).digest(), "little") % ED25519_L
        k_h = int.from_bytes(hashlib.sha512(m).digest(), "little") % ED25519_L
    else:
        dom4 = b"SigEd448" + b"\x00\x00"
        e = (
            int.from_bytes(hashlib.shake_256(dom4 + r_enc + a_enc + m).digest(114), "little")
            % ED448_L
        )
        k_h = int.from_bytes(hashlib.shake_256(m).digest(114), "little") % ED448_L
    if e != int.from_bytes(sig.msg_hash, "big"):
        return "msg_hash != H(R||A||m) mod L"
    if k_h != int.from_bytes(sig.eddsa_nonce_hash, "big"):
        return "eddsa_nonce_hash != H(m) mod L"
    try:
        key = eddsa.import_public_key(a_enc)
    except ValueError as exc:
        return f"public key does not decode: {exc}"
    try:
        eddsa.new(key, "rfc8032").verify(m, r_enc + sig.s[::-1])
    except ValueError:
        return "EdDSA signature does not verify over m"
    return None


def verify_signature(sig: EmittedSig) -> str | None:
    if sig.algo == "ALGO_ECDSA":
        curve = ECDSA_CURVES[sig.curve]
        try:
            vk = ecdsa.VerifyingKey.from_string(sig.pubkey, curve=curve)
        except (ecdsa.MalformedPointError, AssertionError) as exc:
            return f"public key does not decode: {exc}"
        pub = ecdsa.ecdsa.Public_key(curve.generator, vk.pubkey.point)
        signature = ecdsa.ecdsa.Signature(
            int.from_bytes(sig.r, "big"), int.from_bytes(sig.s, "big")
        )
        if not pub.verifies(int.from_bytes(sig.msg_hash, "big"), signature):
            return "ECDSA signature does not verify"
        return None
    if sig.algo == "ALGO_SCHNORR":
        if not bip340_verify(sig.pubkey, sig.msg_hash, sig.r + sig.s):
            return "BIP340 signature does not verify"
        return None
    if sig.algo == "ALGO_EDDSA":
        return _eddsa_check(sig)
    raise ValueError(f"unknown algo {sig.algo}")


def verify_all(sigs: list[EmittedSig], workers: int) -> list[str | None]:
    if workers < 1:
        raise ValueError(f"workers must be >= 1, got {workers}")
    if not sigs:
        return []
    if workers == 1 or len(sigs) < 64:
        return [verify_signature(s) for s in sigs]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        chunksize = max(1, len(sigs) // (workers * 4))
        return list(pool.map(verify_signature, sigs, chunksize=chunksize))


def _diff_counts(name: str, got: Mapping[str, int], want: Mapping[str, int]) -> list[str]:
    out = []
    for k in sorted(set(got) | set(want)):
        g, w = got.get(k, 0), want.get(k, 0)
        if g != w:
            out.append(f"{name} {k}: got {g}, want {w}")
    return out


def _pair_by_meta(
    spec: SourceSpec,
    planted: list[PlantedSig],
    emitted: list[tuple[EmittedSig, str | None]],
) -> list[tuple[PlantedSig, tuple[EmittedSig, str | None]]]:
    def meta_equal(p: PlantedSig, e: EmittedSig) -> bool:
        return all(e.metadata.get(k) == p.ref[k] for k in spec.meta_keys & set(p.ref))

    left = list(emitted)
    pairs = []
    unpaired = []
    for p in planted:
        j = next((i for i, (e, _) in enumerate(left) if meta_equal(p, e)), None)
        if j is None:
            unpaired.append(p)
        else:
            pairs.append((p, left.pop(j)))
    pairs += zip(unpaired, left, strict=False)
    return pairs


def compare(
    spec: SourceSpec,
    emitted: list[EmittedSig],
    verify_results: list[str | None],
    planted: list[PlantedSig],
    reported_drops: Mapping[str, int],
    rows: list[ExpectedRow],
) -> SourceResult:
    if len(verify_results) != len(emitted):
        raise ValueError("verify_results must align with emitted")
    if spec.check not in ("verify", "keymatch"):
        raise ValueError(f"unknown check {spec.check!r}")
    result = SourceResult(
        source=spec.source, rows=[], reported=dict(reported_drops), planted_reported={}
    )
    row_results = {r.id: RowResult(row=r, check=spec.check) for r in rows}
    result.rows = list(row_results.values())

    def row_of(source: str, algo: str, curve: str) -> RowResult | None:
        for rr in result.rows:
            if rr.row.covers(source, algo, curve):
                return rr
        return None

    planted_emit: dict[tuple, list[PlantedSig]] = defaultdict(list)
    for p in planted:
        rr = row_of(p.source, p.algo, p.curve)
        if p.source != spec.source:
            result.problems.append(f"manifest line for source {p.source!r} in {spec.source!r}")
            continue
        if rr is None:
            result.problems.append(f"planted {p.algo}/{p.curve} belongs to no in-scope row")
            continue
        rr.planted += 1
        if p.expect == "emit":
            planted_emit[p.identity()].append(p)
            rr.signatures += 1
            rr.kinds[p.kind] = rr.kinds.get(p.kind, 0) + 1
        else:
            assert p.drop_reason is not None
            if p.drop_reason in spec.reported_reasons:
                rr.planted_reported[p.drop_reason] = rr.planted_reported.get(p.drop_reason, 0) + 1
                result.planted_reported[p.drop_reason] = (
                    result.planted_reported.get(p.drop_reason, 0) + 1
                )
            else:
                rr.planted_inferred[p.drop_reason] = rr.planted_inferred.get(p.drop_reason, 0) + 1

    for rr in result.rows:
        per_key = Counter(
            p.pubkey
            for pl in planted_emit.values()
            for p in pl
            if rr.row.covers(p.source, p.algo, p.curve)
        )
        rr.keys = len(per_key)
        rr.keys_ge2 = sum(1 for n in per_key.values() if n >= 2)

    emitted_by_id: dict[tuple, list[tuple[EmittedSig, str | None]]] = defaultdict(list)
    for sig, vres in zip(emitted, verify_results, strict=True):
        rr = row_of(sig.source, sig.algo, sig.curve)
        if sig.source != spec.source or rr is None:
            result.problems.append(
                f"emitted {sig.source}/{sig.algo}/{sig.curve} belongs to no in-scope row"
            )
            continue
        rr.emitted += 1
        if spec.check == "verify" and vres is not None:
            rr.verify_failures.append(f"{sig.pubkey.hex()[:16]}… r={sig.r.hex()[:16]}…: {vres}")
        emitted_by_id[sig.identity()].append((sig, vres))

    for ident in set(planted_emit) | set(emitted_by_id):
        pl = planted_emit.get(ident, [])
        em = emitted_by_id.get(ident, [])
        rr = row_of(ident[0], ident[2], ident[1])
        assert rr is not None
        rr.missing += max(0, len(pl) - len(em))
        rr.extra += max(0, len(em) - len(pl))
        for p, (e, vres) in _pair_by_meta(spec, pl, em):
            good = True
            if p.truth == "generated" and p.msg_hash != e.msg_hash:
                rr.hash_mismatch += 1
                good = False
            for k in sorted(spec.meta_keys & set(p.ref)):
                if e.metadata.get(k) != p.ref[k]:
                    rr.meta_mismatch += 1
                    good = False
                    break
            if spec.check == "verify":
                good = good and vres is None
            if good:
                rr.checked_ok += 1

    inferred_ids = {
        p.identity()
        for p in planted
        if p.expect == "drop" and p.drop_reason not in spec.reported_reasons
    }
    for ident in inferred_ids:
        if ident in emitted_by_id:
            rr = row_of(ident[0], ident[2], ident[1])
            assert rr is not None
            rr.inferred_present += len(emitted_by_id[ident])

    for rr in result.rows:
        row = rr.row
        if rr.verify_failures:
            rr.problems.append(f"{len(rr.verify_failures)} independent check failure(s)")
        for name in ("missing", "extra", "hash_mismatch", "meta_mismatch", "inferred_present"):
            n = getattr(rr, name)
            if n:
                rr.problems.append(f"{name} = {n}")
        if rr.emitted == 0:
            rr.problems.append("no signature emitted")
        for name in ("keys", "signatures", "keys_ge2"):
            if getattr(rr, name) != getattr(row, name):
                rr.problems.append(
                    f"{name}: manifest {getattr(rr, name)}, expected {getattr(row, name)}"
                )
        rr.problems += _diff_counts("kind", rr.kinds, row.kinds)
        rr.problems += _diff_counts(
            "planted reported drop", rr.planted_reported, row.reported_drops
        )
        rr.problems += _diff_counts(
            "planted inferred drop", rr.planted_inferred, row.inferred_drops
        )

    result.problems += _diff_counts("reported drop", reported_drops, result.planted_reported)
    return result


@dataclass(frozen=True)
class TamperCase:
    name: str
    description: str


TAMPER_CASES = (
    TamperCase(
        "a",
        "one s bit flipped in capture and manifest -> independent check failure "
        "(keymatch sources: s flipped in capture only -> identity mismatch)",
    ),
    TamperCase("b", "one signature deleted -> missing"),
    TamperCase("c", "one signature duplicated -> extra"),
    TamperCase("d", "one msg_hash changed -> hash mismatch"),
    TamperCase("e", "one EdDSA m byte changed -> independent check failure"),
    TamperCase("f", "one reported drop count +1 -> source drop mismatch"),
)


def _flip(b: bytes, index: int) -> bytes:
    out = bytearray(b)
    out[index] ^= 0x01
    return bytes(out)


def _total(res: SourceResult, name: str) -> int:
    return sum(getattr(rr, name) for rr in res.rows)


def _verify_failures(res: SourceResult) -> int:
    return sum(len(rr.verify_failures) for rr in res.rows)


def _observed(res: SourceResult) -> str:
    counts = " ".join(
        f"{name}={_total(res, name)}"
        for name in ("missing", "extra", "hash_mismatch", "meta_mismatch")
    )
    drops = sum(1 for p in res.problems if p.startswith("reported drop "))
    return f"verify_failures={_verify_failures(res)} {counts} drop_mismatches={drops}"


def _capture_order(emitted: list[EmittedSig]) -> list[int]:
    return sorted(
        range(len(emitted)),
        key=lambda i: (emitted[i].identity(), sorted(emitted[i].metadata.items())),
    )


def self_test(
    spec: SourceSpec,
    emitted: list[EmittedSig],
    verify_results: list[str | None],
    planted: list[PlantedSig],
    reported_drops: Mapping[str, int],
    rows: list[ExpectedRow],
) -> dict[str, str]:
    base = compare(spec, emitted, verify_results, planted, reported_drops, rows)
    if not base.ok:
        raise ValueError(f"self-test needs a passing baseline for {spec.source}")
    out: dict[str, str] = {}

    def run(
        case: str,
        em: list[EmittedSig],
        vr: list[str | None],
        drops: Mapping[str, int],
        detected: Callable[[SourceResult], bool],
        pl: list[PlantedSig] = planted,
    ) -> None:
        res = compare(spec, em, vr, pl, drops, rows)
        out[case] = (
            "rejected" if not res.ok and detected(res) else f"NOT DETECTED ({_observed(res)})"
        )

    order = _capture_order(emitted)
    first = order[0]

    def without(j: int) -> tuple[list[EmittedSig], list[str | None]]:
        return emitted[:j] + emitted[j + 1 :], verify_results[:j] + verify_results[j + 1 :]

    def with_replaced(
        j: int, sig: EmittedSig, vres: str | None
    ) -> tuple[list[EmittedSig], list[str | None]]:
        em, vr = list(emitted), list(verify_results)
        em[j], vr[j] = sig, vres
        return em, vr

    target = emitted[first]
    flipped = replace(target, s=_flip(target.s, len(target.s) - 1))
    if spec.check == "keymatch":
        em, vr = with_replaced(first, flipped, None)
        run("a", em, vr, reported_drops, lambda r: _total(r, "missing") == 1 == _total(r, "extra"))
    else:
        match = next(
            (
                j
                for j, p in enumerate(planted)
                if p.expect == "emit"
                and p.identity() == target.identity()
                and all(target.metadata.get(k) == p.ref[k] for k in spec.meta_keys & set(p.ref))
            ),
            None,
        )
        if match is None:
            raise ValueError(f"self-test case a: no planted signature matches in {spec.source}")
        pl = list(planted)
        pl[match] = replace(planted[match], s=flipped.s)
        em, vr = with_replaced(first, flipped, verify_signature(flipped))
        run(
            "a",
            em,
            vr,
            reported_drops,
            lambda r: (
                _verify_failures(r) == 1 and _total(r, "missing") == 0 and _total(r, "extra") == 0
            ),
            pl,
        )
    em, vr = without(first)
    run("b", em, vr, reported_drops, lambda r: _total(r, "missing") == 1)
    run(
        "c",
        [*emitted, emitted[first]],
        [*verify_results, verify_results[first]],
        reported_drops,
        lambda r: _total(r, "extra") == 1,
    )
    generated = {p.identity() for p in planted if p.truth == "generated"}
    d = next((j for j in order if emitted[j].identity() in generated), None)
    if d is None:
        raise ValueError(f"self-test case d needs a generated signature in {spec.source}")
    em, vr = with_replaced(d, replace(emitted[d], msg_hash=_flip(emitted[d].msg_hash, 0)), None)
    run("d", em, vr, reported_drops, lambda r: _total(r, "hash_mismatch") == 1)
    e = next((j for j in order if emitted[j].algo == "ALGO_EDDSA"), None)
    if e is None:
        out["e"] = "n/a (no EdDSA signature)"
    elif spec.check != "verify":
        raise ValueError(f"self-test case e: EdDSA signatures in keymatch source {spec.source}")
    else:
        m = bytes.fromhex(emitted[e].metadata["m"])
        tampered = replace(
            emitted[e], metadata={**emitted[e].metadata, "m": _flip(m, len(m) // 2).hex()}
        )
        em, vr = with_replaced(e, tampered, verify_signature(tampered))
        run("e", em, vr, reported_drops, lambda r: _verify_failures(r) == 1)
    if reported_drops:
        reason = sorted(reported_drops)[0]
        drops = dict(reported_drops)
        drops[reason] += 1
        run(
            "f",
            emitted,
            verify_results,
            drops,
            lambda r: any(p.startswith(f"reported drop {reason}:") for p in r.problems),
        )
    else:
        out["f"] = "n/a (source reports no drops)"
    return out
