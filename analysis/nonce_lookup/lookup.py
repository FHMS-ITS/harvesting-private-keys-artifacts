from __future__ import annotations

import ast
from dataclasses import dataclass

import ecdsa

from analysis.bundle.curves import (
    BRAINPOOL_P256R1,
    BRAINPOOL_P384R1,
    BRAINPOOL_P512R1,
    CURVE_FIELD_BYTES,
    CURVE_ORDER,
    SECP256K1,
    SECP256R1,
    SECP384R1,
    SECP521R1,
)
from analysis.writeback.codes import curve_code


class NonceLookupError(ValueError):
    pass


_WEIERSTRASS: dict[str, ecdsa.curves.Curve] = {
    SECP256K1: ecdsa.SECP256k1,
    SECP256R1: ecdsa.NIST256p,
    SECP384R1: ecdsa.NIST384p,
    SECP521R1: ecdsa.NIST521p,
    BRAINPOOL_P256R1: ecdsa.BRAINPOOLP256r1,
    BRAINPOOL_P384R1: ecdsa.BRAINPOOLP384r1,
    BRAINPOOL_P512R1: ecdsa.BRAINPOOLP512r1,
}


@dataclass(frozen=True)
class KeyHit:
    key_id: int
    pubkey: bytes
    count: int


@dataclass(frozen=True)
class ScanResult:
    curve_name: str
    curve_code: int
    r: bytes
    occurrences: int
    distinct_keys: int
    top_keys: tuple[KeyHit, ...]
    cross_curve_keys: int
    cross_curve_sigs: int


def normalize_r_hex(curve_name: str, r_hex: str) -> bytes:
    width = CURVE_FIELD_BYTES.get(curve_name)
    if width is None:
        raise NonceLookupError(
            f"unknown curve {curve_name!r} (not one of {sorted(CURVE_FIELD_BYTES)})"
        )
    cleaned = r_hex.strip().lower().removeprefix("0x").replace("_", "")
    if not cleaned:
        raise NonceLookupError("r is empty")
    try:
        value = int(cleaned, 16)
    except ValueError as exc:
        raise NonceLookupError(f"r is not valid hex: {r_hex!r}") from exc
    if not (0 < value < (1 << (8 * width))):
        raise NonceLookupError(
            f"r must be nonzero and fit the {curve_name} field width ({width} bytes); "
            f"got a {value.bit_length()}-bit value"
        )
    return value.to_bytes(width, "big")


_ALLOWED_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)
_MAX_POW_EXP = 10_000


def _eval_node(node: ast.AST, n: int) -> int:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, n)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        raise NonceLookupError(f"only integer literals are allowed, got {node.value!r}")
    if isinstance(node, ast.Name):
        if node.id == "n":
            return n
        raise NonceLookupError(f"unknown name {node.id!r} in nonce expression (only 'n' is bound)")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        val = _eval_node(node.operand, n)
        return -val if isinstance(node.op, ast.USub) else val
    if isinstance(node, ast.BinOp) and isinstance(node.op, _ALLOWED_BINOPS):
        left, right = _eval_node(node.left, n), _eval_node(node.right, n)
        return _apply_binop(node.op, left, right)
    raise NonceLookupError(f"unsupported syntax in nonce expression: {type(node).__name__}")


def _apply_binop(op: ast.operator, left: int, right: int) -> int:
    if isinstance(op, ast.Add):
        return left + right
    if isinstance(op, ast.Sub):
        return left - right
    if isinstance(op, ast.Mult):
        return left * right
    if isinstance(op, ast.Pow):
        if right < 0 or right > _MAX_POW_EXP:
            raise NonceLookupError(f"exponent out of range [0, {_MAX_POW_EXP}]: {right}")
        return left**right
    if right == 0:
        raise NonceLookupError("division by zero in nonce expression")
    if isinstance(op, ast.Mod):
        return left % right
    if isinstance(op, ast.FloorDiv):
        return left // right
    if left % right != 0:
        raise NonceLookupError(f"{left} / {right} is not an integer (use // to floor deliberately)")
    return left // right


def parse_nonce_expr(expr: str, n: int) -> int:
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise NonceLookupError(f"malformed nonce expression {expr!r}: {exc.msg}") from exc
    k = _eval_node(tree, n)
    if not (1 <= k < n):
        raise NonceLookupError(
            f"nonce k must be in [1, n) (n has {n.bit_length()} bits); got a "
            f"{k.bit_length()}-bit value ({'negative' if k < 0 else 'k=0' if k == 0 else '>= n'})"
        )
    return k


def nonce_to_r(curve_name: str, k: int) -> bytes:
    curve = _WEIERSTRASS.get(curve_name)
    if curve is None:
        if curve_name in CURVE_ORDER:
            raise NonceLookupError(
                f"nonce -> r derivation is unsupported for {curve_name} (EdDSA: r is the "
                f"encoded R point, not x mod n) — pass the r value directly with --r"
            )
        raise NonceLookupError(f"unknown curve {curve_name!r} (not one of {sorted(CURVE_ORDER)})")
    n = curve.order
    if n != CURVE_ORDER[curve_name]:
        raise NonceLookupError(
            f"order drift for {curve_name}: ecdsa {n} != repo {CURVE_ORDER[curve_name]}"
        )
    if not (1 <= k < n):
        raise NonceLookupError(f"nonce k must be in [1, n); got a {k.bit_length()}-bit value")
    point = k * curve.generator
    r = point.x() % n
    if r == 0:
        raise NonceLookupError(f"k={k} yields r == 0 (an invalid signature r)")
    return r.to_bytes(CURVE_FIELD_BYTES[curve_name], "big")


_SCAN_SQL = "SELECT key_id, count(*) AS n FROM bn.signatures WHERE r = %s GROUP BY key_id"
_PUBKEYS_SQL = "SELECT key_id, pubkey, curve FROM bn.pubkeys WHERE key_id = ANY(%s)"
_RESOLVE_CHUNK = 10_000


def _resolve_keys(conn, key_ids: list[int]) -> dict[int, tuple[bytes, int]]:
    out: dict[int, tuple[bytes, int]] = {}
    for i in range(0, len(key_ids), _RESOLVE_CHUNK):
        chunk = key_ids[i : i + _RESOLVE_CHUNK]
        for kid, pubkey, kcurve in conn.execute(_PUBKEYS_SQL, (chunk,)).fetchall():
            out[kid] = (bytes(pubkey), kcurve)
    return out


def scan_signatures(
    conn,
    curve_name: str,
    r: bytes,
    *,
    details_limit: int = 50,
) -> ScanResult:
    code = curve_code(curve_name)
    per_key_rows = conn.execute(_SCAN_SQL, (r,)).fetchall()
    key_ids = [kid for kid, _ in per_key_rows]
    resolved = _resolve_keys(conn, key_ids) if key_ids else {}

    hits: list[KeyHit] = []
    cross_keys = 0
    cross_sigs = 0
    for kid, n in per_key_rows:
        info = resolved.get(kid)
        if info is None:
            raise NonceLookupError(
                f"signature key_id {kid} has no bn.pubkeys row (broken invariant)"
            )
        pubkey, kcurve = info
        if kcurve == code:
            hits.append(KeyHit(kid, pubkey, n))
        else:
            cross_keys += 1
            cross_sigs += n

    hits.sort(key=lambda h: (-h.count, h.key_id))
    return ScanResult(
        curve_name=curve_name,
        curve_code=code,
        r=r,
        occurrences=sum(h.count for h in hits),
        distinct_keys=len(hits),
        top_keys=tuple(hits[:details_limit]),
        cross_curve_keys=cross_keys,
        cross_curve_sigs=cross_sigs,
    )


def _r_line(r: bytes) -> str:
    return f"{r.hex()}  ({len(r)} bytes)"


def format_scan(result: ScanResult, *, nonce_note: str | None = None) -> str:
    lines = [
        f"curve        : {result.curve_name} (code {result.curve_code})",
        f"r            : {_r_line(result.r)}",
    ]
    if nonce_note:
        lines.append(f"nonce k      : {nonce_note}")
    lines += [
        "--- bn.signatures SCAN (exact; single occurrences included) ---",
        f"occurrences  : {result.occurrences}  (signatures using this r, {result.curve_name})",
        f"distinct keys: {result.distinct_keys}",
    ]
    if result.cross_curve_keys:
        lines.append(
            f"cross-curve  : {result.cross_curve_sigs} sig(s) across {result.cross_curve_keys} "
            "other-curve key(s), excluded"
        )
    if result.occurrences == 0:
        lines.append("This r appears in NO stored signature.")
    else:
        lines.append("Each is recoverable when k is known: d = (s*k - h) * r^-1 mod n.")
        shown = len(result.top_keys)
        lines.append(f"top keys by count (showing {shown} of {result.distinct_keys}):")
        for i, h in enumerate(result.top_keys, 1):
            lines.append(f"  #{i:<3} count={h.count}  key={h.pubkey.hex()}  key_id={h.key_id}")
        if shown < result.distinct_keys:
            lines.append("  ... and more not shown (raise --details-limit)")
    return "\n".join(lines)
