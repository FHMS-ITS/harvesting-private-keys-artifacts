from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER


@dataclass(frozen=True)
class _Constant:
    name: str
    literal: str | None
    expr: str | None


@dataclass(frozen=True)
class _Pattern:
    name: str
    rule: str
    bits: int | None


@dataclass(frozen=True)
class Catalog:
    constants: tuple[_Constant, ...]
    patterns: tuple[_Pattern, ...]

    def _constant_value(self, const: _Constant, n: int) -> int:
        if const.expr is not None:
            if const.expr == "(n-1)/2":
                return (n - 1) // 2
            raise ValueError(
                f"known-nonces: unsupported constant expr {const.expr!r} for {const.name!r}"
            )
        assert const.literal is not None
        return int(const.literal, 0)

    def _pattern_holds(self, pat: _Pattern, k: int, curve: str) -> bool:
        if pat.rule == "below_bits":
            assert pat.bits is not None
            return 0 < k < (1 << pat.bits)
        if pat.rule == "repeated_byte":
            blob = k.to_bytes(CURVE_FIELD_BYTES[curve], "big")
            return k != 0 and len(set(blob)) == 1
        raise ValueError(f"known-nonces: unsupported pattern rule {pat.rule!r} for {pat.name!r}")

    def match_key(self, nonces: list[int], curve: str) -> frozenset[str]:
        if not nonces:
            return frozenset()
        n = CURVE_ORDER[curve]
        oriented = [(k % n, (n - k) % n) for k in nonces]
        hits: set[str] = set()
        for const in self.constants:
            value = self._constant_value(const, n)
            if any(value in pair for pair in oriented):
                hits.add(const.name)
        for pat in self.patterns:
            if all(self._pattern_holds(pat, k, curve) for k, _ in oriented) or all(
                self._pattern_holds(pat, mk, curve) for _, mk in oriented
            ):
                hits.add(pat.name)
        return frozenset(hits)


def load_catalog(path: str) -> Catalog:
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    constants = []
    for entry in data.get("constants", []):
        has_value, has_expr = "value" in entry, "expr" in entry
        if has_value == has_expr:
            raise ValueError(
                f"known-nonces constant {entry.get('name')!r} needs exactly one of value/expr"
            )
        constants.append(
            _Constant(name=entry["name"], literal=entry.get("value"), expr=entry.get("expr"))
        )
    patterns = []
    for entry in data.get("patterns", []):
        rule = entry["rule"]
        if rule == "below_bits" and "bits" not in entry:
            raise ValueError(f"known-nonces pattern {entry['name']!r} rule below_bits needs 'bits'")
        patterns.append(_Pattern(name=entry["name"], rule=rule, bits=entry.get("bits")))
    return Catalog(constants=tuple(constants), patterns=tuple(patterns))
