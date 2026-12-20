from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from analysis.bundle.curves import CURVE_ORDER

MIN_STRUCTURE_BITS = 32

SWITCH_TARGETS: frozenset[str] = frozenset({"rfc6979:proper", "bip340:proper"})

FULL_NONCE_TARGETS: frozenset[str] = SWITCH_TARGETS | {"bip340:no-aux", "bip340:untagged"}


@dataclass(frozen=True)
class StructureEvidence:
    tags: frozenset[str]
    switched_deterministic: bool
    switched_target: str | None = None


def _is_exact_full_width(
    curve: str, length_bits: int, nonce_offset_bits: int, target_offset_bits: int
) -> bool:
    return (
        nonce_offset_bits == 0
        and target_offset_bits == 0
        and length_bits == CURVE_ORDER[curve].bit_length()
    )


def load_structures(
    corr_conn: sqlite3.Connection, source: str, curve_by_pubkey: dict[bytes, str]
) -> dict[bytes, StructureEvidence]:
    rows = corr_conn.execute(
        "SELECT pubkey, target, length_bits, nonce_offset_bits, target_offset_bits "
        "FROM correlation_lead "
        "WHERE source = ? AND length_bits >= ?",
        (source, MIN_STRUCTURE_BITS),
    ).fetchall()

    tags: dict[bytes, set[str]] = {}
    switched_target: dict[bytes, str] = {}
    for pubkey, target, length_bits, nonce_offset_bits, target_offset_bits in rows:
        pk = bytes(pubkey)
        if target in FULL_NONCE_TARGETS:
            curve = curve_by_pubkey.get(pk)
            if curve is None:
                continue
            if not _is_exact_full_width(curve, length_bits, nonce_offset_bits, target_offset_bits):
                continue
            if target in SWITCH_TARGETS:
                if pk not in switched_target or target == "rfc6979:proper":
                    switched_target[pk] = target
                continue
            tags.setdefault(pk, set()).add(target)
            continue
        if target.startswith("rfc6979"):
            continue
        tags.setdefault(pk, set()).add(target)

    keys = set(tags) | set(switched_target)
    return {
        pk: StructureEvidence(
            tags=frozenset(tags.get(pk, ())),
            switched_deterministic=pk in switched_target,
            switched_target=switched_target.get(pk),
        )
        for pk in keys
    }
