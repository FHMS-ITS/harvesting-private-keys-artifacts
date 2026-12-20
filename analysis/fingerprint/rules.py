from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from analysis.fingerprint.evidence import KeyEvidence

GENERATIVE_STRUCTURES: dict[str, str] = {
    "igo": "IGO suffix (k = r ‖ 0… ‖ m·2²⁵⁶ mod n)",
    "cross-field": "cross-field recipe (nonce built from d / Q / h)",
    "bip340:no-aux": "BIP340 nonce, aux step skipped (t=d)",
    "bip340:untagged": "BIP340 nonce, plain SHA-256 (untagged)",
}


@dataclass(frozen=True)
class GroupRule:
    name: str
    precedence: int
    match: Callable[[KeyEvidence], bool]
    label: Callable[[KeyEvidence], str]


@dataclass(frozen=True)
class AttributeRule:
    name: str
    compute: Callable[[KeyEvidence], object]


GROUP_RULES: list[GroupRule] = [
    GroupRule(
        name="catalog",
        precedence=30,
        match=lambda ev: bool(ev.catalog_hits),
        label=lambda ev: "known value: " + ", ".join(sorted(ev.catalog_hits)),
    ),
    *(
        GroupRule(
            name=tag,
            precedence=20,
            match=(lambda ev, t=tag: t in ev.structures),
            label=(lambda ev, lbl=desc: lbl),
        )
        for tag, desc in GENERATIVE_STRUCTURES.items()
    ),
    GroupRule(
        name="bias",
        precedence=0,
        match=lambda ev: True,
        label=lambda ev: ev.size_group,
    ),
]


ATTRIBUTE_RULES: list[AttributeRule] = [
    AttributeRule("switched_to_deterministic", lambda ev: ev.switched_deterministic),
    AttributeRule("has_unbiased_tail", lambda ev: ev.unbiased_sigs > 0),
    AttributeRule(
        "hash_derived",
        lambda ev: sorted(ev.structures - set(GENERATIVE_STRUCTURES)),
    ),
]


def primary_group(ev: KeyEvidence) -> str:
    rule = max((r for r in GROUP_RULES if r.match(ev)), key=lambda r: r.precedence)
    return rule.label(ev)
