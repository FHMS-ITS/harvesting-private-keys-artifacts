from __future__ import annotations

from dataclasses import dataclass

from analysis.bundle.curves import CURVE_FIELD_BYTES, CURVE_ORDER
from analysis.eval_viewer.review import FindingKey, SigKey
from analysis.nspace import top_bits
from analysis.seed import replay

_ZERO_PREFIX = "zero-prefix"


@dataclass(frozen=True)
class Predicate:
    bias_classes: frozenset[str]
    bias_size_min: int
    bias_size_max: int
    position: str | None
    source: str | None


@dataclass(frozen=True)
class Target:
    bias_class: str
    bias_size: int
    auto_orient: bool


@dataclass(frozen=True)
class FindingPlan:
    finding_id: int
    pubkey: bytes
    source: str
    curve: str
    finding_key: FindingKey
    finding_diff: dict[str, object]
    sig_writes: tuple[tuple[SigKey, str], ...]
    nonfit_sig_ids: tuple[int, ...]
    before_biased: int
    after_fit: int

    @property
    def skipped(self) -> bool:
        return self.after_fit < self.before_biased


@dataclass(frozen=True)
class BulkPlan:
    predicate: Predicate
    target: Target
    findings: tuple[FindingPlan, ...]

    @property
    def applied_findings(self) -> tuple[FindingPlan, ...]:
        return tuple(f for f in self.findings if not f.skipped)

    @property
    def skipped_findings(self) -> tuple[FindingPlan, ...]:
        return tuple(f for f in self.findings if f.skipped)

    @property
    def n_findings(self) -> int:
        return len(self.applied_findings)

    @property
    def n_skipped(self) -> int:
        return len(self.skipped_findings)

    @property
    def pubkeys(self) -> tuple[bytes, ...]:
        seen: dict[bytes, None] = {}
        for f in self.applied_findings:
            seen.setdefault(f.pubkey, None)
        return tuple(seen)

    @property
    def n_negated(self) -> int:
        return sum(1 for f in self.applied_findings for _, o in f.sig_writes if o == "negated")

    @property
    def n_reoriented_as_is(self) -> int:
        return sum(1 for f in self.applied_findings for _, o in f.sig_writes if o == "as_is")

    @property
    def n_nonfit(self) -> int:
        return sum(len(f.nonfit_sig_ids) for f in self.applied_findings)

    def finding_overrides(self) -> list[tuple[FindingKey, dict]]:
        return [
            (f.finding_key, dict(f.finding_diff)) for f in self.applied_findings if f.finding_diff
        ]

    def sig_overrides(self) -> list[tuple[SigKey, dict]]:
        return [
            (skey, {"orientation": orient})
            for f in self.applied_findings
            for skey, orient in f.sig_writes
        ]


def orient_for(nonce: bytes, curve: str, prefix_bits: int) -> str | None:
    field_bytes = CURVE_FIELD_BYTES[curve]
    if top_bits(nonce, field_bytes, prefix_bits) == 0:
        return "as_is"
    n = CURVE_ORDER[curve]
    neg = (n - int.from_bytes(nonce, "big")) % n
    if top_bits(neg.to_bytes(field_bytes, "big"), field_bytes, prefix_bits) == 0:
        return "negated"
    return None


def build_plan(dataset, predicate: Predicate, target: Target) -> BulkPlan:
    if target.auto_orient and target.bias_class != _ZERO_PREFIX:
        raise ValueError(
            f"auto-orient is only defined for a {_ZERO_PREFIX!r} target, not {target.bias_class!r}"
        )
    findings: list[FindingPlan] = []
    for f in dataset.hnp_findings_raw():
        if f["bias_class"] not in predicate.bias_classes:
            continue
        if not (predicate.bias_size_min <= f["bias_size"] <= predicate.bias_size_max):
            continue
        if predicate.position is not None and f["position"] != predicate.position:
            continue
        if predicate.source is not None and f["source"] != predicate.source:
            continue

        finding_key = FindingKey(f["pubkey"], f["source"], replay.CLASS_HNP)
        sig_writes: list[tuple[SigKey, str]] = []
        nonfit: list[int] = []
        before_biased = 0
        after_fit = 0
        if target.auto_orient:
            for sig_id, r, s, msg_hash, nonce, dash_orient, biased in dataset.finding_sig_nonces(
                f["finding_id"]
            ):
                before_biased += int(biased)
                desired = orient_for(nonce, f["curve"], target.bias_size)
                if desired is None:
                    nonfit.append(sig_id)
                else:
                    after_fit += 1
                    if desired != dash_orient:
                        sig_writes.append((
                            SigKey(f["pubkey"], f["source"], replay.CLASS_HNP, r, s, msg_hash),
                            desired,
                        ))
        findings.append(
            FindingPlan(
                finding_id=f["finding_id"],
                pubkey=f["pubkey"],
                source=f["source"],
                curve=f["curve"],
                finding_key=finding_key,
                finding_diff=_finding_diff(f, target),
                sig_writes=tuple(sig_writes),
                nonfit_sig_ids=tuple(nonfit),
                before_biased=before_biased,
                after_fit=after_fit,
            )
        )
    return BulkPlan(predicate=predicate, target=target, findings=tuple(findings))


def _finding_diff(raw: dict, target: Target) -> dict[str, object]:
    diff: dict[str, object] = {}
    if target.bias_class != raw["bias_class"]:
        diff["bias_class"] = target.bias_class
    if target.bias_size != raw["bias_size"]:
        diff["bias_size"] = target.bias_size
    return diff
