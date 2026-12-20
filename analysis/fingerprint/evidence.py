from __future__ import annotations

from dataclasses import dataclass, replace

DEFAULT_SIZE_TOLERANCE = 8


@dataclass(frozen=True)
class KeyEvidence:
    pubkey: bytes
    source: str
    algo: int
    curve: str
    bias_class: str
    position: str
    bias_size: int
    biased_sigs: int
    unbiased_sigs: int
    first_height: int | None
    last_height: int | None
    structures: frozenset[str]
    switched_deterministic: bool
    catalog_hits: frozenset[str]
    funds_usd: float | None
    switched_target: str | None = None
    size_group: str = ""


def _cluster_sizes(sizes: list[int], tolerance: int) -> list[tuple[int, int]]:
    clusters: list[tuple[int, int]] = []
    lo = hi = sizes[0]
    for s in sizes[1:]:
        if s - hi <= tolerance:
            hi = s
        else:
            clusters.append((lo, hi))
            lo = hi = s
    clusters.append((lo, hi))
    return clusters


def _size_group_label(bias_class: str, lo: int, hi: int) -> str:
    if lo == hi:
        return f"{bias_class} {lo}b"
    return f"{bias_class} ~{lo}-{hi}b"


def assign_size_groups(
    evidences: list[KeyEvidence], *, tolerance: int = DEFAULT_SIZE_TOLERANCE
) -> list[KeyEvidence]:
    partitions: dict[tuple[str, str, str], list[int]] = {}
    for i, ev in enumerate(evidences):
        partitions.setdefault((ev.source, ev.bias_class, ev.position), []).append(i)

    label_of: dict[int, str] = {}
    for (_source, bias_class, _position), idxs in partitions.items():
        sizes = sorted({evidences[i].bias_size for i in idxs})
        clusters = _cluster_sizes(sizes, tolerance)
        for i in idxs:
            size = evidences[i].bias_size
            lo, hi = next((lo, hi) for lo, hi in clusters if lo <= size <= hi)
            label_of[i] = _size_group_label(bias_class, lo, hi)

    return [replace(ev, size_group=label_of[i]) for i, ev in enumerate(evidences)]
