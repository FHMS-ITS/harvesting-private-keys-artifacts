from __future__ import annotations

import collections
from dataclasses import dataclass

import psycopg

from analysis.seed import replay

POOLED = "@pooled"
_BROKEN = "status > 1"

VULN_LABELS: dict[int, str] = {
    replay.CLASS_HNP: "HNP biased nonce",
    replay.CLASS_INTRA_KEY_REUSE: "intra-key nonce reuse",
    replay.CLASS_K_EQUAL_D: "k = d",
    replay.CLASS_CROSS_KEY_REUSE: "cross-key nonce reuse",
    replay.CLASS_SMALL_NONCE: "small nonce",
    replay.CLASS_K_EQUAL_H: "k = h",
    replay.CLASS_K_EQUAL_QX: "k = Q_x",
    replay.CLASS_K_EQUAL_QY: "k = Q_y",
    replay.CLASS_SMALL_PRIVATEKEY: "small private key",
}


@dataclass(frozen=True)
class Combo:
    sources: tuple[str, ...]
    keys: int
    broken: int


@dataclass(frozen=True)
class CrossSourceFacts:
    broken_keys: int
    pooled_broken: int
    vuln_breakdown: tuple[tuple[str, int], ...]
    vuln_multi: int
    scanned_full: bool
    total_keys: int | None
    combos: tuple[Combo, ...]


def _broken_source_sets(pg: psycopg.Connection) -> dict[bytes, frozenset[str]]:
    sets: dict[bytes, set[str]] = {}
    for pk, source in pg.execute(f"SELECT pubkey, source FROM bn.keys WHERE {_BROKEN}"):  # noqa: S608
        sets.setdefault(bytes(pk), set()).add(source)
    return {pk: frozenset(s - {POOLED}) for pk, s in sets.items()}


def _vulns(pg: psycopg.Connection, broken_xs: set[bytes]) -> tuple[list[tuple[str, int]], int, int]:
    by_class: dict[int, set[bytes]] = collections.defaultdict(set)
    per_key: dict[bytes, set[int]] = collections.defaultdict(set)
    pooled_broken: set[bytes] = set()
    for pk, source, cls in pg.execute("SELECT pubkey, source, class FROM bn.key_break_class"):
        pk = bytes(pk)
        if pk in broken_xs:
            by_class[cls].add(pk)
            per_key[pk].add(cls)
            if source == POOLED:
                pooled_broken.add(pk)
    labelled = sorted(
        ((VULN_LABELS.get(cls, f"class {cls}"), len(pks)) for cls, pks in by_class.items()),
        key=lambda item: -item[1],
    )
    multi = sum(1 for classes in per_key.values() if len(classes) > 1)
    return labelled, len(pooled_broken), multi


def _population_combos(pg: psycopg.Connection) -> dict[tuple[str, ...], int]:
    pg.execute("SET LOCAL enable_partitionwise_aggregate = on")
    pg.execute("SET LOCAL max_parallel_workers_per_gather = 64")
    rows = pg.execute(
        "SELECT srcs, count(*) FROM ("  # noqa: S608
        "  SELECT array_agg(source ORDER BY source) AS srcs FROM bn.keys "
        "  WHERE source <> %s GROUP BY pubkey HAVING count(*) >= 2"
        ") t GROUP BY srcs",
        (POOLED,),
    ).fetchall()
    return {tuple(sorted(srcs)): int(n) for srcs, n in rows}


def build(pg: psycopg.Connection, *, full_population: bool) -> CrossSourceFacts:
    broken_sets = _broken_source_sets(pg)
    broken_xs = {pk: s for pk, s in broken_sets.items() if len(s) >= 2}
    vuln_breakdown, pooled_broken, vuln_multi = _vulns(pg, set(broken_xs))
    broken_by_combo = collections.Counter(tuple(sorted(s)) for s in broken_xs.values())

    total_keys: int | None = None
    if full_population:
        population = _population_combos(pg)
        total_keys = sum(population.values())
        combos = [Combo(c, keys, broken_by_combo.get(c, 0)) for c, keys in population.items()]
    else:
        combos = [Combo(c, n, n) for c, n in broken_by_combo.items()]

    combos.sort(key=lambda c: (-c.keys, c.sources))
    return CrossSourceFacts(
        broken_keys=len(broken_xs),
        pooled_broken=pooled_broken,
        vuln_breakdown=tuple(vuln_breakdown),
        vuln_multi=vuln_multi,
        scanned_full=full_population,
        total_keys=total_keys,
        combos=tuple(combos),
    )
