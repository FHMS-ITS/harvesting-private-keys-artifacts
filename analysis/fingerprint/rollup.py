from __future__ import annotations

import sqlite3
from dataclasses import dataclass

import psycopg

from analysis.fingerprint import rules
from analysis.fingerprint.catalog import Catalog
from analysis.fingerprint.evidence import KeyEvidence, assign_size_groups
from analysis.fingerprint.structures import StructureEvidence, load_structures
from analysis.scatter import extract as scatter_extract

_EMPTY_STRUCT = StructureEvidence(tags=frozenset(), switched_deterministic=False)


@dataclass(frozen=True)
class StandoutKey:
    pubkey: str
    biased_sigs: int
    unbiased_sigs: int
    first_height: int | None
    last_height: int | None


@dataclass(frozen=True)
class GroupFacts:
    source: str
    algo: int
    label: str
    key_count: int
    biased_sigs: int
    unbiased_sigs: int
    sizes: tuple[int, ...]
    height_min: int | None
    height_max: int | None
    structures: tuple[str, ...]
    hash_derived: tuple[str, ...]
    switched_to_deterministic: int
    with_unbiased_tail: int
    funds_usd: float
    funded_keys: int
    standouts: tuple[StandoutKey, ...]
    time_min: int | None = None
    time_max: int | None = None


def curve_by_pubkey(dash_conn: sqlite3.Connection, source: str) -> dict[bytes, str]:
    rows = dash_conn.execute(
        "SELECT pubkey, curve FROM key_scope WHERE source = ?", (source,)
    ).fetchall()
    return {bytes(pk): curve for pk, curve in rows}


def _catalog_hits(
    dash_conn: sqlite3.Connection, source: str, curve_of: dict[bytes, str], catalog: Catalog
) -> dict[bytes, frozenset[str]]:
    by_pubkey: dict[bytes, list[int]] = {}
    for pk, nonce in dash_conn.execute(
        "SELECT ks.pubkey, s.nonce FROM key_scope ks "
        "JOIN signature s ON s.scope_id = ks.scope_id "
        "JOIN signature_finding sf ON sf.sig_id = s.sig_id "
        "WHERE ks.source = ? AND sf.biased = 1",
        (source,),
    ).fetchall():
        by_pubkey.setdefault(bytes(pk), []).append(int.from_bytes(bytes(nonce), "big"))
    return {
        pk: hits
        for pk, nonces in by_pubkey.items()
        if (hits := catalog.match_key(nonces, curve_of[pk]))
    }


def build_evidence(
    dash_conn: sqlite3.Connection,
    corr_conn: sqlite3.Connection | None,
    pg_conn: psycopg.Connection,
    source: str,
    *,
    catalog: Catalog | None = None,
    funds_by_key: dict[int, float] | None = None,
    histories: list[scatter_extract.KeyHistory] | None = None,
    structs: dict[bytes, StructureEvidence] | None = None,
) -> list[KeyEvidence]:
    if histories is None:
        histories, _missing = scatter_extract.load_histories(dash_conn, pg_conn, source)
    curve_of = curve_by_pubkey(dash_conn, source)
    if structs is None:
        structs = load_structures(corr_conn, source, curve_of) if corr_conn is not None else {}
    hits_of = _catalog_hits(dash_conn, source, curve_of, catalog) if catalog is not None else {}
    funds_by_key = funds_by_key or {}

    evidences = []
    for hist in histories:
        key = hist.key
        pk = key.pubkey
        heights = [sg.block_height for sg in hist.sigs if sg.block_height is not None]
        biased = sum(sg.biased for sg in hist.sigs)
        struct = structs.get(pk, _EMPTY_STRUCT)
        evidences.append(
            KeyEvidence(
                pubkey=pk,
                source=source,
                algo=key.algo,
                curve=curve_of[pk],
                bias_class=key.bias_class,
                position=key.position,
                bias_size=key.bias_size,
                biased_sigs=biased,
                unbiased_sigs=len(hist.sigs) - biased,
                first_height=min(heights) if heights else None,
                last_height=max(heights) if heights else None,
                structures=struct.tags,
                switched_deterministic=struct.switched_deterministic,
                switched_target=struct.switched_target,
                catalog_hits=hits_of.get(pk, frozenset()),
                funds_usd=funds_by_key.get(hist.key_id),
            )
        )
    return assign_size_groups(evidences)


def _standouts(members: list[KeyEvidence], limit: int = 3) -> tuple[StandoutKey, ...]:
    top = sorted(members, key=lambda ev: ev.biased_sigs + ev.unbiased_sigs, reverse=True)[:limit]
    return tuple(
        StandoutKey(
            pubkey=ev.pubkey.hex(),
            biased_sigs=ev.biased_sigs,
            unbiased_sigs=ev.unbiased_sigs,
            first_height=ev.first_height,
            last_height=ev.last_height,
        )
        for ev in top
    )


def rollup(evidences: list[KeyEvidence]) -> list[GroupFacts]:
    groups: dict[tuple[str, int, str], list[KeyEvidence]] = {}
    for ev in evidences:
        groups.setdefault((ev.source, ev.algo, rules.primary_group(ev)), []).append(ev)

    facts = []
    for (source, algo, label), members in groups.items():
        heights = [h for ev in members for h in (ev.first_height, ev.last_height) if h is not None]
        facts.append(
            GroupFacts(
                source=source,
                algo=algo,
                label=label,
                key_count=len(members),
                biased_sigs=sum(ev.biased_sigs for ev in members),
                unbiased_sigs=sum(ev.unbiased_sigs for ev in members),
                sizes=tuple(sorted({ev.bias_size for ev in members})),
                height_min=min(heights) if heights else None,
                height_max=max(heights) if heights else None,
                structures=tuple(sorted({t for ev in members for t in ev.structures})),
                hash_derived=tuple(
                    sorted(
                        {t for ev in members for t in ev.structures}
                        - set(rules.GENERATIVE_STRUCTURES)
                    )
                ),
                switched_to_deterministic=sum(ev.switched_deterministic for ev in members),
                with_unbiased_tail=sum(ev.unbiased_sigs > 0 for ev in members),
                funds_usd=sum(ev.funds_usd for ev in members if ev.funds_usd is not None),
                funded_keys=sum(ev.funds_usd is not None and ev.funds_usd > 0 for ev in members),
                standouts=_standouts(members),
            )
        )
    facts.sort(key=lambda f: (f.source, f.algo, -f.key_count))
    return facts
