from __future__ import annotations

import csv
import pathlib
import sqlite3

from analysis.block_time import block_to_timestamp, clear_cache
from analysis.fingerprint.evidence import KeyEvidence
from analysis.seed import replay

HEADER = [
    "curve",
    "pubkey",
    "bias_type",
    "bias_position",
    "bias_size_bits",
    "bias_value",
    "first_block_height",
    "last_block_height",
    "first_block_time",
    "last_block_time",
    "total_signatures",
    "biased_signatures",
    "correlations",
    "representative_nonces",
]

_REPRESENTATIVE_LIMIT = 10


def _bias_values_by_pubkey(dash_conn: sqlite3.Connection, source: str) -> dict[bytes, int | None]:
    values: dict[bytes, int | None] = {}
    for pk, blob in dash_conn.execute(
        "SELECT ks.pubkey, f.shared_pattern FROM key_scope ks "
        "JOIN finding f ON f.scope_id = ks.scope_id "
        "WHERE ks.source = ? AND f.class = ?",
        (source, replay.CLASS_HNP),
    ):
        values[bytes(pk)] = None if blob is None else int.from_bytes(bytes(blob), "big")
    return values


def _correlations(ev: KeyEvidence) -> str:
    tags = set(ev.structures)
    if ev.switched_target is not None:
        tags.add(ev.switched_target)
    return " ".join(sorted(tags))


def _biased_nonces_by_pubkey(
    dash_conn: sqlite3.Connection, source: str, *, limit: int = _REPRESENTATIVE_LIMIT
) -> dict[bytes, list[int]]:
    by_pubkey: dict[bytes, list[int]] = {}
    for pk, nonce in dash_conn.execute(
        "SELECT ks.pubkey, s.nonce FROM key_scope ks "
        "JOIN signature s ON s.scope_id = ks.scope_id "
        "JOIN signature_finding sf ON sf.sig_id = s.sig_id "
        "WHERE ks.source = ? AND sf.biased = 1",
        (source,),
    ):
        sample = by_pubkey.setdefault(bytes(pk), [])
        if len(sample) < limit:
            sample.append(int.from_bytes(bytes(nonce), "big"))
    return by_pubkey


def _row(ev: KeyEvidence, bias_value: int | None, biased_nonces: list[int]) -> list:
    def _cell(blk: int | None) -> str:
        if blk is None:
            return ""
        ts = block_to_timestamp(ev.source, blk)
        return "?" if ts is None else ts.isoformat()

    return [
        ev.curve,
        ev.pubkey.hex(),
        ev.bias_class,
        ev.position,
        ev.bias_size,
        "" if bias_value is None else f"{bias_value:0{(ev.bias_size + 3) // 4}x}",
        "" if ev.first_height is None else ev.first_height,
        "" if ev.last_height is None else ev.last_height,
        _cell(ev.first_height),
        _cell(ev.last_height),
        ev.biased_sigs + ev.unbiased_sigs,
        ev.biased_sigs,
        _correlations(ev),
        " ".join(f"{k:x}" for k in biased_nonces),
    ]


def write_source_csv(
    out_dir: pathlib.Path,
    dash_conn: sqlite3.Connection,
    source: str,
    evidences: list[KeyEvidence],
) -> str:
    clear_cache()

    biased_by_pubkey = _biased_nonces_by_pubkey(dash_conn, source)
    bias_value_by_pubkey = _bias_values_by_pubkey(dash_conn, source)
    path = out_dir / f"findings_{source}.csv"
    ordered = sorted(evidences, key=lambda ev: ev.biased_sigs, reverse=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(HEADER)
        for ev in ordered:
            writer.writerow(
                _row(ev, bias_value_by_pubkey.get(ev.pubkey), biased_by_pubkey.get(ev.pubkey, []))
            )
    return str(path)
