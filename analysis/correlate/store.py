from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass

_SCHEMA = """
CREATE TABLE IF NOT EXISTS correlation_lead (
    pubkey BLOB NOT NULL,
    source TEXT NOT NULL,
    r BLOB NOT NULL,
    msg_hash BLOB NOT NULL,
    flipped INTEGER NOT NULL,
    target TEXT NOT NULL,
    target_input TEXT,
    nonce_offset_bits INTEGER NOT NULL,
    target_offset_bits INTEGER NOT NULL,
    length_bits INTEGER NOT NULL,
    target_bits TEXT
);

CREATE TABLE IF NOT EXISTS correlated_scope (
    pubkey BLOB NOT NULL,
    source TEXT NOT NULL,
    signature_count INTEGER NOT NULL,
    PRIMARY KEY (pubkey, source)
);

CREATE TABLE IF NOT EXISTS build_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    built_at TEXT NOT NULL,
    floor_bits INTEGER NOT NULL,
    key_count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_corr_lead_natural ON correlation_lead (pubkey, source, r, msg_hash);
CREATE INDEX IF NOT EXISTS idx_corr_lead_target ON correlation_lead (target, length_bits);
CREATE INDEX IF NOT EXISTS idx_corr_lead_input ON correlation_lead (target_input, length_bits);
"""


@dataclass(frozen=True)
class LeadResult:
    flipped: bool
    target: str
    target_input: str | None
    nonce_offset_bits: int
    target_offset_bits: int
    length_bits: int
    target_bits: str | None = None


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(_SCHEMA)
    conn.commit()


def write_scope_leads(
    conn: sqlite3.Connection,
    *,
    pubkey: bytes,
    source: str,
    signature_count: int,
    sig_keys: Sequence[tuple[bytes, bytes]],
    per_sig_leads: Sequence[Sequence[LeadResult]],
) -> None:
    if len(sig_keys) != len(per_sig_leads):
        raise ValueError(
            f"sig_keys ({len(sig_keys)}) and per_sig_leads ({len(per_sig_leads)}) length mismatch"
        )
    conn.execute("DELETE FROM correlation_lead WHERE pubkey = ? AND source = ?", (pubkey, source))
    for (r, msg_hash), leads in zip(sig_keys, per_sig_leads, strict=True):
        for lead in leads:
            conn.execute(
                "INSERT INTO correlation_lead (pubkey, source, r, msg_hash, flipped, target, "
                "target_input, nonce_offset_bits, target_offset_bits, length_bits, target_bits) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    pubkey,
                    source,
                    r,
                    msg_hash,
                    int(lead.flipped),
                    lead.target,
                    lead.target_input,
                    lead.nonce_offset_bits,
                    lead.target_offset_bits,
                    lead.length_bits,
                    lead.target_bits,
                ),
            )
    conn.execute(
        "INSERT INTO correlated_scope (pubkey, source, signature_count) VALUES (?, ?, ?) "
        "ON CONFLICT (pubkey, source) DO UPDATE SET signature_count = excluded.signature_count",
        (pubkey, source, signature_count),
    )


def read_watermarks(conn: sqlite3.Connection) -> dict[tuple[bytes, str], int]:
    rows = conn.execute("SELECT pubkey, source, signature_count FROM correlated_scope").fetchall()
    return {(bytes(row["pubkey"]), row["source"]): row["signature_count"] for row in rows}


def read_floor_bits(conn: sqlite3.Connection) -> int | None:
    row = conn.execute("SELECT floor_bits FROM build_meta WHERE id = 1").fetchone()
    return None if row is None else int(row["floor_bits"])


def stamp_floor(conn: sqlite3.Connection, *, floor_bits: int, built_at: str) -> None:
    key_count = conn.execute("SELECT count(*) FROM correlated_scope").fetchone()[0]
    conn.execute(
        "INSERT INTO build_meta (id, built_at, floor_bits, key_count) VALUES (1, ?, ?, ?) "
        "ON CONFLICT (id) DO UPDATE SET floor_bits = excluded.floor_bits",
        (built_at, floor_bits, key_count),
    )
    conn.commit()


def finalize(conn: sqlite3.Connection, *, built_at: str, floor_bits: int) -> None:
    key_count = conn.execute("SELECT count(*) FROM correlated_scope").fetchone()[0]
    conn.execute(
        "INSERT INTO build_meta (id, built_at, floor_bits, key_count) VALUES (1, ?, ?, ?) "
        "ON CONFLICT (id) DO UPDATE SET built_at = excluded.built_at, "
        "floor_bits = excluded.floor_bits, key_count = excluded.key_count",
        (built_at, floor_bits, key_count),
    )
    conn.commit()
