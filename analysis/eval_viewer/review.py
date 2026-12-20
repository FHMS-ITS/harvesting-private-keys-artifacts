from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import NamedTuple

ACCEPTED = "accepted"
REVIEW = "review"
_VERDICTS = (ACCEPTED, REVIEW)


class FindingKey(NamedTuple):
    pubkey: bytes
    source: str
    klass: int


class SigKey(NamedTuple):
    pubkey: bytes
    source: str
    klass: int
    r: bytes
    s: bytes
    msg_hash: bytes


FINDING_OVERRIDE_COLUMNS: tuple[str, ...] = (
    "bias_class",
    "position",
    "bias_size",
    "bias_offset",
    "window_offset",
)
SIGNATURE_OVERRIDE_COLUMNS: tuple[str, ...] = ("biased", "orientation")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS key_review (
    pubkey BLOB PRIMARY KEY,
    verdict TEXT NOT NULL CHECK (verdict IN ('accepted', 'review')),
    note TEXT,
    group_labels TEXT NOT NULL,
    reviewed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS finding_override (
    pubkey BLOB NOT NULL,
    source TEXT NOT NULL,
    class INTEGER NOT NULL,
    overrides TEXT NOT NULL,
    overridden_at INTEGER NOT NULL,
    PRIMARY KEY (pubkey, source, class)
);
CREATE TABLE IF NOT EXISTS signature_override (
    pubkey BLOB NOT NULL,
    source TEXT NOT NULL,
    class INTEGER NOT NULL,
    r BLOB NOT NULL,
    s BLOB NOT NULL,
    msg_hash BLOB NOT NULL,
    overrides TEXT NOT NULL,
    overridden_at INTEGER NOT NULL,
    PRIMARY KEY (pubkey, source, class, r, s, msg_hash)
);
"""


@dataclass(frozen=True)
class Verdict:
    verdict: str
    note: str | None
    group_labels: tuple[str, ...]
    reviewed_at: int


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(_SCHEMA)
    conn.commit()


def _row_to_verdict(row: sqlite3.Row) -> Verdict:
    return Verdict(
        verdict=row["verdict"],
        note=row["note"],
        group_labels=tuple(json.loads(row["group_labels"])),
        reviewed_at=row["reviewed_at"],
    )


def save(
    conn: sqlite3.Connection,
    pubkey: bytes,
    verdict: str,
    note: str | None,
    group_labels: tuple[str, ...],
) -> None:
    if verdict not in _VERDICTS:
        raise ValueError(f"unknown verdict {verdict!r}; expected one of {_VERDICTS}")
    conn.execute(
        "INSERT INTO key_review (pubkey, verdict, note, group_labels, reviewed_at) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT (pubkey) DO UPDATE SET verdict = excluded.verdict, note = excluded.note, "
        "group_labels = excluded.group_labels, reviewed_at = excluded.reviewed_at",
        (pubkey, verdict, note, json.dumps(list(group_labels)), int(time.time())),
    )
    conn.commit()


def get(conn: sqlite3.Connection, pubkey: bytes) -> Verdict | None:
    row = conn.execute("SELECT * FROM key_review WHERE pubkey = ?", (pubkey,)).fetchone()
    return _row_to_verdict(row) if row is not None else None


def all_verdicts(conn: sqlite3.Connection) -> dict[bytes, Verdict]:
    return {
        bytes(row["pubkey"]): _row_to_verdict(row)
        for row in conn.execute("SELECT * FROM key_review")
    }


def _validate_override_keys(overrides: Mapping[str, object], allowed: tuple[str, ...]) -> None:
    bad = set(overrides) - set(allowed)
    if bad:
        raise ValueError(f"override keys {sorted(bad)} not in allowed set {list(allowed)}")


def save_finding_override(
    conn: sqlite3.Connection, key: FindingKey, overrides: dict[str, object]
) -> None:
    _validate_override_keys(overrides, FINDING_OVERRIDE_COLUMNS)
    conn.execute(
        "INSERT INTO finding_override (pubkey, source, class, overrides, overridden_at) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT (pubkey, source, class) DO UPDATE SET overrides = excluded.overrides, "
        "overridden_at = excluded.overridden_at",
        (key.pubkey, key.source, key.klass, json.dumps(overrides), int(time.time())),
    )
    conn.commit()


def get_finding_override(conn: sqlite3.Connection, key: FindingKey) -> dict | None:
    row = conn.execute(
        "SELECT overrides FROM finding_override WHERE pubkey = ? AND source = ? AND class = ?",
        (key.pubkey, key.source, key.klass),
    ).fetchone()
    return json.loads(row["overrides"]) if row is not None else None


def delete_finding_override(conn: sqlite3.Connection, key: FindingKey) -> None:
    conn.execute(
        "DELETE FROM finding_override WHERE pubkey = ? AND source = ? AND class = ?",
        (key.pubkey, key.source, key.klass),
    )
    conn.commit()


def all_finding_overrides(conn: sqlite3.Connection) -> dict[FindingKey, dict]:
    return {
        FindingKey(bytes(row["pubkey"]), row["source"], row["class"]): json.loads(row["overrides"])
        for row in conn.execute("SELECT pubkey, source, class, overrides FROM finding_override")
    }


def save_signature_override(
    conn: sqlite3.Connection, key: SigKey, overrides: dict[str, object]
) -> None:
    _validate_override_keys(overrides, SIGNATURE_OVERRIDE_COLUMNS)
    conn.execute(
        "INSERT INTO signature_override "
        "(pubkey, source, class, r, s, msg_hash, overrides, overridden_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (pubkey, source, class, r, s, msg_hash) DO UPDATE SET "
        "overrides = excluded.overrides, overridden_at = excluded.overridden_at",
        (
            key.pubkey,
            key.source,
            key.klass,
            key.r,
            key.s,
            key.msg_hash,
            json.dumps(overrides),
            int(time.time()),
        ),
    )
    conn.commit()


def get_signature_override(conn: sqlite3.Connection, key: SigKey) -> dict | None:
    row = conn.execute(
        "SELECT overrides FROM signature_override WHERE pubkey = ? AND source = ? AND class = ? "
        "AND r = ? AND s = ? AND msg_hash = ?",
        (key.pubkey, key.source, key.klass, key.r, key.s, key.msg_hash),
    ).fetchone()
    return json.loads(row["overrides"]) if row is not None else None


def delete_signature_override(conn: sqlite3.Connection, key: SigKey) -> None:
    conn.execute(
        "DELETE FROM signature_override WHERE pubkey = ? AND source = ? AND class = ? "
        "AND r = ? AND s = ? AND msg_hash = ?",
        (key.pubkey, key.source, key.klass, key.r, key.s, key.msg_hash),
    )
    conn.commit()


def delete_signature_overrides_for_finding(conn: sqlite3.Connection, key: FindingKey) -> None:
    conn.execute(
        "DELETE FROM signature_override WHERE pubkey = ? AND source = ? AND class = ?",
        (key.pubkey, key.source, key.klass),
    )
    conn.commit()


def all_signature_overrides(conn: sqlite3.Connection) -> dict[SigKey, dict]:
    return {
        SigKey(
            bytes(row["pubkey"]),
            row["source"],
            row["class"],
            bytes(row["r"]),
            bytes(row["s"]),
            bytes(row["msg_hash"]),
        ): json.loads(row["overrides"])
        for row in conn.execute(
            "SELECT pubkey, source, class, r, s, msg_hash, overrides FROM signature_override"
        )
    }


def apply_bulk(
    conn: sqlite3.Connection,
    finding_overrides: list[tuple[FindingKey, dict[str, object]]],
    sig_overrides: list[tuple[SigKey, dict[str, object]]],
) -> None:
    now = int(time.time())
    with conn:
        for fkey, ov in finding_overrides:
            _validate_override_keys(ov, FINDING_OVERRIDE_COLUMNS)
            merged = {**(get_finding_override(conn, fkey) or {}), **ov}
            conn.execute(
                "INSERT INTO finding_override (pubkey, source, class, overrides, overridden_at) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT (pubkey, source, class) DO UPDATE SET "
                "overrides = excluded.overrides, overridden_at = excluded.overridden_at",
                (fkey.pubkey, fkey.source, fkey.klass, json.dumps(merged), now),
            )
        for skey, ov in sig_overrides:
            _validate_override_keys(ov, SIGNATURE_OVERRIDE_COLUMNS)
            merged = {**(get_signature_override(conn, skey) or {}), **ov}
            conn.execute(
                "INSERT INTO signature_override "
                "(pubkey, source, class, r, s, msg_hash, overrides, overridden_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (pubkey, source, class, r, s, msg_hash) DO UPDATE SET "
                "overrides = excluded.overrides, overridden_at = excluded.overridden_at",
                (
                    skey.pubkey,
                    skey.source,
                    skey.klass,
                    skey.r,
                    skey.s,
                    skey.msg_hash,
                    json.dumps(merged),
                    now,
                ),
            )


def apply_override(
    row: Mapping[str, object], override: Mapping[str, object], columns: tuple[str, ...]
) -> dict:
    out = dict(row)
    for col in columns:
        if col in override:
            out[col] = override[col]
    return out
