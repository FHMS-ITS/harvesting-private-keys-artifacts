from __future__ import annotations

import sqlite3

from analysis.eval_viewer.review import FindingKey, SigKey


def resolve_finding_id(dash: sqlite3.Connection, key: FindingKey) -> int | None:
    rows = dash.execute(
        "SELECT f.finding_id FROM finding f JOIN key_scope ks ON ks.scope_id = f.scope_id "
        "WHERE ks.pubkey = ? AND ks.source = ? AND f.class = ?",
        (key.pubkey, key.source, key.klass),
    ).fetchall()
    if not rows:
        return None
    if len(rows) > 1:
        raise ValueError(
            f"finding content key {finding_key_repr(key)} resolves to {len(rows)} findings; "
            "expected exactly one (dashboard integrity violation)"
        )
    return rows[0][0]


def resolve_sig_ids(dash: sqlite3.Connection, finding_id: int, key: SigKey) -> list[int]:
    return [
        row[0]
        for row in dash.execute(
            "SELECT sf.sig_id FROM signature_finding sf JOIN signature s ON s.sig_id = sf.sig_id "
            "WHERE sf.finding_id = ? AND s.r = ? AND s.s = ? AND s.msg_hash = ?",
            (finding_id, key.r, key.s, key.msg_hash),
        )
    ]


def finding_key_repr(key: FindingKey) -> str:
    return f"finding(pubkey={key.pubkey.hex()}, source={key.source!r}, class={key.klass})"


def sig_key_repr(key: SigKey) -> str:
    return (
        f"signature(pubkey={key.pubkey.hex()}, source={key.source!r}, class={key.klass}, "
        f"r={key.r.hex()}, msg_hash={key.msg_hash.hex()})"
    )
