from __future__ import annotations

import logging
import os
import shutil
import sqlite3
from dataclasses import dataclass

from analysis.eval_viewer import resolve
from analysis.eval_viewer.review import (
    FINDING_OVERRIDE_COLUMNS,
    SIGNATURE_OVERRIDE_COLUMNS,
    FindingKey,
    all_finding_overrides,
    all_signature_overrides,
)

log = logging.getLogger("analysis.eval_viewer")


@dataclass(frozen=True)
class MaterializeSummary:
    finding_overrides_applied: int
    signature_overrides_applied: int
    orphans_skipped: int

    def __str__(self) -> str:
        return (
            f"{self.finding_overrides_applied} finding overrides, "
            f"{self.signature_overrides_applied} signature overrides applied, "
            f"{self.orphans_skipped} orphans skipped"
        )


def materialize_overridden_dashboard(
    src_path: str, review_db_path: str, out_path: str, *, force: bool = False
) -> MaterializeSummary:
    if os.path.exists(out_path) and not force:
        raise FileExistsError(out_path)
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    shutil.copyfile(src_path, out_path)

    conn = sqlite3.connect(out_path)
    review_conn = _open_review_ro(review_db_path)
    try:
        finding_ov = all_finding_overrides(review_conn)
        sig_ov = all_signature_overrides(review_conn)
        finding_applied = 0
        sig_applied = 0
        orphans = 0

        for fkey, ov in finding_ov.items():
            fid = resolve.resolve_finding_id(conn, fkey)
            if fid is None:
                orphans += 1
                log.warning(
                    "materialize: finding_override for %s is an orphan (not in this dashboard); "
                    "skipping",
                    resolve.finding_key_repr(fkey),
                )
                continue
            _apply_finding_override(conn, fid, ov)
            finding_applied += 1

        for skey, ov in sig_ov.items():
            fid = resolve.resolve_finding_id(conn, FindingKey(skey.pubkey, skey.source, skey.klass))
            if fid is None:
                orphans += 1
                log.warning(
                    "materialize: signature_override for %s is an orphan (finding not in this "
                    "dashboard); skipping",
                    resolve.sig_key_repr(skey),
                )
                continue
            sig_ids = resolve.resolve_sig_ids(conn, fid, skey)
            if not sig_ids:
                orphans += 1
                log.warning(
                    "materialize: signature_override for %s is an orphan (no matching signature); "
                    "skipping",
                    resolve.sig_key_repr(skey),
                )
                continue
            for sid in sig_ids:
                _apply_signature_override(conn, fid, sid, ov)
            sig_applied += 1

        conn.commit()
    finally:
        review_conn.close()
        conn.close()

    return MaterializeSummary(
        finding_overrides_applied=finding_applied,
        signature_overrides_applied=sig_applied,
        orphans_skipped=orphans,
    )


def _open_review_ro(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{os.path.abspath(path)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _apply_finding_override(conn: sqlite3.Connection, finding_id: int, override: dict) -> None:
    cols = [c for c in FINDING_OVERRIDE_COLUMNS if c in override]
    if not cols:
        return
    assignments = ", ".join(f"{c} = ?" for c in cols)
    params = [override[c] for c in cols] + [finding_id]
    conn.execute(f"UPDATE finding SET {assignments} WHERE finding_id = ?", params)  # noqa: S608


def _apply_signature_override(
    conn: sqlite3.Connection, finding_id: int, sig_id: int, override: dict
) -> None:
    cols = [c for c in SIGNATURE_OVERRIDE_COLUMNS if c in override]
    if not cols:
        return
    assignments = ", ".join(f"{c} = ?" for c in cols)
    params = [override[c] for c in cols] + [finding_id, sig_id]
    conn.execute(  # noqa: S608
        f"UPDATE signature_finding SET {assignments} WHERE finding_id = ? AND sig_id = ?",
        params,
    )
