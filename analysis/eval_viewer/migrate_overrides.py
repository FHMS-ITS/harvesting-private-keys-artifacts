from __future__ import annotations

import argparse
import sqlite3
import sys
from dataclasses import dataclass

from analysis.eval_viewer import review
from analysis.eval_viewer.review import (
    FINDING_OVERRIDE_COLUMNS,
    SIGNATURE_OVERRIDE_COLUMNS,
    FindingKey,
    SigKey,
)


@dataclass(frozen=True)
class MigrateSummary:
    finding_kept: int
    finding_dropped_identity: int
    sig_kept: int
    sig_dropped_identity: int
    verdicts_copied: int

    def __str__(self) -> str:
        return (
            f"finding overrides: {self.finding_kept} kept, {self.finding_dropped_identity} dropped "
            f"(identity); signature overrides: {self.sig_kept} kept, {self.sig_dropped_identity} "
            f"dropped (identity); verdicts copied: {self.verdicts_copied}"
        )


def _real_diff(override: dict, raw: dict, columns: tuple[str, ...]) -> dict:
    return {c: override[c] for c in columns if c in override and override[c] != raw[c]}


def migrate(
    in_path: str, dashboard_path: str, out_path: str, *, force: bool = False
) -> MigrateSummary:
    import os

    if os.path.exists(out_path) and not force:
        raise FileExistsError(out_path)
    if os.path.exists(out_path):
        os.remove(out_path)

    old = _open_ro(in_path)
    dash = _open_ro(dashboard_path)
    out = review.connect(out_path)
    review.ensure_schema(out)
    try:
        verdicts = _copy_verdicts(old, out)
        finding_kept, finding_dropped = _migrate_finding_overrides(old, dash, out)
        sig_kept, sig_dropped = _migrate_signature_overrides(old, dash, out)
        out.commit()
    finally:
        old.close()
        dash.close()
        out.close()

    return MigrateSummary(
        finding_kept=finding_kept,
        finding_dropped_identity=finding_dropped,
        sig_kept=sig_kept,
        sig_dropped_identity=sig_dropped,
        verdicts_copied=verdicts,
    )


def _open_ro(path: str) -> sqlite3.Connection:
    import os

    conn = sqlite3.connect(f"file:{os.path.abspath(path)}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _copy_verdicts(old: sqlite3.Connection, out: sqlite3.Connection) -> int:
    rows = old.execute(
        "SELECT pubkey, verdict, note, group_labels, reviewed_at FROM key_review"
    ).fetchall()
    out.executemany(
        "INSERT INTO key_review (pubkey, verdict, note, group_labels, reviewed_at) "
        "VALUES (?, ?, ?, ?, ?)",
        [(r["pubkey"], r["verdict"], r["note"], r["group_labels"], r["reviewed_at"]) for r in rows],
    )
    return len(rows)


def _migrate_finding_overrides(
    old: sqlite3.Connection, dash: sqlite3.Connection, out: sqlite3.Connection
) -> tuple[int, int]:
    import json

    kept = dropped = 0
    for row in old.execute("SELECT finding_id, overrides FROM finding_override"):
        fid = row["finding_id"]
        override = json.loads(row["overrides"])
        frow = dash.execute(
            "SELECT ks.pubkey, ks.source, f.class, f.bias_class, f.position, f.bias_size, "
            "f.bias_offset, f.window_offset FROM finding f "
            "JOIN key_scope ks ON ks.scope_id = f.scope_id WHERE f.finding_id = ?",
            (fid,),
        ).fetchone()
        if frow is None:
            raise KeyError(
                f"finding_override finding_id={fid} is absent from the authoring dashboard "
                f"{dashboard_hint(dash)} — wrong --dashboard?"
            )
        diff = _real_diff(override, dict(frow), FINDING_OVERRIDE_COLUMNS)
        if not diff:
            dropped += 1
            continue
        review.save_finding_override(
            out, FindingKey(bytes(frow["pubkey"]), frow["source"], frow["class"]), diff
        )
        kept += 1
    return kept, dropped


def _migrate_signature_overrides(
    old: sqlite3.Connection, dash: sqlite3.Connection, out: sqlite3.Connection
) -> tuple[int, int]:
    import json

    kept = dropped = 0
    for row in old.execute("SELECT finding_id, sig_id, overrides FROM signature_override"):
        fid, sid = row["finding_id"], row["sig_id"]
        override = json.loads(row["overrides"])
        srow = dash.execute(
            "SELECT ks.pubkey, ks.source, f.class, s.r, s.s, s.msg_hash, sf.biased, sf.orientation "
            "FROM signature_finding sf "
            "JOIN finding f ON f.finding_id = sf.finding_id "
            "JOIN key_scope ks ON ks.scope_id = f.scope_id "
            "JOIN signature s ON s.sig_id = sf.sig_id "
            "WHERE sf.finding_id = ? AND sf.sig_id = ?",
            (fid, sid),
        ).fetchone()
        if srow is None:
            raise KeyError(
                f"signature_override (finding_id={fid}, sig_id={sid}) is absent from the authoring "
                f"dashboard {dashboard_hint(dash)} — wrong --dashboard?"
            )
        diff = _real_diff(override, dict(srow), SIGNATURE_OVERRIDE_COLUMNS)
        if not diff:
            dropped += 1
            continue
        review.save_signature_override(
            out,
            SigKey(
                bytes(srow["pubkey"]),
                srow["source"],
                srow["class"],
                bytes(srow["r"]),
                bytes(srow["s"]),
                bytes(srow["msg_hash"]),
            ),
            diff,
        )
        kept += 1
    return kept, dropped


def dashboard_hint(dash: sqlite3.Connection) -> str:
    n = dash.execute("SELECT COUNT(*) FROM key_scope").fetchone()[0]
    return f"(key_scope rows={n})"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m analysis.eval_viewer.migrate_overrides")
    parser.add_argument(
        "--in", dest="in_path", required=True, help="old id-keyed manual-eval sidecar"
    )
    parser.add_argument(
        "--dashboard", required=True, help="the dashboard.sqlite the review was AUTHORED against"
    )
    parser.add_argument("--out", required=True, help="the content-keyed sidecar to write")
    parser.add_argument("--force", action="store_true", help="overwrite --out if it already exists")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    summary = migrate(args.in_path, args.dashboard, args.out, force=args.force)
    print(summary)
    print(f"wrote content-keyed sidecar: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
