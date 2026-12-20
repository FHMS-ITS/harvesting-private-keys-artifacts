from __future__ import annotations

import json
import sqlite3
import time

import pytest

from analysis.eval_viewer import review
from analysis.eval_viewer.data import Dataset
from analysis.eval_viewer.migrate_overrides import migrate

_OLD_SCHEMA = """
CREATE TABLE key_review (
    pubkey BLOB PRIMARY KEY, verdict TEXT NOT NULL, note TEXT,
    group_labels TEXT NOT NULL, reviewed_at INTEGER NOT NULL
);
CREATE TABLE finding_override (
    finding_id INTEGER PRIMARY KEY, overrides TEXT NOT NULL, overridden_at INTEGER NOT NULL
);
CREATE TABLE signature_override (
    finding_id INTEGER NOT NULL, sig_id INTEGER NOT NULL, overrides TEXT NOT NULL,
    overridden_at INTEGER NOT NULL, PRIMARY KEY (finding_id, sig_id)
);
"""


def _build_old_sidecar(path: str, dash, *, extra_finding=None, extra_sig=None) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(_OLD_SCHEMA)
    now = int(time.time())
    conn.executemany(
        "INSERT INTO key_review (pubkey, verdict, note, group_labels, reviewed_at) "
        "VALUES (?, ?, ?, ?, ?)",
        [
            (dash.pubkey_a, "accepted", "ok", json.dumps(["zero-prefix ~8-10b"]), now),
            (dash.pubkey_b, "accepted", None, json.dumps(["zero-prefix ~8-10b"]), now),
        ],
    )
    finding_rows = [
        (dash.finding_id_a, json.dumps({"bias_size": 200}), now),
        (
            dash.finding_id_b,
            json.dumps({"bias_class": "zero-prefix", "bias_size": 10}),
            now,
        ),
    ]
    if extra_finding is not None:
        finding_rows.append(extra_finding)
    conn.executemany(
        "INSERT INTO finding_override (finding_id, overrides, overridden_at) VALUES (?, ?, ?)",
        finding_rows,
    )
    sig_rows = [
        (dash.finding_id_a, dash.sig_ids_a[0], json.dumps({"orientation": "negated"}), now),
        (dash.finding_id_a, dash.sig_ids_a[1], json.dumps({"biased": 0}), now),
    ]
    if extra_sig is not None:
        sig_rows.append(extra_sig)
    conn.executemany(
        "INSERT INTO signature_override (finding_id, sig_id, overrides, overridden_at) "
        "VALUES (?, ?, ?, ?)",
        sig_rows,
    )
    conn.commit()
    conn.close()


def test_migrate_keeps_real_drops_identity(dash, tmp_path) -> None:
    old = str(tmp_path / "old.sqlite")
    out = str(tmp_path / "new.sqlite")
    _build_old_sidecar(old, dash)

    summary = migrate(old, dash.path, out)

    assert summary.finding_kept == 1
    assert summary.finding_dropped_identity == 1
    assert summary.sig_kept == 1
    assert summary.sig_dropped_identity == 1
    assert summary.verdicts_copied == 2


def test_migrated_sidecar_is_content_keyed_and_consumable(dash, tmp_path) -> None:
    old = str(tmp_path / "old.sqlite")
    out = str(tmp_path / "new.sqlite")
    _build_old_sidecar(old, dash)
    migrate(old, dash.path, out)

    conn = review.connect(out)
    try:
        assert review.all_finding_overrides(conn) == {dash.finding_key_a: {"bias_size": 200}}
        assert review.all_signature_overrides(conn) == {
            dash.sig_key(dash.sig_ids_a[0]): {"orientation": "negated"}
        }
        assert set(review.all_verdicts(conn)) == {dash.pubkey_a, dash.pubkey_b}

        ds = Dataset(
            dash.path, review_conn=conn, correlations_path=None, funds_dir=None, catalog_path=None
        )
        try:
            gi = next(
                g for g in ds.detail(dash.pubkey_a).groups if g.finding_id == dash.finding_id_a
            )
            assert gi.bias_size == 200
            assert ds.detail(dash.pubkey_a).nonces[0].orientation == "negated"
        finally:
            ds.close()
    finally:
        conn.close()


def test_migrate_fails_loud_on_absent_finding(dash, tmp_path) -> None:
    old = str(tmp_path / "old.sqlite")
    out = str(tmp_path / "new.sqlite")
    now = int(time.time())
    _build_old_sidecar(old, dash, extra_finding=(999, json.dumps({"bias_size": 3}), now))
    with pytest.raises(KeyError, match="finding_id=999"):
        migrate(old, dash.path, out)


def test_migrate_fails_loud_on_absent_sig(dash, tmp_path) -> None:
    old = str(tmp_path / "old.sqlite")
    out = str(tmp_path / "new.sqlite")
    now = int(time.time())
    _build_old_sidecar(
        old,
        dash,
        extra_sig=(dash.finding_id_a, 999, json.dumps({"orientation": "negated"}), now),
    )
    with pytest.raises(KeyError, match="sig_id=999"):
        migrate(old, dash.path, out)


def test_migrate_refuses_existing_out_without_force(dash, tmp_path) -> None:
    old = str(tmp_path / "old.sqlite")
    out = str(tmp_path / "new.sqlite")
    _build_old_sidecar(old, dash)
    open(out, "wb").close()
    with pytest.raises(FileExistsError):
        migrate(old, dash.path, out)
    migrate(old, dash.path, out, force=True)
