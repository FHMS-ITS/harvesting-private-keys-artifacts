from __future__ import annotations

import hashlib
import sqlite3

import pytest

from analysis.eval_viewer import review
from analysis.eval_viewer.materialize import materialize_overridden_dashboard
from analysis.eval_viewer.review import FindingKey, SigKey
from analysis.seed import replay


def _open(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def _sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def test_materialize_applies_finding_and_sig_overrides(dash, review_conn, tmp_path) -> None:
    conn, review_path = review_conn
    review.save_finding_override(conn, dash.finding_key_a, {"bias_size": 200})
    review.save_signature_override(
        conn, dash.sig_key(dash.sig_ids_a[0]), {"biased": 0, "orientation": "negated"}
    )
    out = str(tmp_path / "out.sqlite")

    summary = materialize_overridden_dashboard(dash.path, review_path, out)

    assert summary.finding_overrides_applied == 1
    assert summary.signature_overrides_applied == 1
    assert summary.orphans_skipped == 0

    db = _open(out)
    try:
        f1 = db.execute("SELECT * FROM finding WHERE finding_id = 1").fetchone()
        assert f1["bias_size"] == 200
        assert f1["bias_class"] == "zero-prefix"
        assert f1["bias_offset"] == 42
        f2 = db.execute("SELECT * FROM finding WHERE finding_id = 2").fetchone()
        assert f2["bias_size"] == 10

        sf11 = db.execute(
            "SELECT biased, orientation FROM signature_finding WHERE finding_id = 1 AND sig_id = 1"
        ).fetchone()
        assert sf11["biased"] == 0
        assert sf11["orientation"] == "negated"
        sf12 = db.execute(
            "SELECT biased, orientation FROM signature_finding WHERE finding_id = 1 AND sig_id = 2"
        ).fetchone()
        assert sf12["biased"] == 0
        assert sf12["orientation"] == "as_is"
    finally:
        db.close()


def test_materialize_null_override_bakes_as_sql_null(dash, review_conn, tmp_path) -> None:
    conn, review_path = review_conn
    review.save_finding_override(
        conn, dash.finding_key_a, {"bias_offset": None, "window_offset": 99}
    )
    out = str(tmp_path / "out.sqlite")
    materialize_overridden_dashboard(dash.path, review_path, out)

    db = _open(out)
    try:
        row = db.execute(
            "SELECT bias_offset, window_offset FROM finding WHERE finding_id = 1"
        ).fetchone()
        assert row["bias_offset"] is None
        assert row["window_offset"] == 99
    finally:
        db.close()


def test_materialize_summary_str(dash, review_conn, tmp_path) -> None:
    conn, review_path = review_conn
    review.save_finding_override(conn, dash.finding_key_a, {"bias_size": 200})
    out = str(tmp_path / "out.sqlite")
    summary = materialize_overridden_dashboard(dash.path, review_path, out)
    assert "1 finding overrides" in str(summary)
    assert "0 signature overrides" in str(summary)
    assert "0 orphans skipped" in str(summary)


def test_materialize_refuses_existing_without_force(dash, review_conn, tmp_path) -> None:
    conn, review_path = review_conn
    out = str(tmp_path / "out.sqlite")
    open(out, "wb").close()
    with pytest.raises(FileExistsError):
        materialize_overridden_dashboard(dash.path, review_path, out)


def test_materialize_force_overwrites_existing(dash, review_conn, tmp_path) -> None:
    conn, review_path = review_conn
    review.save_finding_override(conn, dash.finding_key_a, {"bias_size": 200})
    out = str(tmp_path / "out.sqlite")
    with open(out, "wb") as fh:
        fh.write(b"garbage that is not a sqlite file")
    materialize_overridden_dashboard(dash.path, review_path, out, force=True)
    db = _open(out)
    try:
        assert (
            db.execute("SELECT bias_size FROM finding WHERE finding_id = 1").fetchone()["bias_size"]
            == 200
        )
    finally:
        db.close()


def test_materialize_source_unchanged(dash, review_conn, tmp_path) -> None:
    conn, review_path = review_conn
    review.save_finding_override(conn, dash.finding_key_a, {"bias_size": 200})
    review.save_signature_override(conn, dash.sig_key(dash.sig_ids_a[0]), {"biased": 0})
    before = _sha256(dash.path)
    out = str(tmp_path / "out.sqlite")
    materialize_overridden_dashboard(dash.path, review_path, out)
    assert _sha256(dash.path) == before


def test_materialize_counts_and_skips_orphans(dash, review_conn, tmp_path) -> None:
    conn, review_path = review_conn
    review.save_finding_override(
        conn, FindingKey(b"\x02" + b"\x99" * 32, "bitcoin", replay.CLASS_HNP), {"bias_size": 5}
    )
    review.save_finding_override(conn, dash.finding_key_a, {"bias_size": 200})
    review.save_signature_override(
        conn,
        SigKey(
            b"\x02" + b"\x99" * 32,
            "bitcoin",
            replay.CLASS_HNP,
            bytes(range(32)),
            bytes(range(32, 64)),
            b"\x01" * 32,
        ),
        {"biased": 0},
    )
    review.save_signature_override(
        conn,
        SigKey(
            dash.pubkey_a,
            "bitcoin",
            replay.CLASS_HNP,
            bytes(range(32)),
            bytes(range(32, 64)),
            b"\xee" * 32,
        ),
        {"biased": 0},
    )
    review.save_signature_override(conn, dash.sig_key(dash.sig_ids_a[0]), {"biased": 0})
    out = str(tmp_path / "out.sqlite")

    summary = materialize_overridden_dashboard(dash.path, review_path, out)

    assert summary.finding_overrides_applied == 1
    assert summary.signature_overrides_applied == 1
    assert summary.orphans_skipped == 3


def test_materialize_empty_sidecar_is_a_clean_copy(dash, review_conn, tmp_path) -> None:
    _conn, review_path = review_conn
    out = str(tmp_path / "out.sqlite")
    summary = materialize_overridden_dashboard(dash.path, review_path, out)
    assert summary.finding_overrides_applied == 0
    assert summary.signature_overrides_applied == 0
    assert _sha256(out) == _sha256(dash.path)


def test_materialize_is_deterministic(dash, review_conn, tmp_path) -> None:
    conn, review_path = review_conn
    review.save_finding_override(conn, dash.finding_key_a, {"bias_size": 200})
    review.save_signature_override(
        conn, dash.sig_key(dash.sig_ids_a[0]), {"biased": 0, "orientation": "negated"}
    )
    out1 = str(tmp_path / "out1.sqlite")
    out2 = str(tmp_path / "out2.sqlite")
    materialize_overridden_dashboard(dash.path, review_path, out1)
    materialize_overridden_dashboard(dash.path, review_path, out2)
    assert _sha256(out1) == _sha256(out2)


def test_materialize_creates_parent_dir(dash, review_conn, tmp_path) -> None:
    _conn, review_path = review_conn
    out = str(tmp_path / "nested" / "deep" / "out.sqlite")
    materialize_overridden_dashboard(dash.path, review_path, out)
    import os

    assert os.path.exists(out)
