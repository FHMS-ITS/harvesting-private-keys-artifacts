from __future__ import annotations

import json
import logging
import sqlite3

import pytest

from analysis.eval_viewer import review
from analysis.eval_viewer.data import Dataset
from analysis.eval_viewer.review import (
    ACCEPTED,
    FINDING_OVERRIDE_COLUMNS,
    REVIEW,
    FindingKey,
    SigKey,
    apply_override,
)
from analysis.seed import replay

_PK1 = b"\x02" + b"\x11" * 32
_PK2 = b"\x02" + b"\x22" * 32
_R = bytes(range(32))
_S = bytes(range(32, 64))
_H1 = bytes([1]) + bytes(range(65, 96))
_H2 = bytes([2]) + bytes(range(65, 96))
_FK1 = FindingKey(_PK1, "bitcoin", replay.CLASS_HNP)
_FK2 = FindingKey(_PK2, "bitcoin", replay.CLASS_HNP)
_SK1 = SigKey(_PK1, "bitcoin", replay.CLASS_HNP, _R, _S, _H1)
_SK2 = SigKey(_PK1, "bitcoin", replay.CLASS_HNP, _R, _S, _H2)


def test_verdict_save_get_roundtrip(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    pk = b"\x01" * 33
    review.save(conn, pk, ACCEPTED, "looks clean", ("zero-prefix ~8-10b",))
    got = review.get(conn, pk)
    assert got is not None
    assert got.verdict == ACCEPTED
    assert got.note == "looks clean"
    assert got.group_labels == ("zero-prefix ~8-10b",)
    assert got.reviewed_at > 0


def test_verdict_upsert_overwrites(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    pk = b"\x02" * 33
    review.save(conn, pk, ACCEPTED, None, ())
    review.save(conn, pk, REVIEW, "re-check", ("zero-prefix 8b",))
    got = review.get(conn, pk)
    assert got is not None
    assert got.verdict == REVIEW
    assert got.note == "re-check"
    assert review.all_verdicts(conn) == {pk: got}


def test_verdict_rejects_unknown_value(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    with pytest.raises(ValueError):
        review.save(conn, b"\x03" * 33, "maybe", None, ())


def test_finding_override_save_get_delete(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    ov = {"bias_size": 200, "bias_offset": None}
    assert review.get_finding_override(conn, _FK1) is None
    review.save_finding_override(conn, _FK1, ov)
    assert review.get_finding_override(conn, _FK1) == ov
    review.delete_finding_override(conn, _FK1)
    assert review.get_finding_override(conn, _FK1) is None
    review.delete_finding_override(conn, _FK1)


def test_finding_override_upsert(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    review.save_finding_override(conn, _FK1, {"bias_size": 200})
    review.save_finding_override(conn, _FK1, {"bias_size": 99})
    assert review.get_finding_override(conn, _FK1) == {"bias_size": 99}


def test_finding_override_all(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    review.save_finding_override(conn, _FK1, {"bias_size": 200})
    review.save_finding_override(conn, _FK2, {"position": "suffix"})
    assert review.all_finding_overrides(conn) == {
        _FK1: {"bias_size": 200},
        _FK2: {"position": "suffix"},
    }


def test_finding_override_rejects_bad_keys(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    with pytest.raises(ValueError):
        review.save_finding_override(conn, _FK1, {"bias_class": "zero-prefix", "not_a_column": 1})


def test_sig_override_distinct_content_keys(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    review.save_signature_override(conn, _SK1, {"biased": 0})
    review.save_signature_override(conn, _SK2, {"biased": 1})
    assert review.get_signature_override(conn, _SK1) == {"biased": 0}
    assert review.get_signature_override(conn, _SK2) == {"biased": 1}
    review.delete_signature_override(conn, _SK1)
    assert review.get_signature_override(conn, _SK1) is None
    assert review.get_signature_override(conn, _SK2) == {"biased": 1}


def test_sig_override_delete_for_finding(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    other = SigKey(_PK2, "bitcoin", replay.CLASS_HNP, _R, _S, _H1)
    review.save_signature_override(conn, _SK1, {"biased": 0})
    review.save_signature_override(conn, _SK2, {"orientation": "negated"})
    review.save_signature_override(conn, other, {"biased": 0})
    review.delete_signature_overrides_for_finding(conn, _FK1)
    assert review.all_signature_overrides(conn) == {other: {"biased": 0}}


def test_sig_override_all(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    other = SigKey(_PK2, "bitcoin", replay.CLASS_HNP, _R, _S, _H1)
    review.save_signature_override(conn, _SK1, {"biased": 0})
    review.save_signature_override(conn, _SK2, {"orientation": "negated"})
    review.save_signature_override(conn, other, {"biased": 0, "orientation": "ambiguous"})
    assert review.all_signature_overrides(conn) == {
        _SK1: {"biased": 0},
        _SK2: {"orientation": "negated"},
        other: {"biased": 0, "orientation": "ambiguous"},
    }


def test_sig_override_rejects_bad_keys(review_conn: tuple[sqlite3.Connection, str]) -> None:
    conn, _ = review_conn
    with pytest.raises(ValueError):
        review.save_signature_override(conn, _SK1, {"biased": 0, "sig_id": 99})


def test_apply_override_absent_key_keeps_value() -> None:
    row = {"bias_class": "zero-prefix", "bias_size": 8, "bias_offset": 42}
    out = apply_override(row, {}, FINDING_OVERRIDE_COLUMNS)
    assert out == row


def test_apply_override_present_value_replaces() -> None:
    row = {"bias_class": "zero-prefix", "bias_size": 8, "bias_offset": 42}
    out = apply_override(row, {"bias_size": 200}, FINDING_OVERRIDE_COLUMNS)
    assert out["bias_size"] == 200
    assert out["bias_class"] == "zero-prefix"


def test_apply_override_present_null_sets_none() -> None:
    row = {"bias_class": "zero-prefix", "bias_size": 8, "bias_offset": 42}
    out = apply_override(row, {"bias_offset": None}, FINDING_OVERRIDE_COLUMNS)
    assert out["bias_offset"] is None


def test_apply_override_input_not_mutated() -> None:
    row = {"bias_class": "zero-prefix", "bias_size": 8, "bias_offset": 42}
    out = apply_override(row, {"bias_size": 200}, FINDING_OVERRIDE_COLUMNS)
    assert out is not row
    assert row["bias_size"] == 8
    assert row["bias_offset"] == 42


def test_apply_override_accepts_sqlite_row(dash: object) -> None:
    conn = sqlite3.connect(dash.path)  # type: ignore[attr-defined]
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT bias_class, position, bias_size, bias_offset, window_offset "
            "FROM finding WHERE finding_id = 1"
        ).fetchone()
        out = apply_override(row, {"bias_size": 200}, FINDING_OVERRIDE_COLUMNS)
        assert out["bias_size"] == 200
        assert out["bias_class"] == "zero-prefix"
        assert out["bias_offset"] == 42
    finally:
        conn.close()


def _dataset(dash: object, review_conn: tuple[sqlite3.Connection, str]) -> Dataset:
    return Dataset(
        dash.path,  # type: ignore[attr-defined]
        review_conn=review_conn[0],
        correlations_path=None,
        funds_dir=None,
        catalog_path=None,
    )


def _group(ds: Dataset, pubkey: bytes, finding_id: int):
    return next(g for g in ds.detail(pubkey).groups if g.finding_id == finding_id)


def test_no_overrides_shows_dashboard_values(dash, review_conn) -> None:
    ds = _dataset(dash, review_conn)
    gi = _group(ds, dash.pubkey_a, dash.finding_id_a)
    assert gi.bias_size == 8
    assert gi.bias_offset == 42
    assert gi.window_offset == 7
    assert gi.group_label == "zero-prefix ~8-10b"
    assert gi.overrides is None
    ds.close()


def test_finding_override_applies_and_reflects_in_group(dash, review_conn) -> None:
    conn, _ = review_conn
    review.save_finding_override(conn, dash.finding_key_a, {"bias_offset": 99})
    ds = _dataset(dash, review_conn)
    gi = _group(ds, dash.pubkey_a, dash.finding_id_a)
    assert gi.bias_offset == 99
    assert gi.overrides == {"bias_offset": 99}
    ds.close()


def test_null_override_sets_group_field_to_none(dash, review_conn) -> None:
    conn, _ = review_conn
    review.save_finding_override(conn, dash.finding_key_a, {"bias_offset": None})
    ds = _dataset(dash, review_conn)
    gi = _group(ds, dash.pubkey_a, dash.finding_id_a)
    assert gi.bias_offset is None
    assert gi.overrides == {"bias_offset": None}
    ds.close()


def test_bias_size_override_reflos_whole_population(dash, review_conn) -> None:
    conn, _ = review_conn
    ds = _dataset(dash, review_conn)
    gi_a_before = _group(ds, dash.pubkey_a, dash.finding_id_a)
    gi_b_before = _group(ds, dash.pubkey_b, dash.finding_id_b)
    assert gi_a_before.group_label == "zero-prefix ~8-10b"
    assert gi_b_before.group_label == "zero-prefix ~8-10b"

    review.save_finding_override(conn, dash.finding_key_a, {"bias_size": 200})
    ds.rebuild()

    gi_a = _group(ds, dash.pubkey_a, dash.finding_id_a)
    gi_b = _group(ds, dash.pubkey_b, dash.finding_id_b)
    assert gi_a.bias_size == 200
    assert gi_a.group_label == "zero-prefix 200b"
    assert gi_b.group_label == "zero-prefix 10b"
    ds.close()


def test_revert_to_dashboard_drops_override(dash, review_conn) -> None:
    conn, _ = review_conn
    review.save_finding_override(conn, dash.finding_key_a, {"bias_size": 200})
    ds = _dataset(dash, review_conn)
    assert _group(ds, dash.pubkey_a, dash.finding_id_a).group_label == "zero-prefix 200b"

    review.delete_finding_override(conn, dash.finding_key_a)
    ds.rebuild()
    assert _group(ds, dash.pubkey_a, dash.finding_id_a).group_label == "zero-prefix ~8-10b"
    assert _group(ds, dash.pubkey_a, dash.finding_id_a).overrides is None
    ds.close()


def test_per_sig_biased_override_changes_counts(dash, review_conn) -> None:
    conn, _ = review_conn
    ds = _dataset(dash, review_conn)
    assert ds.detail(dash.pubkey_a).biased_sigs == 1

    review.save_signature_override(conn, dash.sig_key(dash.sig_ids_a[0]), {"biased": 0})
    ds.rebuild()
    detail = ds.detail(dash.pubkey_a)
    assert detail.biased_sigs == 0
    assert detail.nonces[0].biased is False
    ds.close()


def test_per_sig_orientation_override_shows_in_nonce_rows(dash, review_conn) -> None:
    conn, _ = review_conn
    ds = _dataset(dash, review_conn)
    assert ds.detail(dash.pubkey_a).nonces[0].orientation == "as_is"

    review.save_signature_override(
        conn, dash.sig_key(dash.sig_ids_a[0]), {"orientation": "negated"}
    )
    ds.rebuild()
    assert ds.detail(dash.pubkey_a).nonces[0].orientation == "negated"
    ds.close()


def test_sig_key_and_finding_key_round_trip_via_dataset(dash, review_conn) -> None:
    ds = _dataset(dash, review_conn)
    try:
        assert ds.finding_key(dash.finding_id_a) == dash.finding_key_a
        assert ds.sig_key(dash.finding_id_a, dash.sig_ids_a[0]) == dash.sig_key(dash.sig_ids_a[0])
    finally:
        ds.close()


def test_raw_finding_values_returns_dashboard_columns(dash, review_conn) -> None:
    ds = _dataset(dash, review_conn)
    assert ds.raw_finding_values(dash.finding_id_a) == {
        "bias_class": "zero-prefix",
        "position": "prefix",
        "bias_size": 8,
        "bias_offset": 42,
        "window_offset": 7,
    }
    ds.close()


def test_raw_finding_values_raises_for_absent_finding(dash, review_conn) -> None:
    ds = _dataset(dash, review_conn)
    with pytest.raises(KeyError):
        ds.raw_finding_values(999)
    ds.close()


def test_raw_sig_values_returns_dashboard_biased_orientation(dash, review_conn) -> None:
    ds = _dataset(dash, review_conn)
    assert ds.raw_sig_values(dash.finding_id_a) == {
        dash.sig_ids_a[0]: (True, "as_is"),
        dash.sig_ids_a[1]: (False, "as_is"),
    }
    ds.close()


def test_sig_overrides_for_finding_filters_by_finding(dash, review_conn) -> None:
    conn, _ = review_conn
    review.save_signature_override(conn, dash.sig_key(dash.sig_ids_a[0]), {"biased": 0})
    review.save_signature_override(conn, dash.sig_key(dash.sig_ids_b[0]), {"biased": 0})
    ds = _dataset(dash, review_conn)
    only_a = ds.sig_overrides_for_finding(dash.finding_id_a)
    assert set(only_a) == {(dash.finding_id_a, dash.sig_ids_a[0])}
    only_b = ds.sig_overrides_for_finding(dash.finding_id_b)
    assert set(only_b) == {(dash.finding_id_b, dash.sig_ids_b[0])}
    ds.close()


def test_orphan_finding_override_skipped_with_warning(dash, review_conn, caplog) -> None:
    conn, _ = review_conn
    orphan = FindingKey(b"\x02" + b"\x99" * 32, "bitcoin", replay.CLASS_HNP)
    review.save_finding_override(conn, orphan, {"bias_size": 5})
    with caplog.at_level(logging.WARNING, logger="analysis.eval_viewer"):
        ds = _dataset(dash, review_conn)
    try:
        assert any(
            orphan.pubkey.hex() in r.message and "orphan" in r.message for r in caplog.records
        )
        assert ds._finding_overrides == {}
    finally:
        ds.close()


def test_orphan_sig_overrides_skipped_with_warning(dash, review_conn, caplog) -> None:
    conn, _ = review_conn
    orphan_finding = SigKey(b"\x02" + b"\x99" * 32, "bitcoin", replay.CLASS_HNP, _R, _S, _H1)
    orphan_content = SigKey(dash.pubkey_a, "bitcoin", replay.CLASS_HNP, _R, _S, b"\xee" * 32)
    review.save_signature_override(conn, orphan_finding, {"biased": 0})
    review.save_signature_override(conn, orphan_content, {"biased": 0})
    with caplog.at_level(logging.WARNING, logger="analysis.eval_viewer"):
        ds = _dataset(dash, review_conn)
    try:
        msgs = [r.message for r in caplog.records]
        assert any(orphan_finding.pubkey.hex() in m and "orphan" in m for m in msgs)
        assert any("ee" * 32 in m and "orphan" in m for m in msgs)
        assert ds._sig_overrides == {}
    finally:
        ds.close()


def test_duplicate_signature_content_key_applies_to_all_rows(review_conn, tmp_path) -> None:
    from analysis.eval_viewer.tests.conftest import _DASHBOARD_SCHEMA

    conn, _ = review_conn
    path = str(tmp_path / "dup.sqlite")
    d = sqlite3.connect(path)
    d.executescript(_DASHBOARD_SCHEMA)
    pk = b"\x02" + b"\x33" * 32
    d.execute(
        "INSERT INTO key_scope (scope_id, pubkey, source, curve, algo, recovered_private_key, "
        "signature_count, analyzed_at_signature_count, exhibits_reuse) "
        "VALUES (1, ?, 'bitcoin', 'secp256k1', 0, ?, 2, 2, 0)",
        (pk, bytes(range(32))),
    )
    d.execute(
        "INSERT INTO finding (finding_id, scope_id, class, bias_class, bias_size, position, "
        "needs_review) VALUES (1, 1, ?, 'zero-prefix', 8, 'prefix', 0)",
        (replay.CLASS_HNP,),
    )
    r, s, h = bytes(range(32)), bytes(range(32, 64)), bytes(range(64, 96))
    d.executemany(
        "INSERT INTO signature (sig_id, scope_id, ordinal, r, s, msg_hash, source, nonce) "
        "VALUES (?, ?, ?, ?, ?, ?, 'bitcoin', ?)",
        [
            (1, 1, 1, r, s, h, b"\x00" * 32),
            (2, 1, 2, r, s, h, b"\x00" * 32),
        ],
    )
    d.executemany(
        "INSERT INTO signature_finding (finding_id, sig_id, biased, orientation) "
        "VALUES (?, ?, ?, ?)",
        [(1, 1, 1, "as_is"), (1, 2, 1, "as_is")],
    )
    d.commit()
    d.close()

    review.save_signature_override(
        conn, SigKey(pk, "bitcoin", replay.CLASS_HNP, r, s, h), {"orientation": "negated"}
    )
    ds = Dataset(path, review_conn=conn, correlations_path=None, funds_dir=None, catalog_path=None)
    try:
        oriented = {n.orientation for n in ds.detail(pk).nonces}
        assert oriented == {"negated"}
    finally:
        ds.close()


def test_finding_content_key_resolving_to_two_findings_fails_loud(review_conn, tmp_path) -> None:
    from analysis.eval_viewer.tests.conftest import _DASHBOARD_SCHEMA

    conn, _ = review_conn
    path = str(tmp_path / "dup_finding.sqlite")
    d = sqlite3.connect(path)
    d.executescript(_DASHBOARD_SCHEMA)
    pk = b"\x02" + b"\x44" * 32
    d.execute(
        "INSERT INTO key_scope (scope_id, pubkey, source, curve, algo, recovered_private_key, "
        "signature_count, analyzed_at_signature_count, exhibits_reuse) "
        "VALUES (1, ?, 'bitcoin', 'secp256k1', 0, ?, 0, 0, 0)",
        (pk, bytes(range(32))),
    )
    d.executemany(
        "INSERT INTO finding (finding_id, scope_id, class, bias_class, bias_size, position, "
        "needs_review) VALUES (?, 1, ?, 'zero-prefix', 8, 'prefix', 0)",
        [(1, replay.CLASS_HNP), (2, replay.CLASS_HNP)],
    )
    d.commit()
    d.close()

    review.save_finding_override(
        conn, FindingKey(pk, "bitcoin", replay.CLASS_HNP), {"bias_size": 9}
    )
    with pytest.raises(ValueError, match="resolves to 2 findings"):
        Dataset(path, review_conn=conn, correlations_path=None, funds_dir=None, catalog_path=None)


def test_dataset_builds_with_catalog(dash, review_conn, tmp_path) -> None:
    catalog_path = tmp_path / "known-nonces.json"
    catalog_path.write_text(json.dumps({"constants": [], "patterns": []}), encoding="utf-8")
    ds = Dataset(
        dash.path,
        review_conn=review_conn[0],
        correlations_path=None,
        funds_dir=None,
        catalog_path=str(catalog_path),
    )
    try:
        assert len(ds.items) == 2
    finally:
        ds.close()


def test_biased_nonce_ints_reads_biased_and_honours_override(dash, review_conn) -> None:
    conn, _ = review_conn
    ds = _dataset(dash, review_conn)
    try:
        assert ds._biased_nonce_ints(dash.finding_id_a) == [0]

        review.save_signature_override(conn, dash.sig_key(dash.sig_ids_a[0]), {"biased": 0})
        review.save_signature_override(conn, dash.sig_key(dash.sig_ids_a[1]), {"biased": 1})
        ds.rebuild()
        biased = ds._biased_nonce_ints(dash.finding_id_a)
        assert len(biased) == 1
        assert biased[0] != 0
    finally:
        ds.close()
