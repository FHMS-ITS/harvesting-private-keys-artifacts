from __future__ import annotations

import sqlite3

from analysis.bundle.curves import CURVE_ORDER
from analysis.eval_viewer import review
from analysis.eval_viewer.bulk import Predicate, Target, build_plan, orient_for
from analysis.eval_viewer.data import Dataset
from analysis.eval_viewer.review import FindingKey, SigKey
from analysis.eval_viewer.tests.conftest import _DASHBOARD_SCHEMA
from analysis.seed import replay

_N = CURVE_ORDER["secp256k1"]
_ZERO_NONCE = b"\x00" * 32
_NEG_NONCE = (_N - 1).to_bytes(32, "big")
_NONFIT_NONCE = b"\x40" + b"\x00" * 31
_PK = b"\x02" + b"\x55" * 32


def _one_finding_dashboard(path: str, sigs: list[tuple[int, bytes, int, str]]) -> None:
    conn = sqlite3.connect(path)
    conn.executescript(_DASHBOARD_SCHEMA)
    conn.execute(
        "INSERT INTO key_scope (scope_id, pubkey, source, curve, algo, recovered_private_key, "
        "signature_count, analyzed_at_signature_count, exhibits_reuse) "
        "VALUES (1, ?, 'bitcoin', 'secp256k1', 0, ?, ?, ?, 0)",
        (_PK, bytes(range(32)), len(sigs), len(sigs)),
    )
    conn.execute(
        "INSERT INTO finding (finding_id, scope_id, class, bias_class, bias_size, position, "
        "needs_review) VALUES (1, 1, ?, 'zero-prefix', 8, 'prefix', 0)",
        (replay.CLASS_HNP,),
    )
    for sig_id, nonce, biased, orientation in sigs:
        conn.execute(
            "INSERT INTO signature (sig_id, scope_id, ordinal, r, s, msg_hash, source, nonce) "
            "VALUES (?, 1, ?, ?, ?, ?, 'bitcoin', ?)",
            (
                sig_id,
                sig_id,
                bytes([sig_id]) * 32,
                bytes([sig_id + 1]) * 32,
                bytes([sig_id + 2]) * 32,
                nonce,
            ),
        )
        conn.execute(
            "INSERT INTO signature_finding (finding_id, sig_id, biased, orientation) "
            "VALUES (1, ?, ?, ?)",
            (sig_id, biased, orientation),
        )
    conn.commit()
    conn.close()


def _zero_prefix_pred() -> Predicate:
    return Predicate(
        bias_classes=frozenset({"zero-prefix"}),
        bias_size_min=8,
        bias_size_max=8,
        position=None,
        source=None,
    )


def _ds_path(path: str, review_conn) -> Dataset:
    return Dataset(
        path, review_conn=review_conn[0], correlations_path=None, funds_dir=None, catalog_path=None
    )


def _ds(dash, review_conn) -> Dataset:
    return Dataset(
        dash.path,
        review_conn=review_conn[0],
        correlations_path=None,
        funds_dir=None,
        catalog_path=None,
    )


def _match_finding_a(bias_class: str, bias_size: int) -> tuple[Predicate, Target]:
    pred = Predicate(
        bias_classes=frozenset({"zero-prefix"}),
        bias_size_min=8,
        bias_size_max=8,
        position=None,
        source=None,
    )
    return pred, Target(bias_class=bias_class, bias_size=bias_size, auto_orient=False)


def test_identity_reclassification_writes_no_finding_override(dash, review_conn) -> None:
    ds = _ds(dash, review_conn)
    try:
        pred, target = _match_finding_a("zero-prefix", 8)
        plan = build_plan(ds, pred, target)
        assert plan.n_findings == 1
        assert plan.finding_overrides() == []
    finally:
        ds.close()


def test_real_reclassification_writes_diff_only_finding_override(dash, review_conn) -> None:
    ds = _ds(dash, review_conn)
    try:
        pred, target = _match_finding_a("common-prefix", 8)
        plan = build_plan(ds, pred, target)
        ovs = plan.finding_overrides()
        assert len(ovs) == 1
        fkey, ov = ovs[0]
        assert fkey == dash.finding_key_a
        assert ov == {"bias_class": "common-prefix"}
    finally:
        ds.close()


def test_apply_bulk_persists_content_keyed_override(dash, review_conn) -> None:
    conn, _ = review_conn
    ds = _ds(dash, review_conn)
    try:
        pred, target = _match_finding_a("common-prefix", 8)
        plan = build_plan(ds, pred, target)
        review.apply_bulk(conn, plan.finding_overrides(), plan.sig_overrides())
        assert review.get_finding_override(conn, dash.finding_key_a) == {
            "bias_class": "common-prefix"
        }
    finally:
        ds.close()


def test_apply_bulk_merges_into_existing_override(review_conn) -> None:
    conn, _ = review_conn
    fkey = FindingKey(_PK, "bitcoin", replay.CLASS_HNP)
    review.save_finding_override(conn, fkey, {"bias_size": 200})
    review.apply_bulk(conn, [(fkey, {"bias_class": "common-prefix"})], [])
    assert review.get_finding_override(conn, fkey) == {
        "bias_size": 200,
        "bias_class": "common-prefix",
    }


def test_apply_bulk_persists_signature_overrides(review_conn) -> None:
    conn, _ = review_conn
    skey = SigKey(_PK, "bitcoin", replay.CLASS_HNP, b"\x01" * 32, b"\x02" * 32, b"\x03" * 32)
    review.apply_bulk(conn, [], [(skey, {"orientation": "negated"})])
    assert review.get_signature_override(conn, skey) == {"orientation": "negated"}


def test_orient_for_selects_the_zeroing_orientation() -> None:
    assert orient_for(_ZERO_NONCE, "secp256k1", 8) == "as_is"
    assert orient_for(_NEG_NONCE, "secp256k1", 8) == "negated"
    assert orient_for(_NONFIT_NONCE, "secp256k1", 8) is None


def test_auto_orient_emits_negation_writes(review_conn, tmp_path) -> None:
    path = str(tmp_path / "dash.sqlite")
    _one_finding_dashboard(
        path,
        [
            (1, _NEG_NONCE, 1, "as_is"),
            (2, _ZERO_NONCE, 1, "as_is"),
        ],
    )
    ds = _ds_path(path, review_conn)
    try:
        plan = build_plan(ds, _zero_prefix_pred(), Target("zero-prefix", 8, auto_orient=True))
        assert plan.n_findings == 1
        assert plan.n_negated == 1
        sig_ovs = plan.sig_overrides()
        assert len(sig_ovs) == 1
        skey, ov = sig_ovs[0]
        assert skey == SigKey(
            _PK, "bitcoin", replay.CLASS_HNP, b"\x01" * 32, b"\x02" * 32, b"\x03" * 32
        )
        assert ov == {"orientation": "negated"}
        assert plan.finding_overrides() == []
    finally:
        ds.close()


def test_skip_guard_drops_a_finding_that_would_reduce_biased_coverage(
    review_conn, tmp_path
) -> None:
    path = str(tmp_path / "dash.sqlite")
    _one_finding_dashboard(
        path,
        [
            (1, _ZERO_NONCE, 1, "as_is"),
            (2, _NONFIT_NONCE, 1, "as_is"),
        ],
    )
    ds = _ds_path(path, review_conn)
    try:
        plan = build_plan(ds, _zero_prefix_pred(), Target("zero-prefix", 8, auto_orient=True))
        assert plan.n_findings == 0
        assert plan.n_skipped == 1
        assert plan.finding_overrides() == []
        assert plan.sig_overrides() == []
    finally:
        ds.close()
