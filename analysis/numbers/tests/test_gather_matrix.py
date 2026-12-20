from __future__ import annotations

import pytest

from analysis.analyze import store
from analysis.numbers.macros import matrix_counts
from analysis.seed import replay


@pytest.fixture
def db(tmp_path):
    conn = store.connect(str(tmp_path / "t.sqlite"))
    store.ensure_schema(conn)
    yield conn
    conn.close()


def _finding(
    break_class: int,
    *,
    position: str | None = None,
    window_offset: int | None = None,
    bias_class: str = "zero-prefix",
):
    return store.FindingResult(
        break_class=break_class,
        bias_class=bias_class,
        bias_size=8,
        position=position,
        bias_offset=None,
        shared_pattern=None,
        needs_review=False,
        review_reason=None,
        biased_ordinals=(),
        orientations=(),
        window_offset=window_offset,
    )


def _scope(pubkey: bytes, source: str, algo: int, *findings):
    return store.ScopeResult(
        pubkey=pubkey,
        source=source,
        curve="secp256k1",
        algo=algo,
        recovered_private_key=b"\x11" * 32,
        signature_count=1,
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=(),
        findings=findings,
    )


def test_hnp_reuse_xkey_knownnonce_smallnonce_classes(db) -> None:
    store.write_scope(
        db,
        _scope(b"\x02" + b"\x01" * 32, "bitcoin", 1, _finding(replay.CLASS_HNP, position="prefix")),
    )
    store.write_scope(
        db,
        _scope(b"\x02" + b"\x02" * 32, "bitcoin", 1, _finding(replay.CLASS_INTRA_KEY_REUSE)),
    )
    store.write_scope(
        db,
        _scope(b"\x02" + b"\x03" * 32, "bitcoin", 1, _finding(replay.CLASS_CROSS_KEY_REUSE)),
    )
    store.write_scope(
        db, _scope(b"\x02" + b"\x04" * 32, "bitcoin", 1, _finding(replay.CLASS_K_EQUAL_D))
    )
    store.write_scope(
        db, _scope(b"\x02" + b"\x05" * 32, "bitcoin", 1, _finding(replay.CLASS_SMALL_NONCE))
    )
    store.write_scope(
        db, _scope(b"\x02" + b"\x06" * 32, "bitcoin", 1, _finding(replay.CLASS_SMALL_PRIVATEKEY))
    )
    db.commit()

    counts = matrix_counts(db)

    assert counts[("bitcoin", 1)] == {
        "hnp": 1,
        "reuse": 1,
        "xkey": 1,
        "singlesig": 2,
        "smallprivatekey": 1,
        "knownnonce": 1,
        "keqd": 1,
        "keqh": 0,
        "keqqx": 0,
        "keqqy": 0,
        "smallnonce": 1,
        "window": 0,
        "ehnp": 0,
        "zeroprefix": 1,
        "zerosuffix": 0,
        "commonprefix": 0,
        "commonsuffix": 0,
        "zerooffset": 0,
        "commonoffset": 0,
    }


def test_bias_classes_split_into_the_six_columns(db) -> None:
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x01" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_HNP, position="prefix", bias_class="common-suffix"),
        ),
    )
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x02" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_HNP, position="offset", bias_class="zero-offset"),
        ),
    )
    store.write_scope(
        db, _scope(b"\x02" + b"\x03" * 32, "bitcoin", 1, _finding(replay.CLASS_CROSS_KEY_REUSE))
    )
    db.commit()

    counts = matrix_counts(db)[("bitcoin", 1)]

    assert counts["commonsuffix"] == 1
    assert counts["zerooffset"] == 1
    assert counts["zeroprefix"] == 0
    assert counts["ehnp"] == 1
    assert counts["hnp"] == 2
    assert counts["xkey"] == 1


def test_known_nonce_splits_into_the_four_keq_subcolumns(db) -> None:
    scopes = [
        (b"\x0a", replay.CLASS_K_EQUAL_H),
        (b"\x0b", replay.CLASS_K_EQUAL_QX),
        (b"\x0c", replay.CLASS_K_EQUAL_QX),
        (b"\x0d", replay.CLASS_K_EQUAL_QY),
        (b"\x0e", replay.CLASS_K_EQUAL_QY),
        (b"\x0f", replay.CLASS_K_EQUAL_QY),
    ]
    for tag, break_class in scopes:
        store.write_scope(db, _scope(b"\x02" + tag * 32, "bitcoin", 1, _finding(break_class)))
    db.commit()

    counts = matrix_counts(db)[("bitcoin", 1)]

    assert (counts["keqd"], counts["keqh"], counts["keqqx"], counts["keqqy"]) == (0, 1, 2, 3)
    assert counts["knownnonce"] == 6
    assert counts["singlesig"] == 6


def test_window_counts_only_verified_scanning_window_keys(db) -> None:
    pubkey = b"\x02" + b"\x06" * 32
    finding = _finding(replay.CLASS_HNP, position="offset", window_offset=7)
    store.write_scope(db, _scope(pubkey, "bitcoin", 1, finding))
    db.commit()

    unverified = matrix_counts(db)[("bitcoin", 1)]
    assert unverified["hnp"] == 1
    assert unverified["ehnp"] == 1
    assert unverified["window"] == 0

    verified = matrix_counts(db, window_verified_keys=frozenset({pubkey}))[("bitcoin", 1)]
    assert verified["window"] == 1
    assert verified["hnp"] == 1
    assert verified["ehnp"] == 1


def test_window_offset_scope_excluded_when_pubkey_not_verified(db) -> None:
    pubkey = b"\x02" + b"\x08" * 32
    finding = _finding(replay.CLASS_HNP, position="prefix", window_offset=3)
    store.write_scope(db, _scope(pubkey, "bitcoin", 1, finding))
    db.commit()

    counts = matrix_counts(db, window_verified_keys=frozenset({b"\x02" + b"\x09" * 32}))
    assert counts[("bitcoin", 1)]["window"] == 0


def test_pooled_scope_is_excluded_from_the_matrix(db) -> None:
    store.write_scope(
        db,
        _scope(b"\x02" + b"\x07" * 32, "@pooled", 1, _finding(replay.CLASS_HNP, position="prefix")),
    )
    db.commit()

    counts = matrix_counts(db)

    assert ("@pooled", 1) not in counts
