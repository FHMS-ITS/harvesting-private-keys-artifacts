from __future__ import annotations

import pytest

from analysis.analyze import store
from analysis.numbers.macros import ConsistencyError, totals_by_pubkey
from analysis.seed import replay


@pytest.fixture
def db(tmp_path):
    conn = store.connect(str(tmp_path / "t.sqlite"))
    store.ensure_schema(conn)
    yield conn
    conn.close()


def _finding(break_class: int, *, position: str = "prefix", bias_class: str = "zero-prefix"):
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
        window_offset=0,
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


def test_totals_count_distinct_pubkeys_not_scopes(db) -> None:
    pk = b"\x02" + b"\x01" * 32
    store.write_scope(db, _scope(pk, "bitcoin", 1, _finding(replay.CLASS_HNP)))
    store.write_scope(db, _scope(pk, "electrum", 1, _finding(replay.CLASS_HNP)))
    db.commit()

    totals = totals_by_pubkey(db)

    assert totals.total_recovered == 1
    assert totals.by_algo == {1: 1}


def test_algo_totals_sum_to_total_recovered(db) -> None:
    store.write_scope(db, _scope(b"\x02" + b"\x01" * 32, "bitcoin", 1, _finding(replay.CLASS_HNP)))
    store.write_scope(db, _scope(b"\x02" + b"\x02" * 32, "bitcoin", 2, _finding(replay.CLASS_HNP)))
    store.write_scope(db, _scope(b"\x02" + b"\x03" * 32, "solana", 3, _finding(replay.CLASS_HNP)))
    db.commit()

    totals = totals_by_pubkey(db)

    assert totals.total_recovered == 3
    assert sum(totals.by_algo.values()) == totals.total_recovered


def test_class_totals(db) -> None:
    store.write_scope(db, _scope(b"\x02" + b"\x01" * 32, "bitcoin", 1, _finding(replay.CLASS_HNP)))
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x02" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_INTRA_KEY_REUSE),
        ),
    )
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x03" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_CROSS_KEY_REUSE),
        ),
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
    store.write_scope(
        db, _scope(b"\x02" + b"\x07" * 32, "bitcoin", 1, _finding(replay.CLASS_SMALL_PRIVATEKEY))
    )
    db.commit()

    totals = totals_by_pubkey(db)

    assert totals.hnp_recovered == 1
    assert totals.reuse_recovered == 2
    assert totals.known_nonce_recovered == 1
    assert totals.small_nonce_recovered == 1
    assert totals.small_privatekey_recovered == 2
    assert totals.single_sig_recovered == 2


def test_known_nonce_by_class_is_distinct_pubkeys_per_class_and_may_overlap(db) -> None:
    store.write_scope(
        db, _scope(b"\x02" + b"\x01" * 32, "bitcoin", 1, _finding(replay.CLASS_K_EQUAL_H))
    )
    store.write_scope(
        db, _scope(b"\x02" + b"\x02" * 32, "bitcoin", 1, _finding(replay.CLASS_K_EQUAL_QX))
    )
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x03" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_K_EQUAL_QX),
            _finding(replay.CLASS_K_EQUAL_QY),
        ),
    )
    store.write_scope(
        db, _scope(b"\x02" + b"\x04" * 32, "bitcoin", 1, _finding(replay.CLASS_K_EQUAL_QY))
    )
    store.write_scope(
        db, _scope(b"\x02" + b"\x05" * 32, "bitcoin", 1, _finding(replay.CLASS_K_EQUAL_QY))
    )
    db.commit()

    totals = totals_by_pubkey(db)

    assert totals.known_nonce_by_class == {3: 0, 6: 1, 7: 2, 8: 3}
    assert totals.known_nonce_recovered == 5
    assert totals.single_sig_recovered == 5


def test_reuse_split_and_bias_by_class_are_distinct_pubkeys(db) -> None:
    intra_pk = b"\x02" + b"\x01" * 32
    store.write_scope(db, _scope(intra_pk, "bitcoin", 1, _finding(replay.CLASS_INTRA_KEY_REUSE)))
    store.write_scope(db, _scope(intra_pk, "electrum", 1, _finding(replay.CLASS_INTRA_KEY_REUSE)))
    store.write_scope(
        db, _scope(b"\x02" + b"\x02" * 32, "bitcoin", 1, _finding(replay.CLASS_CROSS_KEY_REUSE))
    )
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x03" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_HNP, bias_class="zero-prefix"),
        ),
    )
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x04" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_HNP, bias_class="common-suffix"),
        ),
    )
    db.commit()

    totals = totals_by_pubkey(db)

    assert totals.intra_reuse_recovered == 1
    assert totals.cross_reuse_recovered == 1
    assert totals.reuse_recovered == 2
    assert totals.bias_by_class["zero-prefix"] == 1
    assert totals.bias_by_class["common-suffix"] == 1
    assert totals.bias_by_class["zero-suffix"] == 0
    assert totals.hnp_recovered == 2


def test_ehnp_recovered_is_hnp_with_offset_position(db) -> None:
    store.write_scope(
        db,
        _scope(b"\x02" + b"\x01" * 32, "bitcoin", 1, _finding(replay.CLASS_HNP, position="offset")),
    )
    store.write_scope(
        db,
        _scope(b"\x02" + b"\x02" * 32, "bitcoin", 1, _finding(replay.CLASS_HNP, position="prefix")),
    )
    db.commit()

    totals = totals_by_pubkey(db)

    assert totals.ehnp_recovered == 1
    assert totals.hnp_recovered == 2


def test_a_pubkey_with_algo_disagreeing_across_scopes_raises(db) -> None:
    pk = b"\x02" + b"\x01" * 32
    store.write_scope(db, _scope(pk, "bitcoin", 1, _finding(replay.CLASS_HNP)))
    store.write_scope(db, _scope(pk, "electrum", 2, _finding(replay.CLASS_HNP)))
    db.commit()

    with pytest.raises(ConsistencyError, match="algo"):
        totals_by_pubkey(db)
