from __future__ import annotations

import pytest

from analysis.analyze import store
from analysis.numbers.macros import broken_keys_by_source
from analysis.seed import replay


@pytest.fixture
def db(tmp_path):
    conn = store.connect(str(tmp_path / "t.sqlite"))
    store.ensure_schema(conn)
    yield conn
    conn.close()


def _finding(break_class: int):
    return store.FindingResult(
        break_class=break_class,
        bias_class="zero-prefix",
        bias_size=8,
        position="prefix",
        bias_offset=None,
        shared_pattern=None,
        needs_review=False,
        review_reason=None,
        biased_ordinals=(),
        orientations=(),
        window_offset=0,
    )


def _scope(pubkey: bytes, source: str, algo: int):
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
        findings=(_finding(replay.CLASS_HNP),),
    )


def test_counts_recovered_keys_per_source(db) -> None:
    store.write_scope(db, _scope(b"\x02" + b"\x01" * 32, "bitcoin", 1))
    store.write_scope(db, _scope(b"\x02" + b"\x02" * 32, "bitcoin", 1))
    store.write_scope(db, _scope(b"\x02" + b"\x03" * 32, "solana", 3))
    db.commit()

    assert broken_keys_by_source(db) == {"bitcoin": 2, "solana": 1}


def test_a_pubkey_in_two_sources_counts_once_per_source(db) -> None:
    pk = b"\x02" + b"\x07" * 32
    store.write_scope(db, _scope(pk, "bitcoin", 1))
    store.write_scope(db, _scope(pk, "dnssec", 1))
    db.commit()

    assert broken_keys_by_source(db) == {"bitcoin": 1, "dnssec": 1}


def test_excludes_the_pooled_sentinel_source(db) -> None:
    store.write_scope(db, _scope(b"\x02" + b"\x04" * 32, "bitcoin", 1))
    store.write_scope(db, _scope(b"\x02" + b"\x05" * 32, "@pooled", 1))
    db.commit()

    counts = broken_keys_by_source(db)

    assert counts == {"bitcoin": 1}
    assert "@pooled" not in counts


def test_empty_when_no_recovered_keys(db) -> None:
    assert broken_keys_by_source(db) == {}
