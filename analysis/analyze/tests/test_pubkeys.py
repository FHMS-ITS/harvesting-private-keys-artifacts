from __future__ import annotations

import pytest

from analysis.analyze import store
from analysis.analyze.store import FindingResult, PubkeyFilter, ScopeResult


def _finding(
    bias_class: str,
    *,
    break_class: int = 1,
    bias_size: int | None = None,
    needs_review: bool = False,
) -> FindingResult:
    return FindingResult(
        break_class=break_class,
        bias_class=bias_class,
        bias_size=bias_size,
        position=None,
        bias_offset=None,
        shared_pattern=None,
        needs_review=needs_review,
        review_reason=None,
        biased_ordinals=(),
        orientations=(),
        window_offset=0,
    )


def _scope(  # noqa: PLR0913
    pubkey: bytes,
    source: str,
    *,
    curve: str = "secp256k1",
    algo: int = 1,
    sig_count: int = 1,
    findings: tuple[FindingResult, ...] = (),
) -> ScopeResult:
    return ScopeResult(
        pubkey=pubkey,
        source=source,
        curve=curve,
        algo=algo,
        recovered_private_key=b"\x11" * 32,
        signature_count=sig_count,
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=(),
        findings=findings,
    )


@pytest.fixture
def db(tmp_path):
    conn = store.connect(str(tmp_path / "t.sqlite"))
    store.ensure_schema(conn)
    yield conn
    conn.close()


def test_list_pubkeys_aggregates_sources_into_one_row(db) -> None:
    pk = b"\x02" + b"\xaa" * 32
    store.write_scope(db, _scope(pk, "bitcoin", sig_count=3, findings=(_finding("zero-prefix"),)))
    store.write_scope(db, _scope(pk, "electrum", sig_count=4, findings=(_finding("zero-prefix"),)))
    db.commit()

    rows = store.list_pubkeys(db, flt=PubkeyFilter())

    assert len(rows) == 1
    row = rows[0]
    assert bytes(row["pubkey"]) == pk
    assert sorted(row["sources"].split(",")) == ["bitcoin", "electrum"]
    assert row["sig_total"] == 7


def _pubkeys(rows) -> set[bytes]:
    return {bytes(r["pubkey"]) for r in rows}


def test_require_selects_pubkeys_exhibiting_the_cause(db) -> None:
    hit = b"\x02" + b"\x01" * 32
    miss = b"\x02" + b"\x02" * 32
    store.write_scope(db, _scope(hit, "bitcoin", findings=(_finding("common-offset"),)))
    store.write_scope(db, _scope(miss, "bitcoin", findings=(_finding("zero-prefix"),)))
    db.commit()

    rows = store.list_pubkeys(db, flt=PubkeyFilter(require=("common-offset",)))

    assert _pubkeys(rows) == {hit}


def test_exclude_drops_pubkeys_exhibiting_the_cause(db) -> None:
    keep = b"\x02" + b"\x03" * 32
    drop = b"\x02" + b"\x04" * 32
    store.write_scope(db, _scope(keep, "bitcoin", findings=(_finding("common-offset"),)))
    store.write_scope(
        db,
        _scope(drop, "bitcoin", findings=(_finding("common-offset"), _finding("zero-prefix"))),
    )
    db.commit()

    rows = store.list_pubkeys(
        db, flt=PubkeyFilter(require=("common-offset",), exclude=("zero-prefix",))
    )

    assert _pubkeys(rows) == {keep}


def test_require_is_coupled_within_a_single_source(db) -> None:
    together = b"\x02" + b"\x05" * 32
    split = b"\x02" + b"\x06" * 32
    store.write_scope(
        db,
        _scope(together, "bitcoin", findings=(_finding("common-offset"), _finding("zero-prefix"))),
    )
    store.write_scope(db, _scope(split, "bitcoin", findings=(_finding("common-offset"),)))
    store.write_scope(db, _scope(split, "electrum", findings=(_finding("zero-prefix"),)))
    db.commit()

    rows = store.list_pubkeys(db, flt=PubkeyFilter(require=("common-offset", "zero-prefix")))

    assert _pubkeys(rows) == {together}


def test_source_pins_the_coupled_scope(db) -> None:
    pk = b"\x02" + b"\x07" * 32
    store.write_scope(db, _scope(pk, "bitcoin", findings=(_finding("common-offset"),)))
    store.write_scope(db, _scope(pk, "electrum", findings=(_finding("zero-prefix"),)))
    db.commit()

    in_bitcoin = store.list_pubkeys(
        db, flt=PubkeyFilter(source="bitcoin", require=("common-offset",))
    )
    in_electrum = store.list_pubkeys(
        db, flt=PubkeyFilter(source="electrum", require=("common-offset",))
    )

    assert _pubkeys(in_bitcoin) == {pk}
    assert _pubkeys(in_electrum) == set()


def test_exact_rejects_a_scope_with_a_cause_outside_require(db) -> None:
    only = b"\x02" + b"\x08" * 32
    plus = b"\x02" + b"\x09" * 32
    store.write_scope(db, _scope(only, "bitcoin", findings=(_finding("common-offset"),)))
    store.write_scope(
        db,
        _scope(plus, "bitcoin", findings=(_finding("common-offset"), _finding("zero-prefix"))),
    )
    db.commit()

    exact_on = store.list_pubkeys(db, flt=PubkeyFilter(require=("common-offset",), exact=True))
    exact_off = store.list_pubkeys(db, flt=PubkeyFilter(require=("common-offset",), exact=False))

    assert _pubkeys(exact_on) == {only}
    assert _pubkeys(exact_off) == {only, plus}


def test_exact_with_empty_require_is_a_noop(db) -> None:
    a = b"\x02" + b"\x0a" * 32
    b = b"\x02" + b"\x0b" * 32
    store.write_scope(db, _scope(a, "bitcoin", findings=(_finding("common-offset"),)))
    store.write_scope(db, _scope(b, "bitcoin", findings=(_finding("zero-prefix"),)))
    db.commit()

    rows = store.list_pubkeys(db, flt=PubkeyFilter(exact=True))

    assert _pubkeys(rows) == {a, b}


def test_curve_and_algo_facets(db) -> None:
    k1 = b"\x02" + b"\x0c" * 32
    ed = b"\x03" + b"\x0d" * 32
    store.write_scope(
        db, _scope(k1, "bitcoin", curve="secp256k1", algo=1, findings=(_finding("x"),))
    )
    store.write_scope(
        db, _scope(ed, "solana", curve="edwards25519", algo=3, findings=(_finding("x"),))
    )
    db.commit()

    assert _pubkeys(store.list_pubkeys(db, flt=PubkeyFilter(curves=("edwards25519",)))) == {ed}
    assert _pubkeys(store.list_pubkeys(db, flt=PubkeyFilter(algos=(1,)))) == {k1}


def test_pubkey_prefix_facet(db) -> None:
    a = bytes.fromhex("02ab") + b"\x00" * 31
    b = bytes.fromhex("02cd") + b"\x00" * 31
    store.write_scope(db, _scope(a, "bitcoin", findings=(_finding("x"),)))
    store.write_scope(db, _scope(b, "bitcoin", findings=(_finding("x"),)))
    db.commit()

    assert _pubkeys(store.list_pubkeys(db, flt=PubkeyFilter(pubkey_hex_prefix="02ab"))) == {a}


def test_count_pubkeys_matches_the_filter(db) -> None:
    for i in range(3):
        pk = b"\x02" + bytes([0x20 + i]) * 32
        store.write_scope(db, _scope(pk, "bitcoin", findings=(_finding("common-offset"),)))
    lone = b"\x02" + b"\x30" * 32
    store.write_scope(db, _scope(lone, "bitcoin", findings=(_finding("zero-prefix"),)))
    db.commit()

    assert store.count_pubkeys(db) == 4
    assert store.count_pubkeys(db, flt=PubkeyFilter(require=("common-offset",))) == 3


def test_needs_review_facet(db) -> None:
    flagged = b"\x02" + b"\x50" * 32
    clean = b"\x02" + b"\x51" * 32
    store.write_scope(
        db, _scope(flagged, "bitcoin", findings=(_finding("unknown", needs_review=True),))
    )
    store.write_scope(db, _scope(clean, "bitcoin", findings=(_finding("common-offset"),)))
    db.commit()

    rows = store.list_pubkeys(db, flt=PubkeyFilter(needs_review=True))

    assert _pubkeys(rows) == {flagged}


def test_pubkeys_restriction_scopes_the_population(db) -> None:
    a = b"\x02" + b"\x60" * 32
    b = b"\x02" + b"\x61" * 32
    c = b"\x02" + b"\x62" * 32
    for pk in (a, b, c):
        store.write_scope(db, _scope(pk, "bitcoin", findings=(_finding("common-offset"),)))
    db.commit()

    assert _pubkeys(store.list_pubkeys(db, flt=PubkeyFilter(pubkeys=(a, c)))) == {a, c}
    assert store.list_pubkeys(db, flt=PubkeyFilter(pubkeys=())) == []
    assert _pubkeys(store.list_pubkeys(db, flt=PubkeyFilter(pubkeys=None))) == {a, b, c}


def test_pubkey_findings_groups_by_pubkey_with_source_and_size(db) -> None:
    pk = b"\x02" + b"\x40" * 32
    store.write_scope(
        db, _scope(pk, "bitcoin", findings=(_finding("common-offset", bias_size=12),))
    )
    store.write_scope(db, _scope(pk, "electrum", findings=(_finding("zero-prefix", bias_size=8),)))
    db.commit()

    got = store.pubkey_findings(db, [pk])

    tags = {(r["source"], r["bias_class"], r["bias_size"]) for r in got[pk]}
    assert tags == {("bitcoin", "common-offset", 12), ("electrum", "zero-prefix", 8)}
