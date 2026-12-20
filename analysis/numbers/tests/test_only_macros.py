from __future__ import annotations

import pytest

from analysis.analyze import store
from analysis.numbers.macros import (
    _ONLY_ATTACKS,
    OnlyCounts,
    _only_total_entries,
    _source_only_entries,
    only_counts,
)
from analysis.seed import replay


def _zero() -> dict[str, int]:
    return dict.fromkeys(_ONLY_ATTACKS, 0)


@pytest.fixture
def db(tmp_path):
    conn = store.connect(str(tmp_path / "t.sqlite"))
    store.ensure_schema(conn)
    yield conn
    conn.close()


def _finding(break_class: int, *, biased_ordinals: tuple[int, ...] = (), n_sigs: int = 0):
    return store.FindingResult(
        break_class=break_class,
        bias_class="zero-prefix",
        bias_size=8,
        position="prefix",
        bias_offset=None,
        shared_pattern=None,
        needs_review=False,
        review_reason=None,
        biased_ordinals=biased_ordinals,
        orientations=("as_is",) * n_sigs,
        window_offset=0,
    )


def _sig(ordinal: int):
    return store.SigResult(
        ordinal=ordinal,
        r=bytes([ordinal + 1]) * 32,
        s=b"\x22" * 32,
        msg_hash=b"\x33" * 32,
        source="bitcoin",
        nonce=b"\x01",
    )


def _scope(pubkey: bytes, source: str, algo: int, *findings, signatures=()):
    return store.ScopeResult(
        pubkey=pubkey,
        source=source,
        curve="secp256k1",
        algo=algo,
        recovered_private_key=b"\x11" * 32,
        signature_count=max((len(signatures), 1)),
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=tuple(signatures),
        findings=findings,
    )


def test_grand_key_only_counts_single_family_keys(db) -> None:
    store.write_scope(
        db, _scope(b"\x02" + b"\x05" * 32, "bitcoin", 1, _finding(replay.CLASS_SMALL_NONCE))
    )
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x0f" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_SMALL_NONCE),
            _finding(replay.CLASS_HNP),
        ),
    )
    db.commit()

    counts = only_counts(db)

    assert counts.key_grand["smallnonce"] == 1
    assert counts.key_grand["singlesig"] == 1
    assert counts.key_grand["hnp"] == 0


def test_umbrella_nesting_keqd_only(db) -> None:
    store.write_scope(
        db, _scope(b"\x02" + b"\x03" * 32, "bitcoin", 1, _finding(replay.CLASS_K_EQUAL_D))
    )
    db.commit()

    counts = only_counts(db)

    assert counts.key_grand["keqd"] == 1
    assert counts.key_grand["knownnonce"] == 1
    assert counts.key_grand["singlesig"] == 1
    assert counts.key_grand["smallnonce"] == 0
    assert counts.key_grand["hnp"] == 0


def test_cross_source_only_key_counts_per_source_grand_once(db) -> None:
    pk = b"\x02" + b"\x07" * 32
    store.write_scope(db, _scope(pk, "bitcoin", 1, _finding(replay.CLASS_SMALL_NONCE)))
    store.write_scope(db, _scope(pk, "electrum", 1, _finding(replay.CLASS_SMALL_NONCE)))
    db.commit()

    counts = only_counts(db)

    assert counts.key_grand["smallnonce"] == 1
    assert counts.key_by_group[("bitcoin", 1)]["smallnonce"] == 1
    assert counts.key_by_group[("electrum", 1)]["smallnonce"] == 1


def test_key_only_per_source_dedups_multi_finding_scope(db) -> None:
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x08" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_SMALL_NONCE),
            _finding(replay.CLASS_SMALL_NONCE),
        ),
    )
    db.commit()

    counts = only_counts(db)

    assert counts.key_by_group[("bitcoin", 1)]["smallnonce"] == 1
    assert counts.key_grand["smallnonce"] == 1


def test_badsigs_only_counts_distinct_biased_sigs(db) -> None:
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x05" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_SMALL_NONCE, biased_ordinals=(0, 1), n_sigs=3),
            signatures=(_sig(0), _sig(1), _sig(2)),
        ),
    )
    db.commit()

    counts = only_counts(db)

    assert counts.sig_grand["smallnonce"] == 2
    assert counts.sig_by_group[("bitcoin", 1)]["smallnonce"] == 2


def test_badsigs_only_dedups_sig_biased_under_two_findings(db) -> None:
    store.write_scope(
        db,
        _scope(
            b"\x02" + b"\x05" * 32,
            "bitcoin",
            1,
            _finding(replay.CLASS_SMALL_NONCE, biased_ordinals=(0,), n_sigs=2),
            _finding(replay.CLASS_SMALL_NONCE, biased_ordinals=(0,), n_sigs=2),
            signatures=(_sig(0), _sig(1)),
        ),
    )
    db.commit()

    counts = only_counts(db)

    assert counts.sig_grand["smallnonce"] == 1


def test_pooled_only_key_counts_in_grand_not_group(db) -> None:
    store.write_scope(
        db, _scope(b"\x02" + b"\x0a" * 32, "@pooled", 1, _finding(replay.CLASS_SMALL_NONCE))
    )
    db.commit()

    counts = only_counts(db)

    assert counts.key_grand["smallnonce"] == 1
    assert counts.sig_grand["smallnonce"] == 0
    assert counts.key_by_group == {}


def test_zero_finding_scope_in_no_only_family(db) -> None:
    store.write_scope(db, _scope(b"\x02" + b"\x0b" * 32, "bitcoin", 1))
    db.commit()

    counts = only_counts(db)

    assert all(value == 0 for value in counts.key_grand.values())
    assert counts.key_by_group == {}


def test_grand_only_entry_names_and_values() -> None:
    only = OnlyCounts(
        key_grand={**_zero(), "smallnonce": 103, "reuse": 5, "hnp": 7},
        key_by_group={},
        sig_grand={**_zero(), "smallnonce": 344, "reuse": 9},
        sig_by_group={},
    )
    values = {name: value for name, value, *_ in _only_total_entries(only)}

    assert values["smallnonceonly"] == 103
    assert values["hnponly"] == 7
    assert values["intrakeyreuseonly"] == 5
    assert values["smallnoncebadsigsonly"] == 344
    assert values["reusebadsigsonly"] == 9
    assert values["crosskeyreuseonly"] == 0


def test_source_only_entry_names_single_algo() -> None:
    only = OnlyCounts(
        key_grand={},
        key_by_group={("bitcoin", 1): {**_zero(), "smallnonce": 2}},
        sig_grand={},
        sig_by_group={("bitcoin", 1): {**_zero(), "smallnonce": 6}},
    )
    values = {name: value for name, value, *_ in _source_only_entries("bitcoin", {1: None}, only)}

    assert values["bitcoinbrokenkeyssmallnonceonly"] == 2
    assert values["bitcoinbadsigssmallnonceonly"] == 6


def test_source_only_entry_multi_algo_gets_summed_macro() -> None:
    only = OnlyCounts(
        key_grand={},
        key_by_group={
            ("bitcoin", 1): {**_zero(), "smallnonce": 2},
            ("bitcoin", 2): {**_zero(), "smallnonce": 3},
        },
        sig_grand={},
        sig_by_group={},
    )
    values = {
        name: value for name, value, *_ in _source_only_entries("bitcoin", {1: None, 2: None}, only)
    }

    assert values["bitcoinecdsabrokenkeyssmallnonceonly"] == 2
    assert values["bitcoinschnorrbrokenkeyssmallnonceonly"] == 3
    assert values["bitcoinbrokenkeyssmallnonceonly"] == 5
