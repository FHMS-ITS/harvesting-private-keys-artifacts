from __future__ import annotations

import sqlite3

from analysis.analyze import store
from analysis.analyze.store import ScopeResult, SigResult
from analysis.correlate import store as corr_store
from analysis.correlate.store import LeadResult


def _lead(
    length: int,
    *,
    flipped: bool = False,
    target: str = "cross-field",
    target_input: str | None = "d",
    toff: int = 0,
    target_bits: str | None = None,
) -> LeadResult:
    return LeadResult(
        flipped=flipped,
        target=target,
        target_input=target_input,
        nonce_offset_bits=0,
        target_offset_bits=toff,
        length_bits=length,
        target_bits=target_bits,
    )


def _sig(ordinal: int, nonce: bytes) -> SigResult:
    return SigResult(
        ordinal=ordinal,
        r=bytes([ordinal % 251 + 1]) * 32,
        s=bytes([ordinal % 241 + 1]) * 32,
        msg_hash=bytes([ordinal % 239 + 1]) * 32,
        source="bitcoin",
        nonce=nonce,
    )


def _scope(
    pubkey: bytes,
    source: str,
    sigs: tuple[SigResult, ...],
    *,
    curve: str = "secp256k1",
    algo: int = 1,
) -> ScopeResult:
    return ScopeResult(
        pubkey=pubkey,
        source=source,
        curve=curve,
        algo=algo,
        recovered_private_key=b"\x11" * 32,
        signature_count=len(sigs),
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=sigs,
        findings=(),
    )


Plan = tuple[ScopeResult, list[tuple[LeadResult, ...]]]


def _build(tmp_path, plans: list[Plan], *, attach: bool = True) -> sqlite3.Connection:
    dash_path = str(tmp_path / "dash.sqlite")
    corr_path = str(tmp_path / "correlations.sqlite")

    db = store.connect(dash_path)
    store.ensure_schema(db)
    for scope, _leads in plans:
        store.write_scope(db, scope)
    db.commit()
    db.close()

    cdb = corr_store.connect(corr_path)
    corr_store.ensure_schema(cdb)
    for scope, per_sig_leads in plans:
        corr_store.write_scope_leads(
            cdb,
            pubkey=scope.pubkey,
            source=scope.source,
            signature_count=scope.signature_count,
            sig_keys=[(s.r, s.msg_hash) for s in scope.signatures],
            per_sig_leads=per_sig_leads,
        )
    cdb.commit()
    cdb.close()

    conn = store.connect(dash_path)
    if attach:
        conn.execute("ATTACH DATABASE ? AS corr", (corr_path,))
    return conn


def test_top_lead_per_pubkey_picks_the_longest_run(tmp_path) -> None:
    pk = b"\x02" + b"\x01" * 32
    n1 = b"\x00" + b"\xaa" * 31
    n2 = b"\x00" + b"\xbb" * 31
    db = _build(
        tmp_path,
        [
            (_scope(pk, "bitcoin", (_sig(0, n1),)), [(_lead(24),)]),
            (_scope(pk, "electrum", (_sig(0, n2),)), [(_lead(48, target="sha256"),)]),
        ],
    )
    try:
        lead = store.top_lead_per_pubkey(db, [pk])[pk]
    finally:
        db.close()
    assert lead["length_bits"] == 48
    assert lead["target"] == "sha256"
    assert lead["source"] == "electrum"
    assert bytes(lead["nonce"]) == n2
    assert lead["curve"] == "secp256k1"


def test_target_bits_round_trip(tmp_path) -> None:
    pk = b"\x02" + b"\x20" * 32
    bits = "1010" * 8
    db = _build(
        tmp_path,
        [
            (
                _scope(pk, "bitcoin", (_sig(0, b"\x00" + b"\xa0" * 31),)),
                [(_lead(32, target_bits=bits),)],
            )
        ],
    )
    try:
        assert store.top_lead_per_pubkey(db, [pk])[pk]["target_bits"] == bits
        assert store.pubkey_leads_page(db, pk)[0]["target_bits"] == bits
    finally:
        db.close()


def test_correlation_daos_empty_without_a_correlations_file(tmp_path) -> None:
    pk = b"\x02" + b"\x01" * 32
    db = _build(
        tmp_path,
        [(_scope(pk, "bitcoin", (_sig(0, b"\x00" + b"\xaa" * 31),)), [(_lead(48),)])],
        attach=False,
    )
    try:
        assert store.top_lead_per_pubkey(db, [pk]) == {}
        assert store.pubkey_leads_page(db, pk) == []
        assert store.scopes_with_private_key_correlation(db, 16) == []
        assert store.scopes_with_rfc6979_last_nonce(db) == []
    finally:
        db.close()


def test_reused_r_leads_bind_by_full_content_key_not_r_alone(tmp_path) -> None:
    pk = b"\x02" + b"\x30" * 32
    r = b"\x07" * 32
    sig0 = SigResult(
        ordinal=0,
        r=r,
        s=b"\x01" * 32,
        msg_hash=b"\x10" * 32,
        source="bitcoin",
        nonce=b"\x00" + b"\xa0" * 31,
    )
    sig1 = SigResult(
        ordinal=1,
        r=r,
        s=b"\x02" * 32,
        msg_hash=b"\x11" * 32,
        source="bitcoin",
        nonce=b"\x00" + b"\xb0" * 31,
    )
    scope = ScopeResult(
        pubkey=pk,
        source="bitcoin",
        curve="secp256k1",
        algo=1,
        recovered_private_key=b"\x11" * 32,
        signature_count=2,
        exhibits_reuse=True,
        reuse_r=r,
        reuse_kind=2,
        signatures=(sig0, sig1),
        findings=(),
    )
    db = _build(tmp_path, [(scope, [(_lead(30, target="sha256"),), (_lead(50, target="md5"),)])])
    try:
        page = store.pubkey_leads_page(db, pk)
    finally:
        db.close()
    assert len(page) == 2
    by_len = {row["length_bits"]: row for row in page}
    assert by_len[50]["ordinal"] == 1 and bytes(by_len[50]["nonce"]) == sig1.nonce
    assert by_len[30]["ordinal"] == 0 and bytes(by_len[30]["nonce"]) == sig0.nonce


def test_top_lead_per_pubkey_partitions_by_pubkey(tmp_path) -> None:
    pk_a = b"\x02" + b"\x10" * 32
    pk_b = b"\x02" + b"\x11" * 32
    db = _build(
        tmp_path,
        [
            (_scope(pk_a, "bitcoin", (_sig(0, b"\x00" + b"\xa0" * 31),)), [(_lead(48),)]),
            (_scope(pk_b, "bitcoin", (_sig(0, b"\x00" + b"\xb0" * 31),)), [(_lead(30),)]),
        ],
    )
    try:
        top = store.top_lead_per_pubkey(db, [pk_a, pk_b])
    finally:
        db.close()
    assert set(top) == {pk_a, pk_b}
    assert top[pk_a]["length_bits"] == 48
    assert top[pk_b]["length_bits"] == 30


def test_top_lead_tie_break_is_deterministic(tmp_path) -> None:
    pk = b"\x02" + b"\x12" * 32
    db = _build(
        tmp_path,
        [
            (
                _scope(
                    pk,
                    "bitcoin",
                    (_sig(0, b"\x00" + b"\xa0" * 31), _sig(1, b"\x00" + b"\xa1" * 31)),
                ),
                [(_lead(40, target="zzz"),), (_lead(40, target="aaa"),)],
            )
        ],
    )
    try:
        top = store.top_lead_per_pubkey(db, [pk])[pk]
    finally:
        db.close()
    assert top["ordinal"] == 0
    assert top["target"] == "zzz"


def test_top_lead_absent_for_a_pubkey_with_no_leads(tmp_path) -> None:
    pk = b"\x02" + b"\x02" * 32
    db = _build(tmp_path, [(_scope(pk, "bitcoin", (_sig(0, b"\x00" + b"\xcc" * 31),)), [()])])
    try:
        assert store.top_lead_per_pubkey(db, [pk]) == {}
    finally:
        db.close()


def test_pubkey_leads_page_ranks_and_paginates(tmp_path) -> None:
    pk = b"\x02" + b"\x03" * 32
    db = _build(
        tmp_path,
        [
            (
                _scope(
                    pk,
                    "bitcoin",
                    (_sig(0, b"\x00" + b"\xa0" * 31), _sig(1, b"\x00" + b"\xa1" * 31)),
                ),
                [(_lead(10), _lead(30)), (_lead(50),)],
            )
        ],
    )
    try:
        page0 = store.pubkey_leads_page(db, pk, page=0, page_size=2)
        page1 = store.pubkey_leads_page(db, pk, page=1, page_size=2)
    finally:
        db.close()
    assert [row["length_bits"] for row in page0] == [50, 30]
    assert [row["length_bits"] for row in page1] == [10]
    assert page1[0]["source"] == "bitcoin"
    assert page1[0]["ordinal"] == 0
