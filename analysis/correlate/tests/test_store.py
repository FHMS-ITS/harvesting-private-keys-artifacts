from __future__ import annotations

import pytest

from analysis.correlate import store


def _lead(
    *, target: str, length: int, flipped: bool = False, target_bits: str | None = None
) -> store.LeadResult:
    return store.LeadResult(
        flipped=flipped,
        target=target,
        target_input="d",
        nonce_offset_bits=0,
        target_offset_bits=8,
        length_bits=length,
        target_bits=target_bits,
    )


def test_write_and_read_leads_by_content_key(tmp_path) -> None:
    db = store.connect(str(tmp_path / "correlations.sqlite"))
    store.ensure_schema(db)
    pubkey, source = b"\x02\xaa", "bitcoin"
    sig_keys = [(b"r0", b"h0"), (b"r1", b"h1"), (b"r2", b"h2")]
    per_sig_leads = [
        (_lead(target="sha256", length=24), _lead(target="cross-field", length=40)),
        (),
        (_lead(target="rfc6979:H(d|h)", length=32),),
    ]
    store.write_scope_leads(
        db,
        pubkey=pubkey,
        source=source,
        signature_count=3,
        sig_keys=sig_keys,
        per_sig_leads=per_sig_leads,
    )
    db.commit()

    rows = db.execute(
        "SELECT r, msg_hash, target, length_bits FROM correlation_lead ORDER BY r, length_bits"
    ).fetchall()
    assert [(bytes(r["r"]), bytes(r["msg_hash"]), r["target"], r["length_bits"]) for r in rows] == [
        (b"r0", b"h0", "sha256", 24),
        (b"r0", b"h0", "cross-field", 40),
        (b"r2", b"h2", "rfc6979:H(d|h)", 32),
    ]


def test_length_mismatch_between_sig_keys_and_leads_fails_loud(tmp_path) -> None:
    db = store.connect(str(tmp_path / "correlations.sqlite"))
    store.ensure_schema(db)
    with pytest.raises(ValueError, match="length mismatch"):
        store.write_scope_leads(
            db,
            pubkey=b"\x02\xaa",
            source="bitcoin",
            signature_count=2,
            sig_keys=[(b"r0", b"h0")],
            per_sig_leads=[(), ()],
        )


def test_watermark_records_and_reads_signature_count(tmp_path) -> None:
    db = store.connect(str(tmp_path / "correlations.sqlite"))
    store.ensure_schema(db)
    store.write_scope_leads(
        db,
        pubkey=b"\x02\xaa",
        source="bitcoin",
        signature_count=7,
        sig_keys=[(b"r", b"h")],
        per_sig_leads=[()],
    )
    store.write_scope_leads(
        db,
        pubkey=b"\x03\xbb",
        source="eth-mainnet",
        signature_count=9,
        sig_keys=[(b"r", b"h")],
        per_sig_leads=[()],
    )
    db.commit()
    assert store.read_watermarks(db) == {
        (b"\x02\xaa", "bitcoin"): 7,
        (b"\x03\xbb", "eth-mainnet"): 9,
    }


def test_read_floor_bits_none_until_stamped_then_roundtrips(tmp_path) -> None:
    db = store.connect(str(tmp_path / "correlations.sqlite"))
    store.ensure_schema(db)
    assert store.read_floor_bits(db) is None
    store.finalize(db, built_at="2026-01-01T00:00:00+00:00", floor_bits=32)
    assert store.read_floor_bits(db) == 32


def test_stamp_floor_records_floor_before_finalize(tmp_path) -> None:
    db = store.connect(str(tmp_path / "correlations.sqlite"))
    store.ensure_schema(db)
    assert store.read_floor_bits(db) is None
    store.stamp_floor(db, floor_bits=16, built_at="2026-01-01T00:00:00+00:00")
    assert store.read_floor_bits(db) == 16
    store.stamp_floor(db, floor_bits=16, built_at="2026-01-02T00:00:00+00:00")
    store.finalize(db, built_at="2026-01-03T00:00:00+00:00", floor_bits=16)
    assert store.read_floor_bits(db) == 16


def test_rewriting_a_scope_replaces_its_leads(tmp_path) -> None:
    db = store.connect(str(tmp_path / "correlations.sqlite"))
    store.ensure_schema(db)
    pubkey, source = b"\x02\xaa", "bitcoin"
    store.write_scope_leads(
        db,
        pubkey=pubkey,
        source=source,
        signature_count=1,
        sig_keys=[(b"r0", b"h0")],
        per_sig_leads=[(_lead(target="md5", length=20),)],
    )
    store.write_scope_leads(
        db,
        pubkey=pubkey,
        source=source,
        signature_count=2,
        sig_keys=[(b"r0", b"h0"), (b"r1", b"h1")],
        per_sig_leads=[(), (_lead(target="sha1", length=28),)],
    )
    db.commit()
    rows = db.execute("SELECT target, r FROM correlation_lead").fetchall()
    assert [(r["target"], bytes(r["r"])) for r in rows] == [("sha1", b"r1")]
    assert store.read_watermarks(db) == {(pubkey, source): 2}
