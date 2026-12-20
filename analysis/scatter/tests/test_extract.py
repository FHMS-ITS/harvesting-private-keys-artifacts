from __future__ import annotations

from datetime import date, datetime
from unittest.mock import patch

import pytest

from analysis.analyze import store
from analysis.scatter import extract


def _scope(pubkey: bytes, source: str, height: int) -> store.ScopeResult:
    return store.ScopeResult(
        pubkey=pubkey,
        source=source,
        curve="secp256k1",
        algo=1,
        recovered_private_key=b"\x11" * 32,
        signature_count=2,
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=(
            store.SigResult(
                ordinal=0,
                r=b"\x01" * 32,
                s=b"\x02" * 32,
                msg_hash=b"\x03" * 32,
                source=source,
                nonce=b"\x00" * 32,
                block_time=None,
                block_height=height,
            ),
            store.SigResult(
                ordinal=1,
                r=b"\x04" * 32,
                s=b"\x05" * 32,
                msg_hash=b"\x06" * 32,
                source=source,
                nonce=b"\x11" * 32,
                block_time=None,
                block_height=height + 100,
            ),
        ),
        findings=(
            store.FindingResult(
                break_class=1,
                bias_class="zero-prefix",
                bias_size=192,
                position="prefix",
                bias_offset=None,
                shared_pattern=None,
                needs_review=False,
                review_reason=None,
                biased_ordinals=(0,),
                orientations=("as_is", "as_is"),
                window_offset=None,
            ),
        ),
        first_seen_height=height,
        first_seen_time=None,
    )


def _db(tmp_path, scopes):
    db = store.connect(str(tmp_path / "dash.sqlite"))
    store.ensure_schema(db)
    for s in scopes:
        store.write_scope(db, s)
    db.commit()
    return db


def test_extract_sqlite_height_axis(tmp_path) -> None:
    db = _db(
        tmp_path,
        [
            _scope(b"\x02" + b"\xa0" * 32, "bitcoin", 800_000),
            _scope(b"\x02" + b"\xa1" * 32, "bitcoin", 900_000),
        ],
    )
    try:
        records = extract.extract_sqlite(db, "bitcoin", axis="height")
    finally:
        db.close()
    assert len(records) == 2
    for rec in records:
        assert rec["algo"] == 1
        assert rec["bias_class"] == "zero-prefix"
        assert rec["size"] == 192
        assert len(rec["nonces"]) == 2
        for nrec in rec["nonces"]:
            assert "blk" in nrec
            assert "biased" in nrec
            assert "time" not in nrec
    assert records[0]["nonces"][0]["biased"] is True
    assert records[0]["nonces"][1]["biased"] is False


@patch("analysis.scatter.extract.block_to_timestamp")
def test_extract_sqlite_time_axis(mock_bts, tmp_path) -> None:
    mock_bts.return_value = datetime(2024, 6, 15, 12, 0, 0)
    db = _db(
        tmp_path,
        [
            _scope(b"\x02" + b"\xa0" * 32, "bitcoin", 800_000),
            _scope(b"\x02" + b"\xa1" * 32, "bitcoin", 900_000),
        ],
    )
    try:
        records = extract.extract_sqlite(db, "bitcoin", axis="time")
    finally:
        db.close()
    assert len(records) == 2
    for rec in records:
        for nrec in rec["nonces"]:
            assert "time" in nrec
            assert isinstance(nrec["time"], date)
            assert nrec["time"] == date(2024, 6, 15)


@patch("analysis.scatter.extract.block_to_timestamp")
def test_extract_sqlite_time_axis_fail_loud(mock_bts, tmp_path) -> None:
    mock_bts.return_value = None
    db = _db(tmp_path, [_scope(b"\x02" + b"\xa0" * 32, "bitcoin", 800_000)])
    try:
        with pytest.raises(RuntimeError, match="no timestamp"):
            extract.extract_sqlite(db, "bitcoin", axis="time")
    finally:
        db.close()


def test_extract_sqlite_empty_source(tmp_path) -> None:
    db = _db(tmp_path, [_scope(b"\x02" + b"\xa0" * 32, "bitcoin", 800_000)])
    try:
        records = extract.extract_sqlite(db, "eth-mainnet", axis="height")
    finally:
        db.close()
    assert records == []


def test_fetch_histories_raw_groups_per_key_in_ingest_seq_order(tmp_path, pg_conn) -> None:
    source = "bitcoin"
    pub_a = b"\x02" + b"\xa1" * 32
    pub_b = b"\x02" + b"\xb2" * 32
    pub_c = b"\x02" + b"\xc3" * 32
    db = _db(tmp_path, [_scope(p, source, 100) for p in (pub_a, pub_b, pub_c)])

    with pg_conn.cursor() as cur:
        cur.execute(
            "INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES (%s, 1, 1) RETURNING key_id",
            (pub_a,),
        )
        kid_a = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES (%s, 1, 1) RETURNING key_id",
            (pub_b,),
        )
        kid_b = cur.fetchone()[0]
        a_rows = [
            (20, b"\x01" * 32, b"\x11" * 32, b"\x21" * 32),
            (5, b"\x02" * 32, b"\x12" * 32, b"\x22" * 32),
            (12, b"\x03" * 32, b"\x13" * 32, b"\x23" * 32),
        ]
        for seq, r, s, h in a_rows:
            cur.execute(
                "INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (kid_a, r, s, h, source, seq),
            )
        cur.execute(
            "INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (kid_a, b"\x09" * 32, b"\x19" * 32, b"\x29" * 32, "other-source", 1),
        )
    pg_conn.commit()

    raw = extract.fetch_histories_raw(db, pg_conn, source)

    assert {k.pubkey: kid for k, kid in raw.present} == {pub_a: kid_a, pub_b: kid_b}
    assert set(raw.missing) == {pub_c}
    assert raw.rows_by_id[kid_a] == [
        (b"\x02" * 32, b"\x12" * 32, b"\x22" * 32, None),
        (b"\x03" * 32, b"\x13" * 32, b"\x23" * 32, None),
        (b"\x01" * 32, b"\x11" * 32, b"\x21" * 32, None),
    ]
    assert raw.rows_by_id[kid_b] == []
