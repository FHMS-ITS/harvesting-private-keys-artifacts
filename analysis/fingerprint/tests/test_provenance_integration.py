from __future__ import annotations

import psycopg
from psycopg.types.json import Jsonb

from analysis.analyze import store
from analysis.analyze.store import FindingResult, ScopeResult
from analysis.bundle.curves import CURVE_ORDER
from analysis.fingerprint import provenance
from analysis.seed import replay, signing

_CURVE = "secp256k1"
_CODE = 1
_N = CURVE_ORDER[_CURVE]
_BITLEN = _N.bit_length()
_D = 0xBADC0FFEE_1234
_SOURCE = "fp-int-src"


def _clean(seed: int) -> int:
    return (1 << (_BITLEN - 1)) | (seed & ((1 << (_BITLEN - 1)) - 1))


def _zero_prefix(seed: int) -> int:
    return ((seed & 0xFFFF) | 1) << 120


def _sign(k: int, i: int) -> signing.SignedSig:
    return signing.sign(_CURVE, signing.ECDSA, _D, k, 0x100 + i, normalized=False)


def _seed_pg(conn: psycopg.Connection, pre_nonces: list[int]) -> None:
    pre = [_sign(k, i) for i, k in enumerate(pre_nonces)]
    win = [_sign(0x777 + j, 500 + j) for j in range(3)]
    pub, priv = win[0].pubkey, win[0].recovered_key
    blob = replay.hnp_replay(
        _CODE,
        signing.ECDSA,
        [replay.ReplaySig(sg.r, sg.msg_hash, replay.AS_IS) for sg in win],
        window_offset=len(pre),
        bias={
            "bias_type": 1,
            "bias_position": 1,
            "bias_size": 16,
            "signature_count": 3,
            "normalized": False,
        },
        reduction={"reduction": "flatter", "reduction_params": {}},
    )
    with conn.cursor() as cur:
        cur.execute("TRUNCATE bn.pubkeys, bn.keys, bn.signatures, bn.key_break_class")
        cur.execute(
            "INSERT INTO bn.sources (source, normalized) VALUES (%s, %s) ON CONFLICT DO NOTHING",
            (_SOURCE, False),
        )
        cur.execute(
            "INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES (%s, %s, %s) RETURNING key_id",
            (pub, _CODE, signing.ECDSA),
        )
        key_id = cur.fetchone()[0]
        cur.execute(
            "INSERT INTO bn.keys (pubkey, source, curve, algo, status, recovered_private_key, "
            "signature_count) VALUES (%s, %s, %s, %s, 2, %s, %s)",
            (pub, _SOURCE, _CODE, signing.ECDSA, priv, len(pre) + len(win)),
        )
        for seq, sg in enumerate(pre, start=1):
            cur.execute(
                "INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (key_id, sg.r, sg.s, sg.msg_hash, _SOURCE, seq),
            )
        for seq, sg in enumerate(win, start=100):
            cur.execute(
                "INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (key_id, sg.r, sg.s, sg.msg_hash, _SOURCE, seq),
            )
        cur.execute(
            "INSERT INTO bn.key_break_class (pubkey, source, class, replay) "
            "VALUES (%s, %s, %s, %s)",
            (pub, _SOURCE, replay.CLASS_HNP, Jsonb(blob)),
        )
    conn.commit()


def _dash() -> store.sqlite3.Connection:
    pub = _sign(0x777, 500).pubkey
    dash = store.connect(":memory:")
    store.ensure_schema(dash)
    finding = FindingResult(
        break_class=1,
        bias_class="zero-prefix",
        bias_size=16,
        position="prefix",
        bias_offset=None,
        shared_pattern=bytes(32),
        needs_review=False,
        review_reason=None,
        biased_ordinals=(),
        orientations=(),
        window_offset=4,
    )
    store.write_scope(
        dash,
        ScopeResult(
            pubkey=pub,
            source=_SOURCE,
            curve=_CURVE,
            algo=signing.ECDSA,
            recovered_private_key=_sign(0x777, 500).recovered_key,
            signature_count=1,
            exhibits_reuse=False,
            reuse_r=None,
            reuse_kind=None,
            signatures=(),
            findings=(finding,),
        ),
    )
    dash.commit()
    return dash


def test_clean_oldest_window_is_verified(pg_url) -> None:
    with psycopg.connect(pg_url) as conn:
        _seed_pg(conn, [_clean(i) for i in range(5)])
        facts = provenance.build(conn, _dash())
    assert facts.scanning_window_only == 1
    assert facts.scanning_window_only_verified == 1
    assert len(facts.scanning_window_only_verified_keys) == 1
    assert facts.warnings == ()


def test_fully_biased_oldest_window_is_flagged(pg_url) -> None:
    with psycopg.connect(pg_url) as conn:
        _seed_pg(conn, [_zero_prefix(1), _zero_prefix(2), _zero_prefix(3), _clean(9)])
        facts = provenance.build(conn, _dash())
    assert facts.scanning_window_only == 1
    assert facts.scanning_window_only_verified == 0
    assert facts.scanning_window_only_verified_keys == frozenset()
    assert len(facts.warnings) == 1
    assert "carry the winning prefix bias" in facts.warnings[0]


def test_middle_window_bias_still_verified(pg_url) -> None:
    nonces = [_clean(1), _clean(2), _clean(3), _zero_prefix(4), _zero_prefix(5), _zero_prefix(6)]
    with psycopg.connect(pg_url) as conn:
        _seed_pg(conn, nonces)
        facts = provenance.build(conn, _dash())
    assert facts.scanning_window_only == 1
    assert facts.scanning_window_only_verified == 1
    assert facts.warnings == ()
