from __future__ import annotations

import itertools

import psycopg

from analysis.bundle import curves as schema
from analysis.seed import catalog, replay, signing

CURVE_CODE: dict[str, int] = {
    schema.SECP256K1: 1,
    schema.SECP256R1: 2,
    schema.SECP384R1: 3,
    schema.SECP521R1: 4,
    schema.BRAINPOOL_P256R1: 5,
    schema.BRAINPOOL_P384R1: 6,
    schema.BRAINPOOL_P512R1: 7,
    schema.EDWARDS25519: 8,
    schema.EDWARDS448: 9,
}

_TRUNCATE_TABLES = (
    "bn.key_break_class",
    "bn.signatures",
    "bn.keys",
    "bn.pubkeys",
)


def _bias_codes(scenario: catalog.Scenario) -> tuple[int, int, int]:
    bias_type = 1 if scenario.seed_class.startswith("zero") else 2
    position = scenario.expected.position
    if position == catalog.OFFSET:
        if scenario.expected.bias_offset is None:
            raise ValueError(f"offset scenario {scenario.name!r} has no bias_offset")
        bias_position = 1000 + scenario.expected.bias_offset
    elif position == catalog.SUFFIX:
        bias_position = 2
    else:
        bias_position = 1
    if scenario.seed_bias_size is None:
        raise ValueError(f"HNP scenario {scenario.name!r} has no seed_bias_size")
    return bias_type, bias_position, scenario.seed_bias_size


def _replay_json(scenario: catalog.Scenario, sigs: list[signing.SignedSig], curve_code: int) -> str:
    if scenario.recovery_cause == replay.CLASS_HNP:
        window = [sigs[i] for i in scenario.expected.biased_set]
        replay_sigs = [
            replay.ReplaySig(r=s.r, msg_hash=s.msg_hash, orientation=s.orientation) for s in window
        ]
        bias_type, bias_position, bias_size = _bias_codes(scenario)
        blob = replay.hnp_replay(
            curve=curve_code,
            algo=scenario.algo,
            sigs=replay_sigs,
            window_offset=0,
            bias={
                "bias_type": bias_type,
                "bias_position": bias_position,
                "bias_size": bias_size,
                "signature_count": len(window),
                "normalized": scenario.normalized,
            },
            reduction={"reduction": "bkz", "reduction_params": {}},
        )
    else:
        as_is = [
            replay.ReplaySig(r=s.r, msg_hash=s.msg_hash, orientation=replay.AS_IS) for s in sigs
        ]
        blob = replay.degenerate_replay(scenario.recovery_cause, curve_code, scenario.algo, as_is)
    return replay.to_json(blob)


def _upsert_pubkey(conn: psycopg.Connection, pubkey: bytes, curve_code: int, algo: int) -> int:
    row = conn.execute(
        "INSERT INTO bn.pubkeys (pubkey, curve, algo) VALUES (%s, %s, %s) "
        "ON CONFLICT (pubkey) DO NOTHING RETURNING key_id",
        (pubkey, curve_code, algo),
    ).fetchone()
    if row is not None:
        return row[0]
    got = conn.execute("SELECT key_id FROM bn.pubkeys WHERE pubkey = %s", (pubkey,)).fetchone()
    return got[0]


def _seed_key(
    conn: psycopg.Connection,
    *,
    pubkey: bytes,
    key_id: int,
    source: str,
    curve_code: int,
    algo: int,
    status: int,
    recovered_key: bytes,
    sigs: list[signing.SignedSig],
    seq: itertools.count[int],
    replay_json: str,
    recovery_cause: int,
) -> None:
    conn.execute(
        "INSERT INTO bn.keys (pubkey, source, curve, algo, signature_count, "
        "last_scheduled_signature_count, status, recovered_private_key, metadata) "
        "VALUES (%s, %s, %s, %s, %s, 0, %s, %s, '{}') "
        "ON CONFLICT (pubkey, source) DO UPDATE SET status = EXCLUDED.status, "
        "recovered_private_key = EXCLUDED.recovered_private_key",
        (pubkey, source, curve_code, algo, len(sigs), status, recovered_key),
    )
    if source != catalog.POOLED:
        for sig in sigs:
            conn.execute(
                "INSERT INTO bn.signatures (key_id, r, s, msg_hash, source, ingest_seq) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (key_id, sig.r, sig.s, sig.msg_hash, source, next(seq)),
            )
    conn.execute(
        "INSERT INTO bn.key_break_class (pubkey, source, class, replay) "
        "VALUES (%s, %s, %s, %s::jsonb) ON CONFLICT DO NOTHING",
        (pubkey, source, recovery_cause, replay_json),
    )


def seed(
    conn: psycopg.Connection,
    scenarios: tuple[catalog.Scenario, ...] = catalog.CATALOG,
    *,
    truncate: bool = True,
) -> int:
    if truncate:
        conn.execute("TRUNCATE " + ", ".join(_TRUNCATE_TABLES))
    seq = itertools.count(1)
    for scenario in scenarios:
        primary, partner = catalog.sign_scenario(scenario)
        curve_code = CURVE_CODE[scenario.curve]
        status = catalog.status_for(scenario.recovery_cause)
        for src in scenario.sources:
            if src != catalog.POOLED:
                conn.execute(
                    "INSERT INTO bn.sources (source, normalized, description) "
                    "VALUES (%s, %s, 'seed catalog source') ON CONFLICT (source) DO NOTHING",
                    (src, scenario.normalized),
                )
        pubkey = primary[0].pubkey
        key_id = _upsert_pubkey(conn, pubkey, curve_code, scenario.algo)
        recovered_key = primary[0].recovered_key
        replay_json = _replay_json(scenario, primary, curve_code)
        for src in scenario.sources:
            _seed_key(
                conn,
                pubkey=pubkey,
                key_id=key_id,
                source=src,
                curve_code=curve_code,
                algo=scenario.algo,
                status=status,
                recovered_key=recovered_key,
                sigs=primary,
                seq=seq,
                replay_json=replay_json,
                recovery_cause=scenario.recovery_cause,
            )
        if partner is not None:
            _seed_partner(conn, scenario, partner, curve_code, seq)
    return len(scenarios)


def _seed_partner(
    conn: psycopg.Connection,
    scenario: catalog.Scenario,
    partner: signing.SignedSig,
    curve_code: int,
    seq: itertools.count[int],
) -> None:
    source = next(s for s in scenario.sources if s != catalog.POOLED)
    key_id = _upsert_pubkey(conn, partner.pubkey, curve_code, scenario.algo)
    replay_json = _replay_json(scenario, [partner], curve_code)
    _seed_key(
        conn,
        pubkey=partner.pubkey,
        key_id=key_id,
        source=source,
        curve_code=curve_code,
        algo=scenario.algo,
        status=catalog.status_for(replay.CLASS_CROSS_KEY_REUSE),
        recovered_key=partner.recovered_key,
        sigs=[partner],
        seq=seq,
        replay_json=replay_json,
        recovery_cause=replay.CLASS_CROSS_KEY_REUSE,
    )


def _read_key(
    conn: psycopg.Connection, pubkey: bytes, source: str, planted: list[signing.SignedSig]
) -> tuple[list[signing.SignedSig], int]:
    key_id = conn.execute("SELECT key_id FROM bn.pubkeys WHERE pubkey = %s", (pubkey,)).fetchone()[
        0
    ]
    rec = conn.execute(
        "SELECT recovered_private_key FROM bn.keys WHERE pubkey = %s AND source = %s",
        (pubkey, source),
    ).fetchone()[0]
    rec_bytes = bytes(rec)
    rows = conn.execute(
        "SELECT r, s, msg_hash FROM bn.signatures WHERE key_id = %s AND source = %s "
        "ORDER BY ingest_seq",
        (key_id, source),
    ).fetchall()
    if len(rows) != len(planted):
        raise AssertionError(
            f"pubkey {pubkey.hex()}: read {len(rows)} sigs, planted {len(planted)}"
        )
    sigs = [
        signing.SignedSig(
            r=bytes(r),
            s=bytes(s),
            msg_hash=bytes(mh),
            pubkey=pubkey,
            recovered_key=rec_bytes,
            k_stored=p.k_stored,
            orientation=p.orientation,
        )
        for (r, s, mh), p in zip(rows, planted, strict=True)
    ]
    return sigs, int.from_bytes(rec_bytes, "big")


def self_test(
    conn: psycopg.Connection, scenarios: tuple[catalog.Scenario, ...] = catalog.CATALOG
) -> int:
    verified = 0
    for scenario in scenarios:
        primary, partner = catalog.sign_scenario(scenario)
        source = next(s for s in scenario.sources if s != catalog.POOLED)
        db_primary, want = _read_key(conn, primary[0].pubkey, source, primary)
        db_partner = None
        if partner is not None:
            (db_partner,), _ = _read_key(conn, partner.pubkey, source, [partner])
        got = catalog.recover_key(scenario, db_primary, db_partner)
        if got != want:
            raise AssertionError(
                f"scenario {scenario.name!r}: recovered {got:#x} != stored {want:#x}"
            )
        verified += 1
    return verified
