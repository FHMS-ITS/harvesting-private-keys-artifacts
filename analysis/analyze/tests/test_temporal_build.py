from __future__ import annotations

from analysis.analyze import pg, store
from analysis.analyze.build import _compute_signatures, _first_seen_placement
from analysis.seed import catalog


def _scope_and_genuine_sigs(name: str, source: str = "bitcoin") -> tuple[pg.ScopeMeta, list]:
    scenario = next(s for s in catalog.CATALOG if s.name == name)
    primary, _partner = catalog.sign_scenario(scenario)
    scope = pg.ScopeMeta(
        pubkey=primary[0].pubkey,
        source=source,
        key_id=1,
        curve=scenario.curve,
        algo=scenario.algo,
        recovered_private_key=primary[0].recovered_key,
        signature_count=len(primary),
        classes=(),
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
    )
    return scope, primary


def test_compute_signatures_attaches_parsed_block_time_and_height() -> None:
    scope, sigs = _scope_and_genuine_sigs("zero-prefix/secp256k1/ecdsa/raw")
    rows = [
        (s.r, s.s, s.msg_hash, "bitcoin", {"t": str(1_700_000_000 + i), "blk": str(800_000 + i)})
        for i, s in enumerate(sigs)
    ]
    results, _evidence = _compute_signatures(scope, rows)
    assert [r.block_time for r in results] == [1_700_000_000 + i for i in range(len(sigs))]
    assert [r.block_height for r in results] == [800_000 + i for i in range(len(sigs))]


def test_compute_signatures_records_each_signatures_own_source() -> None:
    scope, sigs = _scope_and_genuine_sigs("zero-prefix/secp256k1/ecdsa/raw", source="eth-mainnet")
    rows = [
        (sigs[0].r, sigs[0].s, sigs[0].msg_hash, "eth-mainnet", None),
        (sigs[1].r, sigs[1].s, sigs[1].msg_hash, "bitcoin", None),
        (sigs[2].r, sigs[2].s, sigs[2].msg_hash, "bitcoin", None),
        (sigs[3].r, sigs[3].s, sigs[3].msg_hash, "eth-mainnet", None),
    ]
    results, _evidence = _compute_signatures(scope, rows)
    assert [r.source for r in results] == ["eth-mainnet", "bitcoin", "bitcoin", "eth-mainnet"]


def test_first_seen_placement_restricts_to_scope_source() -> None:
    scope, sigs = _scope_and_genuine_sigs("zero-prefix/secp256k1/ecdsa/raw", source="eth-mainnet")
    rows = [
        (sigs[0].r, sigs[0].s, sigs[0].msg_hash, "eth-mainnet", {"blk": "20000050"}),
        (sigs[1].r, sigs[1].s, sigs[1].msg_hash, "eth-mainnet", {"blk": "20000000"}),
        (sigs[2].r, sigs[2].s, sigs[2].msg_hash, "bitcoin", {"blk": "800000", "t": "1700000000"}),
        (sigs[3].r, sigs[3].s, sigs[3].msg_hash, "bitcoin", {"blk": "800001", "t": "1700000100"}),
    ]
    results, _evidence = _compute_signatures(scope, rows)
    first_seen_time, first_seen_height = _first_seen_placement(scope, rows, results)
    assert first_seen_height == 20_000_000
    assert first_seen_time is None


def test_first_seen_placement_takes_the_earliest_time_and_height() -> None:
    scope, sigs = _scope_and_genuine_sigs("zero-prefix/secp256k1/ecdsa/raw", source="bitcoin")
    rows = [
        (sigs[0].r, sigs[0].s, sigs[0].msg_hash, "bitcoin", {"t": "1700000200", "blk": "800020"}),
        (sigs[1].r, sigs[1].s, sigs[1].msg_hash, "bitcoin", {"t": "1700000000", "blk": "800000"}),
        (sigs[2].r, sigs[2].s, sigs[2].msg_hash, "bitcoin", {"t": "1700000100", "blk": "800010"}),
        (sigs[3].r, sigs[3].s, sigs[3].msg_hash, "bitcoin", {"t": "1700000300", "blk": "800030"}),
    ]
    results, _evidence = _compute_signatures(scope, rows)
    first_seen_time, first_seen_height = _first_seen_placement(scope, rows, results)
    assert first_seen_time == 1_700_000_000
    assert first_seen_height == 800_000


def test_first_seen_placement_none_when_no_signature_on_scope_source() -> None:
    scope, sigs = _scope_and_genuine_sigs("zero-prefix/secp256k1/ecdsa/raw", source="@pooled")
    rows = [
        (s.r, s.s, s.msg_hash, "bitcoin", {"blk": str(800_000 + i), "t": str(1_700_000_000 + i)})
        for i, s in enumerate(sigs)
    ]
    results, _evidence = _compute_signatures(scope, rows)
    assert _first_seen_placement(scope, rows, results) == (None, None)


def test_no_metadata_leaves_placement_none() -> None:
    scope, sigs = _scope_and_genuine_sigs("zero-prefix/secp256k1/ecdsa/raw")
    rows = [(s.r, s.s, s.msg_hash, "seed", None) for s in sigs]
    results, _evidence = _compute_signatures(scope, rows)
    assert all(r.block_time is None and r.block_height is None for r in results)


def test_store_round_trips_block_time_height_and_first_seen(tmp_path) -> None:
    db = store.connect(str(tmp_path / "t.sqlite"))
    store.ensure_schema(db)
    sig = store.SigResult(
        ordinal=0,
        r=b"\x01" * 32,
        s=b"\x02" * 32,
        msg_hash=b"\x03" * 32,
        source="bitcoin",
        nonce=b"\x00" + b"\x04" * 31,
        block_time=1_700_000_000,
        block_height=800_000,
    )
    scope = store.ScopeResult(
        pubkey=b"\x02" + b"\xa1" * 32,
        source="bitcoin",
        curve="secp256k1",
        algo=1,
        recovered_private_key=b"\x11" * 32,
        signature_count=1,
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=(sig,),
        findings=(),
        first_seen_time=1_700_000_000,
        first_seen_height=800_000,
    )
    store.write_scope(db, scope)
    db.commit()
    srow = db.execute("SELECT source, block_time, block_height FROM signature").fetchone()
    assert (srow["source"], srow["block_time"], srow["block_height"]) == (
        "bitcoin",
        1_700_000_000,
        800_000,
    )
    krow = db.execute("SELECT first_seen_time, first_seen_height FROM key_scope").fetchone()
    assert (krow["first_seen_time"], krow["first_seen_height"]) == (1_700_000_000, 800_000)
