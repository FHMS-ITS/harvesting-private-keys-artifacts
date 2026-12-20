from __future__ import annotations

from analysis.analyze import store
from analysis.figures import build


def _scope(pubkey: bytes, source: str, height: int | None, *bias_classes: str) -> store.ScopeResult:
    findings = tuple(
        store.FindingResult(
            break_class=1,
            bias_class=bc,
            bias_size=8,
            position="prefix",
            bias_offset=None,
            shared_pattern=None,
            needs_review=False,
            review_reason=None,
            biased_ordinals=(0,),
            orientations=("as_is",),
            window_offset=0,
        )
        for bc in bias_classes
    )
    return store.ScopeResult(
        pubkey=pubkey,
        source=source,
        curve="secp256k1",
        algo=1,
        recovered_private_key=b"\x11" * 32,
        signature_count=1,
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=(
            store.SigResult(
                ordinal=0,
                r=b"\x01" * 32,
                s=b"\x02" * 32,
                msg_hash=b"\x03" * 32,
                source="bitcoin",
                nonce=b"\x00" * 32,
                block_height=height,
            ),
        ),
        findings=findings,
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


def test_shaping_groups_heights_by_source_then_bias_class(tmp_path) -> None:
    db = _db(
        tmp_path,
        [
            _scope(b"\x02" + b"\xa0" * 32, "bitcoin", 800_000, "zero-prefix"),
            _scope(b"\x02" + b"\xa1" * 32, "bitcoin", 800_010, "zero-prefix", "reuse"),
            _scope(b"\x03" + b"\xb0" * 32, "eth-mainnet", 9_000_000, "reuse"),
        ],
    )
    try:
        data = build.keys_by_source_bias_height(db)
    finally:
        db.close()
    assert data == {
        "bitcoin": {"zero-prefix": [800_000, 800_010], "reuse": [800_010]},
        "eth-mainnet": {"reuse": [9_000_000]},
    }


def test_scopes_without_a_height_are_excluded(tmp_path) -> None:
    db = _db(tmp_path, [_scope(b"\x02" + b"\xcc" * 32, "dnssec", None, "reuse")])
    try:
        assert build.keys_by_source_bias_height(db) == {}
    finally:
        db.close()


def test_render_writes_nonempty_png_and_pdf(tmp_path) -> None:
    db = _db(
        tmp_path,
        [
            _scope(b"\x02" + b"\xa0" * 32, "bitcoin", 800_000, "zero-prefix"),
            _scope(b"\x02" + b"\xa1" * 32, "bitcoin", 800_050, "reuse"),
        ],
    )
    try:
        data = build.keys_by_source_bias_height(db)
    finally:
        db.close()
    out = tmp_path / "figs"
    out.mkdir()
    written = build.render_keys_over_blockheight(data, out, formats=("png", "pdf"), bins=10)
    assert {p.suffix for p in written} == {".png", ".pdf"}
    for p in written:
        assert p.is_file() and p.stat().st_size > 0


def test_render_empty_data_writes_nothing(tmp_path) -> None:
    out = tmp_path / "figs"
    out.mkdir()
    assert build.render_keys_over_blockheight({}, out, formats=("png",), bins=10) == []
