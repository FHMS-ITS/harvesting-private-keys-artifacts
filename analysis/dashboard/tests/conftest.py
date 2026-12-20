from __future__ import annotations

from collections.abc import Iterator

import pytest
from flask.testing import FlaskClient

from analysis.analyze import store
from analysis.analyze.store import FindingResult, ScopeResult, SigResult
from analysis.correlate import store as corr_store
from analysis.correlate.store import LeadResult
from analysis.dashboard.app import create_app

SIG_PAGE_SIZE = 100
_BIG_SIG_COUNT = SIG_PAGE_SIZE + 25


def _sig(ordinal: int) -> SigResult:
    return SigResult(
        ordinal=ordinal,
        r=bytes([ordinal % 251 + 1]) * 32,
        s=bytes([ordinal % 241 + 1]) * 32,
        msg_hash=bytes([ordinal % 239 + 1]) * 32,
        source="bitcoin",
        nonce=b"\x00\x00" + bytes([ordinal % 253 + 1]) * 30,
    )


def _leads(*, rfc6979: bool = False, privkey: bool = False) -> tuple[LeadResult, ...]:
    out: list[LeadResult] = []
    if rfc6979:
        out.append(
            LeadResult(
                flipped=False,
                target="rfc6979:proper",
                target_input=None,
                nonce_offset_bits=0,
                target_offset_bits=0,
                length_bits=32,
            )
        )
    if privkey:
        out.append(
            LeadResult(
                flipped=False,
                target="cross-field",
                target_input="d",
                nonce_offset_bits=0,
                target_offset_bits=0,
                length_bits=40,
                target_bits="11000001" * 32,
            )
        )
    return tuple(out)


def _build(dash_path: str, corr_path: str) -> None:
    offset_hnp = ScopeResult(
        pubkey=b"\x02" + b"\xa1" * 32,
        source="bitcoin",
        curve="secp256k1",
        algo=1,
        recovered_private_key=b"\xc1" * 32,
        signature_count=3,
        exhibits_reuse=True,
        reuse_r=b"\xd1" * 32,
        reuse_kind=2,
        signatures=(_sig(0), _sig(1), _sig(2)),
        findings=(
            FindingResult(
                break_class=1,
                bias_class="zero-offset",
                bias_size=6,
                position="offset",
                bias_offset=32,
                shared_pattern=None,
                needs_review=False,
                review_reason=None,
                biased_ordinals=(0, 1, 2),
                orientations=("as_is", "as_is", "negated"),
                window_offset=0,
            ),
            FindingResult(
                break_class=1,
                bias_class="common-prefix",
                bias_size=10,
                position="prefix",
                bias_offset=None,
                shared_pattern=None,
                needs_review=False,
                review_reason=None,
                biased_ordinals=(0, 1, 2),
                orientations=("as_is", "as_is", "as_is"),
                window_offset=0,
            ),
        ),
    )
    k_equal_h = ScopeResult(
        pubkey=b"\x03" + b"\xb2" * 32,
        source="ethereum",
        curve="edwards25519",
        algo=3,
        recovered_private_key=b"\xe2" * 32,
        signature_count=1,
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=(_sig(0),),
        findings=(
            FindingResult(
                break_class=6,
                bias_class="nonce-is-hash",
                bias_size=None,
                position=None,
                bias_offset=None,
                shared_pattern=b"\x01" * 32,
                needs_review=True,
                review_reason="k==h identity does not hold in either orientation",
                biased_ordinals=(0,),
                orientations=("as_is",),
                window_offset=None,
            ),
        ),
    )
    big = ScopeResult(
        pubkey=b"\x02" + b"\xc3" * 32,
        source="bitcoin",
        curve="secp256k1",
        algo=1,
        recovered_private_key=b"\xf3" * 32,
        signature_count=_BIG_SIG_COUNT,
        exhibits_reuse=False,
        reuse_r=None,
        reuse_kind=None,
        signatures=tuple(_sig(i) for i in range(_BIG_SIG_COUNT)),
        findings=(
            FindingResult(
                break_class=1,
                bias_class="zero-prefix",
                bias_size=8,
                position="prefix",
                bias_offset=None,
                shared_pattern=None,
                needs_review=False,
                review_reason=None,
                biased_ordinals=tuple(range(_BIG_SIG_COUNT)),
                orientations=("as_is",) * _BIG_SIG_COUNT,
                window_offset=0,
            ),
        ),
    )
    lead_plan = {
        offset_hnp: [(), _leads(privkey=True), _leads(rfc6979=True)],
        k_equal_h: [_leads(rfc6979=True)],
        big: [() for _ in range(_BIG_SIG_COUNT)],
    }

    db = store.connect(dash_path)
    store.ensure_schema(db)
    for scope in (offset_hnp, k_equal_h, big):
        store.write_scope(db, scope)
    db.commit()
    store.finalize(db, built_at="2026-07-25T00:00:00+00:00", floor_bits=16)
    db.close()

    corr = corr_store.connect(corr_path)
    corr_store.ensure_schema(corr)
    for scope, per_sig_leads in lead_plan.items():
        corr_store.write_scope_leads(
            corr,
            pubkey=scope.pubkey,
            source=scope.source,
            signature_count=scope.signature_count,
            sig_keys=[(s.r, s.msg_hash) for s in scope.signatures],
            per_sig_leads=per_sig_leads,
        )
    corr.commit()
    corr_store.finalize(corr, built_at="2026-07-25T00:00:00+00:00", floor_bits=16)
    corr.close()


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    d = tmp_path_factory.mktemp("dashboard")
    dash_path, corr_path = str(d / "dash.sqlite"), str(d / "correlations.sqlite")
    _build(dash_path, corr_path)
    return dash_path, corr_path


@pytest.fixture
def sqlite_path(built: tuple[str, str]) -> str:
    return built[0]


@pytest.fixture
def correlations_path(built: tuple[str, str]) -> str:
    return built[1]


@pytest.fixture
def client(built: tuple[str, str]) -> Iterator[FlaskClient]:
    app = create_app(built[0], correlations_path=built[1])
    app.testing = True
    with app.test_client() as c:
        yield c


@pytest.fixture
def client_no_corr(built: tuple[str, str]) -> Iterator[FlaskClient]:
    app = create_app(built[0])
    app.testing = True
    with app.test_client() as c:
        yield c


@pytest.fixture
def scope_ids(sqlite_path: str) -> dict[str, int]:
    db = store.connect(sqlite_path)
    try:
        rows = db.execute(
            "SELECT f.bias_class, ks.scope_id FROM key_scope ks "
            "JOIN finding f ON f.scope_id = ks.scope_id"
        ).fetchall()
    finally:
        db.close()
    return {row["bias_class"]: row["scope_id"] for row in rows}
