from __future__ import annotations

import json
import pathlib
import re

import psycopg
import pytest

from analysis.analyze import store
from analysis.analyze.build import run as analyze_run
from analysis.analyze.config import AnalyzeConfig
from analysis.fingerprint.cross_source import Combo, CrossSourceFacts
from analysis.fingerprint.provenance import ProvenanceFacts
from analysis.numbers.macros import BitcoinAlgoFunds, ChainFunds, _banner, build
from analysis.seed import catalog
from analysis.seed import pg as seed_pg
from analysis.tables import signature_sources

_FLOOR_BITS = 16

_ATTACK_PARAMS = json.loads(
    (pathlib.Path(__file__).resolve().parents[3] / "config" / "attack-params.json").read_text()
)

_NO_PROV = ProvenanceFacts(
    hnp_keys=0, scanning_window_only=0, scanning_window_only_verified=0, interior_offset=0
)

_EXTRA_SOURCES = ("bitcoin", "eth-mainnet", "eth-gnosis", "cardano")


def _seed_extra_unrecovered_sources(conn: psycopg.Connection) -> None:
    for i, source in enumerate(_EXTRA_SOURCES):
        conn.execute(
            "INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES (%s, %s, 1, 1)",
            (bytes([2]) + bytes([i]) * 32, source),
        )


@pytest.fixture
def built_sqlite(pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path) -> str:
    scenario = next(s for s in catalog.CATALOG if s.name == "zero-prefix/secp256k1/ecdsa/raw")
    pg_conn.execute("TRUNCATE bn.nonce_reuse_members, bn.key_break_class CASCADE")
    seed_pg.seed(pg_conn, (scenario,))
    _seed_extra_unrecovered_sources(pg_conn)
    pg_conn.commit()
    path = str(tmp_path / "dashboard.sqlite")
    analyze_run(AnalyzeConfig(pg_url=pg_url, sqlite_path=path, jobs=1, floor_bits=_FLOOR_BITS))
    return path


def test_build_produces_numbers_tex_without_crashing(
    built_sqlite: str, pg_url: str, pg_conn: psycopg.Connection
) -> None:
    sqlite_conn = store.connect(built_sqlite)
    try:
        with psycopg.connect(pg_url) as fresh_pg:
            fresh_pg.read_only = True
            tex, warnings = build(
                sqlite_conn, fresh_pg, attack_params=_ATTACK_PARAMS, prov_facts=_NO_PROV
            )
    finally:
        sqlite_conn.close()

    assert "\\minbiasfloor" not in tex
    assert "\\todo{?}" not in tex
    assert "\\newcommand{\\secpKOneminbias}{6}" in tex
    assert "\\newcommand{\\sixbitneededsigs}{52}" in tex
    assert "\\newcommand{\\totalrecovered}{1}" in tex
    assert "\\newcommand{\\ecdsarecovered}{1}" in tex
    assert "\\newcommand{\\hnprecovered}{1}" in tex
    assert "\\newcommand{\\hnponly}{1}" in tex
    assert "\\newcommand{\\smallnonceonly}{0}" in tex
    assert "\\newcommand{\\singlesigonly}{0}" in tex
    assert "\\hnpbadsigsonly" in tex
    assert "brokenkeyshnponly" in tex
    assert "badsigshnponly" in tex
    assert "\\solanasignatures" not in tex
    assert "\\solanatransactions" not in tex
    assert "\\newcommand{\\bitcoincpuhours}{\\todo{MISSING}}" in tex
    assert "\\newcommand{\\bitcoincpuyears}{\\todo{MISSING}}" in tex
    assert "\\newcommand{\\totalcpuhours}{\\todo{MISSING}}" in tex
    assert "\\newcommand{\\totalcpuyears}{\\todo{MISSING}}" in tex
    assert "\\newcommand{\\totalfundsusd}{\\todo{MISSING}}" in tex
    assert "\\newcommand{\\crosssourcekeys}{\\todo{MISSING}}" in tex
    assert "\\newcommand{\\crosssourcebroken}{\\todo{MISSING}}" in tex
    assert any("no ClickHouse client" in w for w in warnings)
    assert any("no --funds-dir" in w for w in warnings)
    assert any("crosssource" in w for w in warnings)

    assert "\\newcommand{\\totalschnorrsigs}" in tex
    assert "\\newcommand{\\totaleddsasigs}" in tex
    for name in (
        "totalkeys",
        "totalecdsakeys",
        "totalschnorrkeys",
        "totaleddsakeys",
        "totaltwosigkeys",
        "totalecdsatwosigkeys",
        "totalschnorrtwosigkeys",
        "totaleddsatwosigkeys",
    ):
        assert f"\\newcommand{{\\{name}}}" in tex
    assert "\\newcommand{\\keqdrecovered}" in tex
    assert "\\newcommand{\\keqqyrecovered}" in tex
    assert "\\newcommand{\\bitcoinxkeypairs}{0}" in tex
    assert "\\newcommand{\\bitcoinxkeyclusters}{0}" in tex
    assert "\\newcommand{\\bitcoinbrokenkeyskeqd}{0}" in tex
    assert "\\newcommand{\\bitcointotalkeys}{1}" in tex
    assert "\\newcommand{\\bitcointotalsigs}{0}" in tex
    assert "\\newcommand{\\bitcointotalkeysecdsa}{1}" in tex
    assert "\\newcommand{\\bitcointotalsigsecdsa}{0}" in tex
    assert "\\newcommand{\\bitcointotalkeyssecpKOne}{1}" in tex
    assert "\\newcommand{\\bitcointotalsigssecpKOne}{0}" in tex
    assert "\\newcommand{\\bitcoinbrokenkeys}{0}" in tex

    assert _banner("General") in tex
    assert _banner("Bitcoin") in tex
    assert "% Recovery totals" in tex
    assert "% distinct pubkeys recovered" in tex
    assert tex.index(_banner("General")) < tex.index(_banner("Bitcoin"))
    assert tex.index("\\newcommand{\\totalrecovered}") < tex.index(
        "\\newcommand{\\bitcointotalkeys}"
    )
    assert (
        tex.index("\\newcommand{\\bitcointotalkeys}")
        < tex.index("\\newcommand{\\bitcoinbrokenkeys}")
        < tex.index("\\newcommand{\\bitcoinxkeypairs}")
        < tex.index("\\newcommand{\\bitcoinbrokenkeyshnp}")
    )


def test_build_renders_totalfundsusd_and_per_chain_native_funds_when_configured(
    built_sqlite: str, pg_url: str
) -> None:
    sqlite_conn = store.connect(built_sqlite)
    try:
        with psycopg.connect(pg_url) as fresh_pg:
            fresh_pg.read_only = True
            tex, warnings = build(
                sqlite_conn,
                fresh_pg,
                attack_params=_ATTACK_PARAMS,
                funds_by_chain={
                    "bitcoin": ChainFunds(
                        native_base=150_000_000, decimals=8, symbol="btc", usd_total=75_000.0
                    ),
                    "ethereum": ChainFunds(
                        native_base=2_250_000_000_000_000_000,
                        decimals=18,
                        symbol="eth",
                        usd_total=4_000.0,
                    ),
                },
                bitcoin_algo_funds=BitcoinAlgoFunds(
                    ecdsa=ChainFunds(
                        native_base=50_000_000, decimals=8, symbol="btc", usd_total=25_000.0
                    ),
                    schnorr=ChainFunds(
                        native_base=100_000_000, decimals=8, symbol="btc", usd_total=50_000.0
                    ),
                ),
                prov_facts=_NO_PROV,
            )
    finally:
        sqlite_conn.close()

    assert "\\newcommand{\\totalfundsusd}{79,000}" in tex
    assert "\\newcommand{\\bitcoinfunds}{1.5}" in tex
    assert "\\newcommand{\\ethereumfunds}{2.25}" in tex
    assert "\\newcommand{\\bitcoinecdsafunds}{0.5}" in tex
    assert "\\newcommand{\\bitcoinecdsafundsusd}{25,000}" in tex
    assert "\\newcommand{\\bitcoinschnorrfunds}{1}" in tex
    assert "\\newcommand{\\bitcoinschnorrfundsusd}{50,000}" in tex
    assert "\\newcommand{\\totalfundsusd}{\\todo{MISSING}}" not in tex
    assert not any("no --funds-dir" in w for w in warnings)


def test_build_renders_cross_source_macros_when_scanned_facts_passed(
    built_sqlite: str, pg_url: str
) -> None:
    facts = CrossSourceFacts(
        broken_keys=52,
        pooled_broken=3,
        vuln_breakdown=(),
        vuln_multi=0,
        scanned_full=True,
        total_keys=1300,
        combos=(
            Combo(("bitcoin", "eth-mainnet"), keys=1000, broken=40),
            Combo(("cardano", "solana"), keys=300, broken=12),
        ),
    )
    sqlite_conn = store.connect(built_sqlite)
    try:
        with psycopg.connect(pg_url) as fresh_pg:
            fresh_pg.read_only = True
            tex, warnings = build(
                sqlite_conn,
                fresh_pg,
                attack_params=_ATTACK_PARAMS,
                cross_facts=facts,
                prov_facts=_NO_PROV,
            )
    finally:
        sqlite_conn.close()

    assert "\\newcommand{\\crosssourcekeys}{1,300}" in tex
    assert "\\newcommand{\\crosssourcebroken}{52}" in tex
    assert "\\newcommand{\\bitcoinethmainnetcrosssourcekeys}{1,000}" in tex
    assert "\\newcommand{\\bitcoinethmainnetcrosssourcebroken}{40}" in tex
    assert "\\newcommand{\\cardanosolanacrosssourcekeys}{300}" in tex
    assert "\\newcommand{\\cardanosolanacrosssourcebroken}{12}" in tex
    assert tex.index("\\newcommand{\\crosssourcekeys}") < tex.index(_banner("Bitcoin"))
    assert not any("crosssource" in w for w in warnings)


def test_build_renders_windowsrecovered_from_prov_facts(built_sqlite: str, pg_url: str) -> None:
    prov = ProvenanceFacts(
        hnp_keys=1283,
        scanning_window_only=11,
        scanning_window_only_verified=9,
        interior_offset=128,
    )
    sqlite_conn = store.connect(built_sqlite)
    try:
        with psycopg.connect(pg_url) as fresh_pg:
            fresh_pg.read_only = True
            tex, warnings = build(
                sqlite_conn, fresh_pg, attack_params=_ATTACK_PARAMS, prov_facts=prov
            )
            with pytest.raises(TypeError):
                build(sqlite_conn, fresh_pg, attack_params=_ATTACK_PARAMS)
    finally:
        sqlite_conn.close()

    assert "\\newcommand{\\windowsrecovered}{9}" in tex
    assert not any("windowsrecovered" in w for w in warnings)


_DATA_MACRO_RE = re.compile(
    r"\\([A-Za-z]*(?:totalkeys|totalsigs|totaltwosigkeys|brokenkeys|recovered)[A-Za-z]*)"
)


def test_sources_tex_references_only_macros_that_numbers_tex_defines(
    built_sqlite: str, pg_url: str
) -> None:
    sqlite_conn = store.connect(built_sqlite)
    try:
        with psycopg.connect(pg_url) as fresh_pg:
            fresh_pg.read_only = True
            numbers_tex, _ = build(
                sqlite_conn, fresh_pg, attack_params=_ATTACK_PARAMS, prov_facts=_NO_PROV
            )
        with psycopg.connect(pg_url) as fresh_pg:
            fresh_pg.read_only = True
            sources_tex, _ = signature_sources.build(sqlite_conn, fresh_pg)
    finally:
        sqlite_conn.close()

    defined = set(re.findall(r"\\newcommand\{\\([A-Za-z]+)\}", numbers_tex))
    referenced = set(_DATA_MACRO_RE.findall(sources_tex))
    assert referenced, "no data-macro references found in sources.tex — pattern or build broke"
    missing = sorted(name for name in referenced if name not in defined)
    assert not missing, f"sources.tex references macros numbers.tex does not define: {missing}"
    assert any(name.endswith("totaltwosigkeysecdsa") for name in referenced)
    assert any(name.endswith("brokenkeyszeroprefix") for name in referenced)
    assert "intrakeyreuserecovered" in referenced


def test_build_raises_when_a_finding_class_is_uncovered(built_sqlite: str, pg_url: str) -> None:
    sqlite_conn = store.connect(built_sqlite)
    sqlite_conn.execute(
        "INSERT INTO key_scope (pubkey, source, curve, algo, recovered_private_key, "
        "signature_count, analyzed_at_signature_count, exhibits_reuse) "
        "VALUES (?, 'seed-unknown', 'secp256k1', 1, ?, 1, 1, 0)",
        (b"\x02" + b"\x99" * 32, b"\x11" * 32),
    )
    scope_id = sqlite_conn.execute(
        "SELECT scope_id FROM key_scope WHERE source = 'seed-unknown'"
    ).fetchone()[0]
    sqlite_conn.execute(
        "INSERT INTO finding (scope_id, class, bias_class, needs_review) "
        "VALUES (?, 99, 'unknown', 0)",
        (scope_id,),
    )
    sqlite_conn.commit()
    try:
        with psycopg.connect(pg_url) as fresh_pg:
            fresh_pg.read_only = True
            with pytest.raises(ValueError, match="do not cover"):
                build(sqlite_conn, fresh_pg, attack_params=_ATTACK_PARAMS, prov_facts=_NO_PROV)
    finally:
        sqlite_conn.close()
