from __future__ import annotations

import pathlib
import sqlite3
import time

import psycopg
import pytest

from analysis.eval_viewer import review
from analysis.eval_viewer.review import FindingKey
from analysis.funds import store as funds_store
from analysis.paper_artifacts.orchestrate import Config, run
from analysis.scatter import extract as scatter_extract
from analysis.seed import catalog, replay
from analysis.seed import pg as seed_pg

_FLOOR_BITS = 16
_ATTACK_PARAMS_PATH = str(
    pathlib.Path(__file__).resolve().parents[3] / "config" / "attack-params.json"
)
_KNOWN_NONCES_PATH = str(
    pathlib.Path(__file__).resolve().parents[3] / "config" / "known-nonces.json"
)

_EXTRA_SOURCES = ("bitcoin", "eth-mainnet", "eth-gnosis", "cardano")


def _seed_extra_unrecovered_sources(conn: psycopg.Connection) -> None:
    for i, source in enumerate(_EXTRA_SOURCES):
        conn.execute(
            "INSERT INTO bn.keys (pubkey, source, curve, algo) VALUES (%s, %s, 1, 1)",
            (bytes([2]) + bytes([i]) * 32, source),
        )


def test_run_writes_both_tex_files_with_no_ch_or_funds_configured(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    scenario = next(s for s in catalog.CATALOG if s.name == "zero-prefix/secp256k1/ecdsa/raw")
    seed_pg.seed(pg_conn, (scenario,))
    _seed_extra_unrecovered_sources(pg_conn)
    pg_conn.commit()

    out_dir = tmp_path / "out"
    cfg = Config(
        pg_url=pg_url,
        sqlite_path=str(tmp_path / "dashboard.sqlite"),
        out_dir=str(out_dir),
        jobs=1,
        floor_bits=_FLOOR_BITS,
        rebuild=False,
        attack_params_path=_ATTACK_PARAMS_PATH,
        known_nonces_path=_KNOWN_NONCES_PATH,
        ch_url=None,
        funds_dir=None,
        correlations_path=None,
        cross_source_full=False,
    )

    result = run(cfg)

    sources_tex = (out_dir / "sources.tex").read_text()
    numbers_tex = (out_dir / "numbers.tex").read_text()
    assert "signature_sources" in sources_tex or "\\label{tab:signature_sources}" in sources_tex
    assert "\\newcommand{\\totalrecovered}{1}" in numbers_tex
    assert "\\newcommand{\\totalcpuhours}{\\todo{MISSING}}" in numbers_tex
    assert "\\newcommand{\\totalcpuyears}{\\todo{MISSING}}" in numbers_tex
    assert any("ClickHouse" in w for w in result.warnings)
    assert any("funds" in w for w in result.warnings)

    findings_tex = (out_dir / "findings.tex").read_text()
    assert result.findings_tex_path == str(out_dir / "findings.tex")
    assert "\\section{Findings}\\label{sec:findings}" in findings_tex
    assert "\\subsection{Cross-source key reuse}" in findings_tex
    assert "\\subsection{Recovery method}" in findings_tex
    assert "full reused population not scanned" in findings_tex
    assert not (out_dir / "findings.facts.tex").exists()


def _hnp_finding_scope(dashboard_path: str) -> tuple[bytes, str, int, int]:
    conn = sqlite3.connect(dashboard_path)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT ks.pubkey, ks.source, f.class, f.bias_size FROM finding f "
            "JOIN key_scope ks ON ks.scope_id = f.scope_id WHERE f.class = ? LIMIT 1",
            (replay.CLASS_HNP,),
        ).fetchone()
        assert row is not None, "the seeded scenario must yield one HNP finding"
        return bytes(row["pubkey"]), row["source"], row["class"], row["bias_size"]
    finally:
        conn.close()


def _base_cfg(pg_url: str, tmp_path: pathlib.Path, **overrides) -> Config:
    kwargs = dict(
        pg_url=pg_url,
        sqlite_path=str(tmp_path / "dashboard.sqlite"),
        out_dir=str(tmp_path / "out"),
        jobs=1,
        floor_bits=_FLOOR_BITS,
        rebuild=False,
        attack_params_path=_ATTACK_PARAMS_PATH,
        known_nonces_path=_KNOWN_NONCES_PATH,
        ch_url=None,
        funds_dir=None,
        correlations_path=None,
        cross_source_full=False,
    )
    kwargs.update(overrides)
    return Config(**kwargs)


def test_overrides_apply_to_a_copy_and_keep_dashboard_pure(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    scenario = next(s for s in catalog.CATALOG if s.name == "zero-prefix/secp256k1/ecdsa/raw")
    seed_pg.seed(pg_conn, (scenario,))
    pg_conn.commit()

    dashboard = str(tmp_path / "dashboard.sqlite")
    run(_base_cfg(pg_url, tmp_path, out_dir=str(tmp_path / "out0")))
    pubkey, source, klass, raw_size = _hnp_finding_scope(dashboard)

    sidecar = str(tmp_path / "manual-eval.sqlite")
    rconn = review.connect(sidecar)
    review.ensure_schema(rconn)
    review.save_finding_override(
        rconn, FindingKey(pubkey, source, klass), {"bias_size": raw_size + 7}
    )
    review.save_finding_override(
        rconn, FindingKey(b"\x02" + b"\x99" * 32, source, klass), {"bias_size": 5}
    )
    rconn.close()

    overridden = str(tmp_path / "dashboard-overridden.sqlite")
    result = run(
        _base_cfg(
            pg_url,
            tmp_path,
            out_dir=str(tmp_path / "out1"),
            overrides_path=sidecar,
            overridden_out=overridden,
        )
    )

    assert result.overridden_sqlite_path == overridden
    assert any("did not resolve" in w and "1 reviewed" in w for w in result.warnings)

    def _bias_size(path: str) -> int:
        conn = sqlite3.connect(path)
        try:
            return conn.execute(
                "SELECT f.bias_size FROM finding f JOIN key_scope ks ON ks.scope_id = f.scope_id "
                "WHERE ks.pubkey = ? AND ks.source = ? AND f.class = ?",
                (pubkey, source, klass),
            ).fetchone()[0]
        finally:
            conn.close()

    assert _bias_size(overridden) == raw_size + 7
    assert _bias_size(dashboard) == raw_size


def test_run_raises_when_funds_dir_is_present_but_empty(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path
) -> None:
    scenario = next(s for s in catalog.CATALOG if s.name == "zero-prefix/secp256k1/ecdsa/raw")
    seed_pg.seed(pg_conn, (scenario,))
    pg_conn.commit()

    empty_funds_dir = tmp_path / "empty-funds"
    empty_funds_dir.mkdir()
    cfg = Config(
        pg_url=pg_url,
        sqlite_path=str(tmp_path / "dashboard.sqlite"),
        out_dir=str(tmp_path / "out"),
        jobs=1,
        floor_bits=_FLOOR_BITS,
        rebuild=False,
        attack_params_path=_ATTACK_PARAMS_PATH,
        known_nonces_path=_KNOWN_NONCES_PATH,
        ch_url=None,
        funds_dir=str(empty_funds_dir),
        correlations_path=None,
        cross_source_full=False,
    )

    with pytest.raises(ValueError, match="funds-\\*.sqlite"):
        run(cfg)


def test_run_raises_when_a_funds_sqlite_was_never_built(
    pg_url: str, tmp_path: pathlib.Path
) -> None:
    funds_dir = tmp_path / "funds"
    funds_dir.mkdir()
    conn = funds_store.connect(str(funds_dir / "funds-bitcoin.sqlite"))
    funds_store.ensure_schema(conn, "bitcoin")
    conn.commit()
    conn.close()
    cfg = Config(
        pg_url=pg_url,
        sqlite_path=str(tmp_path / "dashboard.sqlite"),
        out_dir=str(tmp_path / "out"),
        jobs=1,
        floor_bits=_FLOOR_BITS,
        rebuild=False,
        attack_params_path=_ATTACK_PARAMS_PATH,
        known_nonces_path=_KNOWN_NONCES_PATH,
        ch_url=None,
        funds_dir=str(funds_dir),
        correlations_path=None,
        cross_source_full=False,
    )

    with pytest.raises(ValueError, match="build_meta"):
        run(cfg)


def test_findings_survive_a_tight_idle_in_tx_guard(
    pg_conn: psycopg.Connection, pg_url: str, tmp_path: pathlib.Path, monkeypatch
) -> None:
    scenario = next(s for s in catalog.CATALOG if s.name == "zero-prefix/secp256k1/ecdsa/raw")
    seed_pg.seed(pg_conn, (scenario,))
    pg_conn.commit()

    dbname = pg_conn.execute("SELECT current_database()").fetchone()[0]
    with psycopg.connect(pg_url, autocommit=True) as admin:
        admin.execute(
            f"ALTER DATABASE \"{dbname}\" SET idle_in_transaction_session_timeout = '400ms'"
        )
    try:
        orig_recompute = scatter_extract.recompute_nonce

        def _slow_recompute(*args, **kwargs):
            time.sleep(0.6)
            return orig_recompute(*args, **kwargs)

        monkeypatch.setattr(scatter_extract, "recompute_nonce", _slow_recompute)

        result = run(_base_cfg(pg_url, tmp_path))

        assert result.findings_tex_path == str(tmp_path / "out" / "findings.tex")
        assert (tmp_path / "out" / "numbers.tex").exists()
    finally:
        with psycopg.connect(pg_url, autocommit=True) as admin:
            admin.execute(f'ALTER DATABASE "{dbname}" RESET idle_in_transaction_session_timeout')
