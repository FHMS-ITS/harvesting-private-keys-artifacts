from __future__ import annotations

import json
import pathlib
import sqlite3
import urllib.parse
from dataclasses import dataclass, replace

import psycopg

from analysis.analyze import build as analyze_build
from analysis.analyze import store
from analysis.analyze.config import AnalyzeConfig
from analysis.clusters import build as clusters_build
from analysis.eval_viewer.materialize import materialize_overridden_dashboard
from analysis.fingerprint import catalog as fp_catalog
from analysis.fingerprint import cross_source as fp_cross
from analysis.fingerprint import csv_export as fp_csv
from analysis.fingerprint import findings_details as fp_details
from analysis.fingerprint import funds as fp_funds
from analysis.fingerprint import provenance as fp_prov
from analysis.fingerprint import rollup as fp_rollup
from analysis.fingerprint import structures as fp_structures
from analysis.fingerprint import tex as fp_tex
from analysis.funds import report as funds_report
from analysis.funds import store as funds_store
from analysis.numbers import macros as numbers_macros
from analysis.scatter import extract as scatter_extract
from analysis.tables import signature_sources


@dataclass(frozen=True)
class Config:
    pg_url: str
    sqlite_path: str
    out_dir: str
    jobs: int
    floor_bits: int
    rebuild: bool
    attack_params_path: str
    known_nonces_path: str
    ch_url: str | None
    funds_dir: str | None
    correlations_path: str | None
    cross_source_full: bool
    overrides_path: str | None = None
    overridden_out: str | None = None


@dataclass(frozen=True)
class Result:
    sources_tex_path: str
    numbers_tex_path: str
    cluster_tex_paths: list[str]
    findings_tex_path: str
    findings_csv_paths: list[str]
    findings_details_paths: list[str]
    overridden_sqlite_path: str | None
    warnings: list[str]


def _ch_comptime_by_source(ch_url: str) -> dict[str, float]:
    import clickhouse_driver

    client = clickhouse_driver.Client.from_url(ch_url)
    rows = client.execute(
        "SELECT source, sum(wall_time_us) FROM bn.attempts_ledger GROUP BY source"
    )
    return {source: float(total) for source, total in rows}


def _funds_by_chain(funds_dir: str) -> dict[str, numbers_macros.ChainFunds]:
    paths = sorted(pathlib.Path(funds_dir).glob("funds-*.sqlite"))
    if not paths:
        raise ValueError(
            f"--funds-dir {funds_dir!r} matched no funds-*.sqlite files — a present-but-"
            "empty --funds-dir must fail loud, not silently render \\totalfundsusd{0}"
        )
    by_chain: dict[str, numbers_macros.ChainFunds] = {}
    for path in paths:
        conn = funds_store.connect(str(path))
        try:
            report = funds_store.read_report(conn)
        finally:
            conn.close()
        if report.chain in by_chain:
            raise ValueError(
                f"two funds-*.sqlite files both report chain {report.chain!r} "
                f"(last: {path}) — ambiguous double-count; keep one per chain in --funds-dir"
            )
        by_chain[report.chain] = _chain_funds(report.chain, report.rows)
    return by_chain


def _chain_funds(chain: str, rows: list) -> numbers_macros.ChainFunds:
    symbol, decimals = funds_report.native_unit(chain)
    native_rows = [row for row in rows if row.asset_kind == "native"]
    drift = sorted({row.decimals for row in native_rows} - {decimals})
    if drift:
        raise ValueError(
            f"chain {chain!r} native wallets carry decimals {drift} != the protocol's "
            f"{decimals} — a native coin's decimals are constant per chain; this is "
            "read/schema drift, not a legitimate case"
        )
    return numbers_macros.ChainFunds(
        native_base=sum(row.balance_base for row in native_rows),
        decimals=decimals,
        symbol=symbol,
        usd_total=float(sum(row.usd_balance for row in rows if row.usd_balance is not None)),
    )


_SCHNORR_PUBKEY_LEN = 32
_ECDSA_PUBKEY_LEN = 33


def _bitcoin_algo_funds(funds_dir: str) -> numbers_macros.BitcoinAlgoFunds | None:
    for path in sorted(pathlib.Path(funds_dir).glob("funds-*.sqlite")):
        conn = funds_store.connect(str(path))
        try:
            report = funds_store.read_report(conn)
            if report.chain != "bitcoin":
                continue
            pubkey_by_key_id = funds_store.pubkey_by_key_id(conn)
        finally:
            conn.close()
        return _split_bitcoin_by_algo(report.rows, pubkey_by_key_id)
    return None


def _split_bitcoin_by_algo(
    rows: list, pubkey_by_key_id: dict[int, bytes]
) -> numbers_macros.BitcoinAlgoFunds:
    for row in rows:
        pubkey = pubkey_by_key_id.get(row.key_id)
        if pubkey is None:
            raise ValueError(
                f"bitcoin wallet references key_id {row.key_id} absent from recovered_key — the "
                "offline pubkey join is incomplete (schema drift), cannot attribute its funds"
            )
        if len(pubkey) not in (_SCHNORR_PUBKEY_LEN, _ECDSA_PUBKEY_LEN):
            raise ValueError(
                f"bitcoin recovered key {row.key_id} has a {len(pubkey)}-byte pubkey; a "
                "secp256k1 key is 33-byte compressed (ECDSA) or 32-byte x-only (Schnorr) — "
                "cannot attribute its funds to an attack"
            )
    ecdsa_rows = [r for r in rows if len(pubkey_by_key_id[r.key_id]) == _ECDSA_PUBKEY_LEN]
    schnorr_rows = [r for r in rows if len(pubkey_by_key_id[r.key_id]) == _SCHNORR_PUBKEY_LEN]
    return numbers_macros.BitcoinAlgoFunds(
        ecdsa=_chain_funds("bitcoin", ecdsa_rows),
        schnorr=_chain_funds("bitcoin", schnorr_rows),
    )


def _skew_warning(sqlite_conn, pg_conn) -> str | None:
    sqlite_pubkeys = {
        bytes(row["pubkey"]) for row in sqlite_conn.execute("SELECT pubkey FROM key_scope")
    }
    pg_pubkeys = {
        bytes(row[0])
        for row in pg_conn.execute(
            "SELECT DISTINCT pubkey FROM bn.keys WHERE status = 2"
        ).fetchall()
    }
    missing = pg_pubkeys - sqlite_pubkeys
    if missing:
        return (
            f"{len(missing)} pubkey(s) recovered in Postgres are not yet in the analyze "
            "SQLite (the sequential-freshness gap between the analyze build and this PG "
            "read) — their matrix cells render 0 this build, not a genuine 'attacked, "
            "nothing found'"
        )
    return None


def _read_only_sqlite(path: str) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(str(pathlib.Path(path).resolve())) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("SELECT 1")
    return conn


def _distinct_sources(sqlite_conn: sqlite3.Connection) -> list[str]:
    return [
        r[0]
        for r in sqlite_conn.execute("SELECT DISTINCT source FROM key_scope ORDER BY source")
        if not r[0].startswith("@")
    ]


def _with_group_times(
    facts: list[fp_rollup.GroupFacts], groups: list[fp_details.GroupDetail]
) -> list[fp_rollup.GroupFacts]:
    span = {
        (g.algo, g.label): (min(ts), max(ts))
        for g in groups
        if (ts := [r.block_time for k in g.keys for r in k.rows if r.block_time is not None])
    }
    out = []
    for f in facts:
        lo, hi = span.get((f.algo, f.label), (None, None))
        out.append(replace(f, time_min=lo, time_max=hi))
    return out


def _fetch_findings_raw(
    sqlite_conn: sqlite3.Connection, pg_conn: psycopg.Connection
) -> list[scatter_extract.RawHistories]:
    return [
        scatter_extract.fetch_histories_raw(sqlite_conn, pg_conn, source)
        for source in _distinct_sources(sqlite_conn)
    ]


def _build_findings(
    sqlite_conn: sqlite3.Connection,
    corr_conn: sqlite3.Connection | None,
    pg_conn: psycopg.Connection,
    raws: list[scatter_extract.RawHistories],
    funds_dir: str | None,
    catalog: fp_catalog.Catalog,
    out_dir: pathlib.Path,
) -> tuple[list[fp_rollup.GroupFacts], list[str], list[fp_details.GroupDetail], list[str]]:
    facts: list[fp_rollup.GroupFacts] = []
    csv_paths: list[str] = []
    group_details: list[fp_details.GroupDetail] = []
    detail_warnings: list[str] = []
    for raw in raws:
        source = raw.source
        funds_by_key = fp_funds.load_source_funds(funds_dir, source)
        histories, missing = scatter_extract.reconstruct_histories(raw)
        for pubkey in missing:
            detail_warnings.append(
                f"findings_details: {pubkey.hex()} / {source} has no bn.pubkeys row"
            )
        structs = (
            fp_structures.load_structures(
                corr_conn, source, fp_rollup.curve_by_pubkey(sqlite_conn, source)
            )
            if corr_conn is not None
            else {}
        )
        evidences = fp_rollup.build_evidence(
            sqlite_conn,
            corr_conn,
            pg_conn,
            source,
            catalog=catalog,
            funds_by_key=funds_by_key,
            histories=histories,
            structs=structs,
        )
        source_facts = fp_rollup.rollup(evidences)
        if not evidences:
            facts += source_facts
            continue
        csv_paths.append(fp_csv.write_source_csv(out_dir, sqlite_conn, source, evidences))
        groups = fp_details.build_group_details(
            source,
            evidences=evidences,
            histories=histories,
            struct_map=structs,
            funds_by_key=funds_by_key,
        )
        group_details += groups
        facts += _with_group_times(source_facts, groups)
    return facts, csv_paths, group_details, detail_warnings


def _write_findings(
    out_dir: pathlib.Path,
    facts: list[fp_rollup.GroupFacts],
    cross: fp_cross.CrossSourceFacts,
    prov: fp_prov.ProvenanceFacts,
) -> tuple[str, str | None]:
    findings_path = out_dir / "findings.tex"
    if findings_path.exists():
        sidecar = out_dir / "findings.facts.tex"
        sidecar.write_text(fp_tex.render_facts(facts, cross, prov), encoding="utf-8")
        return str(sidecar), (
            f"findings.tex exists — wrote fresh facts to {sidecar.name} instead; your prose is "
            "preserved (diff the group blocks to update numbers)"
        )
    findings_path.write_text(fp_tex.render_skeleton(facts, cross, prov), encoding="utf-8")
    return str(findings_path), None


def run(cfg: Config) -> Result:
    warnings: list[str] = []
    attack_params = json.loads(pathlib.Path(cfg.attack_params_path).read_text(encoding="utf-8"))
    catalog = fp_catalog.load_catalog(cfg.known_nonces_path)
    funds_by_chain = _funds_by_chain(cfg.funds_dir) if cfg.funds_dir else None
    bitcoin_algo_funds = _bitcoin_algo_funds(cfg.funds_dir) if cfg.funds_dir else None
    if cfg.funds_dir is None:
        warnings.append("totalfundsusd: no --funds-dir configured")

    analyze_build.run(
        AnalyzeConfig(
            pg_url=cfg.pg_url,
            sqlite_path=cfg.sqlite_path,
            jobs=cfg.jobs,
            floor_bits=cfg.floor_bits,
            rebuild=cfg.rebuild,
        )
    )

    overridden_path: str | None = None
    read_sqlite_path = cfg.sqlite_path
    if cfg.overrides_path is not None:
        overridden_path = cfg.overridden_out or _default_overridden_out(cfg.sqlite_path)
        summary = materialize_overridden_dashboard(
            cfg.sqlite_path, cfg.overrides_path, overridden_path, force=True
        )
        if summary.orphans_skipped:
            warnings.append(
                f"overrides: {summary.orphans_skipped} reviewed correction(s) did not resolve "
                "against the rebuilt dashboard (key un-recovered or reclassified since the review) "
                "and were NOT applied — the cited tables omit them"
            )
        read_sqlite_path = overridden_path

    ch_comptime = _ch_comptime_by_source(cfg.ch_url) if cfg.ch_url else None
    if cfg.ch_url is None:
        warnings.append(
            "totalcpuhours/totalcpuyears: no ClickHouse client configured "
            "(--ch-url/BN_CH_URL absent)"
        )

    corr_conn = None
    if cfg.correlations_path and pathlib.Path(cfg.correlations_path).exists():
        corr_conn = _read_only_sqlite(cfg.correlations_path)
    else:
        warnings.append("findings: no --correlations sidecar — igo/cross-field auto-split skipped")

    out_dir = pathlib.Path(cfg.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    with psycopg.connect(cfg.pg_url) as x_conn:
        x_conn.read_only = True
        x_conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        cross_facts = fp_cross.build(x_conn, full_population=cfg.cross_source_full)

    sqlite_conn = store.connect(read_sqlite_path)
    try:
        with psycopg.connect(cfg.pg_url) as pg_conn:
            pg_conn.read_only = True
            pg_conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ

            skew = _skew_warning(sqlite_conn, pg_conn)
            if skew:
                warnings.append(skew)

            pop = signature_sources.population(pg_conn)
            sources_tex, sources_warnings = signature_sources.build(sqlite_conn, pg_conn, pop=pop)
            prov_facts = fp_prov.build(pg_conn, sqlite_conn)
            warnings += prov_facts.warnings
            numbers_tex, numbers_warnings = numbers_macros.build(
                sqlite_conn,
                pg_conn,
                attack_params=attack_params,
                ch_comptime_by_source=ch_comptime,
                funds_by_chain=funds_by_chain,
                bitcoin_algo_funds=bitcoin_algo_funds,
                cross_facts=cross_facts,
                prov_facts=prov_facts,
                pop=pop,
            )
            findings_raw = _fetch_findings_raw(sqlite_conn, pg_conn)

            pg_conn.commit()

            cluster_tex = {
                "fingerprints.tex": clusters_build.fingerprints_latex(sqlite_conn),
                "reuse-clusters.tex": clusters_build.reuse_clusters_latex(sqlite_conn),
                "episodes.tex": clusters_build.episodes_latex(sqlite_conn),
            }
            findings_facts, findings_csv_paths, findings_group_details, detail_warnings = (
                _build_findings(
                    sqlite_conn, corr_conn, pg_conn, findings_raw, cfg.funds_dir, catalog, out_dir
                )
            )
            warnings += detail_warnings
    finally:
        sqlite_conn.close()
        if corr_conn is not None:
            corr_conn.close()

    sources_path = out_dir / "sources.tex"
    numbers_path = out_dir / "numbers.tex"
    sources_path.write_text(sources_tex, encoding="utf-8")
    numbers_path.write_text(numbers_tex, encoding="utf-8")
    cluster_paths: list[str] = []
    for name, latex in cluster_tex.items():
        path = out_dir / name
        path.write_text(latex, encoding="utf-8")
        cluster_paths.append(str(path))
    findings_path, findings_warning = _write_findings(
        out_dir, findings_facts, cross_facts, prov_facts
    )
    if findings_warning:
        warnings.append(findings_warning)

    details_paths = fp_details.write_group_details(
        out_dir.parent / "findings_details", findings_group_details
    )
    if not details_paths:
        warnings.append("findings_details: no fingerprint groups to detail")

    return Result(
        sources_tex_path=str(sources_path),
        numbers_tex_path=str(numbers_path),
        cluster_tex_paths=cluster_paths,
        findings_tex_path=findings_path,
        findings_csv_paths=findings_csv_paths,
        findings_details_paths=details_paths,
        overridden_sqlite_path=overridden_path,
        warnings=warnings + sources_warnings + numbers_warnings,
    )


def _default_overridden_out(sqlite_path: str) -> str:
    p = pathlib.Path(sqlite_path)
    return str(p.with_name(f"{p.stem}-overridden{p.suffix}"))
