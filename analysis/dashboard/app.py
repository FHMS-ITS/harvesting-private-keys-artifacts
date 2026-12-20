from __future__ import annotations

import math
import pathlib
import sqlite3
import urllib.parse
from collections import defaultdict
from collections.abc import Mapping

from flask import Flask, abort, current_app, g, render_template, request

from analysis.analyze import store
from analysis.dashboard import format as fmt

LIST_PAGE_SIZE = 50
SIG_PAGE_SIZE = 100
LEADS_PAGE_SIZE = 100
SQL_ROW_CAP = 1000
CORR_RFC6979 = "rfc6979-last-nonce"
CORR_PRIVKEY = "privkey"
_DEFAULT_PRIVKEY_BITS = 16


def create_app(  # noqa: C901
    sqlite_path: str, *, correlations_path: str | None = None
) -> Flask:
    app = Flask(__name__)
    app.config["SQLITE_PATH"] = sqlite_path
    app.config["CORRELATIONS_PATH"] = correlations_path
    _register_jinja(app)
    app.jinja_env.globals["correlations_loaded"] = correlations_path is not None

    @app.teardown_appcontext
    def _close_db(_exc: BaseException | None) -> None:
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.route("/")
    def index() -> str:
        db = _db()
        meta = _require_meta(db)
        return _render_list(db, meta)

    @app.route("/key/<int:scope_id>")
    def detail(scope_id: int) -> str:
        db = _db()
        meta = _require_meta(db)
        header = store.scope_header(db, scope_id)
        if header is None:
            abort(404)
        return _render_detail(db, meta, scope_id, header)

    @app.route("/pubkey/<pubkey_hex>/leads")
    def pubkey_leads(pubkey_hex: str) -> str:
        db = _db()
        _require_meta(db)
        try:
            pubkey = bytes.fromhex(pubkey_hex)
        except ValueError:
            abort(404)
        page = max(_int_arg("lpage", 0), 0)
        leads = store.pubkey_leads_page(db, pubkey, page=page, page_size=LEADS_PAGE_SIZE)
        return render_template(
            "_leads.html",
            leads=leads,
            pubkey_hex=pubkey_hex,
            page=page,
            has_more=len(leads) == LEADS_PAGE_SIZE,
        )

    @app.route("/stats")
    def stats() -> str:
        db = _db()
        meta = _require_meta(db)
        dims = {dim: store.stats_by(db, dim) for dim in ("class", "bias_class", "curve", "algo")}
        maxima = {dim: max((r["n"] for r in rows), default=0) for dim, rows in dims.items()}
        return render_template("stats.html", meta=meta, dims=dims, maxima=maxima)

    @app.route("/sql")
    def sql_console() -> str:
        db = _db()
        meta = _require_meta(db)
        query = (request.args.get("q") or "").strip()
        result: store.SqlResult | None = None
        error: str | None = None
        if query:
            try:
                result = store.run_readonly_select(db, query, row_cap=SQL_ROW_CAP)
            except store.SqlConsoleError as exc:
                error = str(exc)
        return render_template(
            "sql.html",
            meta=meta,
            query=query,
            schema=store.schema_sql(db),
            result=result,
            error=error,
            row_cap=SQL_ROW_CAP,
        )

    return app


class _NoAnalysisError(Exception):
    pass


def _ro_uri(path: str) -> str:
    abspath = pathlib.Path(path).resolve()
    return "file:" + urllib.parse.quote(str(abspath)) + "?mode=ro"


def _db() -> sqlite3.Connection:
    if "db" not in g:
        try:
            conn = sqlite3.connect(_ro_uri(current_app.config["SQLITE_PATH"]), uri=True)
            conn.execute("SELECT 1")
            corr_path = current_app.config.get("CORRELATIONS_PATH")
            if corr_path:
                conn.execute("ATTACH DATABASE ? AS corr", (_ro_uri(corr_path),))
                conn.execute("SELECT 1 FROM corr.sqlite_master LIMIT 1")
        except sqlite3.OperationalError as exc:
            raise _NoAnalysisError(str(exc)) from exc
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


def _require_meta(db: sqlite3.Connection) -> sqlite3.Row:
    meta = store.meta(db)
    if meta is None:
        raise _NoAnalysisError("build_meta is empty")
    return meta


def _render_list(db: sqlite3.Connection, meta: sqlite3.Row) -> str:
    args = request.args
    page = max(_int_arg("page", 0), 0)
    corr = args.get("corr") or ""
    bias_classes = _distinct(db, "SELECT DISTINCT bias_class FROM finding ORDER BY bias_class")
    flt = _pubkey_filter(db, args, corr, bias_classes)

    sort = args.get("sort", "pubkey")
    if sort not in store.PUBKEY_SORT_COLUMNS:
        sort = "pubkey"
    order = "desc" if args.get("order") == "desc" else "asc"
    rows = store.list_pubkeys(
        db, flt=flt, sort=sort, order=order, page=page, page_size=LIST_PAGE_SIZE
    )
    total = store.count_pubkeys(db, flt=flt)

    pubkeys = [bytes(r["pubkey"]) for r in rows]
    causes_by_pubkey = {
        pk.hex(): _group_by_source(finding_rows)
        for pk, finding_rows in store.pubkey_findings(db, pubkeys).items()
    }
    pages = max(math.ceil(total / LIST_PAGE_SIZE), 1)
    return render_template(
        "list.html",
        meta=meta,
        rows=rows,
        causes_by_pubkey=causes_by_pubkey,
        top_corr=_top_corr(db, pubkeys),
        total=total,
        page=page,
        pages=pages,
        args=args,
        corr=corr,
        flt=flt,
        sources=_distinct(db, "SELECT DISTINCT source FROM key_scope ORDER BY source"),
        bias_classes=bias_classes,
        curves=_distinct(db, "SELECT DISTINCT curve FROM key_scope ORDER BY curve"),
        algos=sorted(r["algo"] for r in _rows(db, "SELECT DISTINCT algo FROM key_scope")),
        sort_columns=sorted(store.PUBKEY_SORT_COLUMNS),
    )


def _pubkey_filter(
    db: sqlite3.Connection, args: object, corr: str, bias_classes: list[str]
) -> store.PubkeyFilter:
    require = tuple(bc for bc in bias_classes if args.get(f"c_{bc}") == "req")
    exclude = tuple(bc for bc in bias_classes if args.get(f"c_{bc}") == "exc")
    submitted = args.get("f") == "1"
    exact = (args.get("exact") == "1") if submitted else True
    return store.PubkeyFilter(
        source=args.get("source") or None,
        require=require,
        exclude=exclude,
        exact=exact,
        curves=tuple(args.getlist("curve")),
        algos=tuple(int(a) for a in args.getlist("algo") if a.lstrip("-").isdigit()),
        pubkey_hex_prefix=(args.get("q") or "").strip() or None,
        needs_review=args.get("review") == "1",
        pubkeys=_corr_pubkeys(db, corr, args) if corr else None,
    )


def _corr_pubkeys(db: sqlite3.Connection, corr: str, args: object) -> tuple[bytes, ...]:
    if corr == CORR_RFC6979:
        scope_rows = store.scopes_with_rfc6979_last_nonce(db)
    elif corr == CORR_PRIVKEY:
        scope_rows = store.scopes_with_private_key_correlation(
            db, _int_arg("bits", _DEFAULT_PRIVKEY_BITS)
        )
    else:
        raise _NoAnalysisError(f"unknown correlation mode {corr!r}")
    return tuple(dict.fromkeys(bytes(r["pubkey"]) for r in scope_rows))


def _group_by_source(finding_rows: list[sqlite3.Row]) -> dict[str, list[sqlite3.Row]]:
    grouped: dict[str, list[sqlite3.Row]] = {}
    for row in finding_rows:
        grouped.setdefault(row["source"], []).append(row)
    return grouped


def _top_corr(db: sqlite3.Connection, pubkeys: list[bytes]) -> dict[str, dict[str, object]]:
    out: dict[str, dict[str, object]] = {}
    for pubkey, lead in store.top_lead_per_pubkey(db, pubkeys).items():
        out[pubkey.hex()] = {
            "lead": lead,
            "align": fmt.align_view(
                nonce=bytes(lead["nonce"]),
                curve=lead["curve"],
                flipped=bool(lead["flipped"]),
                nonce_offset_bits=lead["nonce_offset_bits"],
                length_bits=lead["length_bits"],
                target_offset_bits=lead["target_offset_bits"],
                target_bits=lead["target_bits"],
            ),
        }
    return out


def _render_detail(
    db: sqlite3.Connection, meta: sqlite3.Row, scope_id: int, header: Mapping[str, object]
) -> str:
    page = max(_int_arg("spage", 0), 0)
    sigs = store.signatures_page(db, scope_id, page=page, page_size=SIG_PAGE_SIZE)
    findings = header["findings"]
    finding_ids = [f["finding_id"] for f in findings]

    sf_map = {(sf["finding_id"], sf["sig_id"]): sf for sf in sigs["signature_findings"]}
    leads_by_sig: dict[int, list] = defaultdict(list)
    for lead in sigs["correlation_leads"]:
        leads_by_sig[lead["sig_id"]].append(lead)

    sig_view = [
        {
            "sig": s,
            "cells": [sf_map.get((fid, s["sig_id"])) for fid in finding_ids],
            "leads": leads_by_sig.get(s["sig_id"], []),
        }
        for s in sigs["signatures"]
    ]
    total = sigs["total"]
    pages = max(math.ceil(total / SIG_PAGE_SIZE), 1) if total else 1
    return render_template(
        "detail.html",
        meta=meta,
        scope=header["scope"],
        findings=findings,
        sig_view=sig_view,
        sig_page=page,
        sig_pages=pages,
        sig_total=total,
    )


def _int_arg(name: str, default: int) -> int:
    try:
        return int(request.args.get(name, default))
    except (TypeError, ValueError):
        return default


def _rows(db: sqlite3.Connection, sql: str) -> list[sqlite3.Row]:
    return db.execute(sql).fetchall()


def _distinct(db: sqlite3.Connection, sql: str) -> list[str]:
    return [row[0] for row in db.execute(sql).fetchall()]


def _url_with(**overrides: object) -> str:
    merged = request.args.to_dict()
    for key, value in overrides.items():
        if value is None:
            merged.pop(key, None)
        else:
            merged[key] = str(value)
    return "?" + urllib.parse.urlencode(merged) if merged else "?"


def _register_jinja(app: Flask) -> None:
    app.jinja_env.filters["hexstr"] = fmt.hexstr
    app.jinja_env.filters["truncate_hex"] = fmt.truncate_hex
    app.jinja_env.globals.update(
        cause_name=fmt.cause_name,
        algo_name=fmt.algo_name,
        cause_badge=fmt.cause_badge,
        bias_badge=fmt.bias_badge,
        cause_tag=fmt.cause_tag,
        bias_size_label=fmt.bias_size_label,
        url_with=_url_with,
    )

    @app.errorhandler(_NoAnalysisError)
    def _no_analysis(exc: _NoAnalysisError):
        return render_template("error.html", reason=str(exc)), 200

    @app.errorhandler(404)
    def _not_found(_exc: object):
        return render_template("error.html", reason="no such key"), 404
