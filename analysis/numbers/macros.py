from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal, localcontext
from typing import Literal

from analysis.fingerprint.cross_source import CrossSourceFacts
from analysis.fingerprint.provenance import ProvenanceFacts
from analysis.latex_format import num as _num
from analysis.numbers.naming import (
    _ALGO_LABEL,
    _ALGO_SUFFIX,
    _CANON_BY_UPPER,
    combo_ident,
    curve_ident,
    matrix_ident,
    source_ident,
)
from analysis.seed import replay
from analysis.tables import signature_sources
from analysis.writeback import codes


@dataclass(frozen=True)
class Macro:
    name: str
    comment: str = field(default="", kw_only=True)


@dataclass(frozen=True)
class Manual(Macro):
    pass


@dataclass(frozen=True)
class Unavailable:
    reason: str


@dataclass(frozen=True)
class Derived(Macro):
    derive: object
    kind: Literal["int", "cpuhours", "cpuyears", "coins"] = "int"


def _fmt_coins(value: Decimal) -> str:
    text = f"{value:f}"
    sign, text = ("-", text[1:]) if text.startswith("-") else ("", text)
    if "." in text:
        int_part, frac = text.split(".")
        frac = frac.rstrip("0")
    else:
        int_part, frac = text, ""
    grouped = f"{int(int_part):,}"
    return f"{sign}{grouped}.{frac}" if frac else f"{sign}{grouped}"


def _format_value(value: int | float | Decimal, kind: str) -> str:
    if kind == "cpuhours":
        return _num(round(value))
    if kind == "cpuyears":
        return f"{value:,.2f}"
    if kind == "coins":
        return _fmt_coins(value)
    return _num(int(value))


def _with_comment(line: str, comment: str) -> str:
    return f"{line} % {comment}" if comment else line


def render(macros: Sequence[Macro], *, gathered: object = None) -> tuple[str, list[str]]:
    lines: list[str] = []
    warnings: list[str] = []
    for macro in macros:
        if isinstance(macro, Manual):
            line = f"\\newcommand{{\\{macro.name}}}{{\\todo{{?}}}}"
        elif isinstance(macro, Derived):
            result = macro.derive(gathered)
            if isinstance(result, Unavailable):
                line = f"\\newcommand{{\\{macro.name}}}{{\\todo{{MISSING}}}}"
                warnings.append(f"{macro.name}: unavailable — {result.reason}")
            else:
                line = f"\\newcommand{{\\{macro.name}}}{{{_format_value(result, macro.kind)}}}"
        else:
            raise TypeError(f"unknown macro kind for {macro.name!r}: {type(macro).__name__}")
        lines.append(_with_comment(line, macro.comment))
    return "\n".join(lines) + "\n", warnings


_SIXBIT_NBITS = 256
_SIXBIT_BIAS_SIZE = 6
_ZERO_BIAS_FLOOR = 2


def _count_for_bias_zero(bias_loss: float, nbits: int, bias_size: int) -> int:
    base = math.ceil(nbits / (bias_size - bias_loss))
    return max(_ZERO_BIAS_FLOOR, base)


def sixbit_needed_sigs(attack_params: dict) -> int:
    try:
        bias_loss = float(
            attack_params["curves"]["SECP256K1"]["algos"]["ECDSA"]["end"]["zero_prefix"][
                "bias_loss"
            ]
        )
    except KeyError as exc:
        raise ValueError(
            "attack-params.json is missing the secp256k1/ECDSA raw zero_prefix cell required "
            f"for \\sixbitneededsigs (missing key {exc})"
        ) from None
    return _count_for_bias_zero(bias_loss, _SIXBIT_NBITS, _SIXBIT_BIAS_SIZE)


_XKEY_GROUPS_CTE = """
WITH members AS (
    SELECT DISTINCT nrm.curve, nrm.r, nrm.source, nrm.pubkey
    FROM bn.nonce_reuse_members nrm
    LEFT JOIN bn.key_break_class kbc
        ON kbc.class = 5
        AND kbc.replay IS NOT NULL
        AND (kbc.replay->>'curve')::smallint = nrm.curve
        AND decode(kbc.replay->'signatures'->0->>'r', 'hex') = nrm.r
    WHERE kbc.pubkey IS NULL
),
groups AS (
    SELECT source, curve, r, array_agg(DISTINCT pubkey ORDER BY pubkey) AS pubkeys
    FROM members
    GROUP BY source, curve, r
    HAVING COUNT(DISTINCT pubkey) >= 2
)
"""

_XKEY_PAIRS_SQL = (
    _XKEY_GROUPS_CTE
    + """,
pairs AS (
    SELECT DISTINCT g.source, p.pubkey_a, p.pubkey_b
    FROM groups g,
    LATERAL (
        SELECT ta.a AS pubkey_a, tb.b AS pubkey_b
        FROM unnest(g.pubkeys) WITH ORDINALITY AS ta(a, ia)
        JOIN unnest(g.pubkeys) WITH ORDINALITY AS tb(b, ib) ON ta.ia < tb.ib
    ) p
)
SELECT source, COUNT(*) FROM pairs GROUP BY source
"""
)

_XKEY_COUNTS_SQL = (
    _XKEY_GROUPS_CTE
    + """,
part AS (
    SELECT DISTINCT g.source, p.pubkey
    FROM groups g, LATERAL unnest(g.pubkeys) AS p(pubkey)
),
tb AS (
    SELECT part.source AS source,
           COUNT(*) AS total,
           COUNT(*) FILTER (WHERE k.status > 1) AS broken
    FROM part
    LEFT JOIN bn.keys k ON k.pubkey = part.pubkey AND k.source = part.source
    GROUP BY part.source
),
nn AS (
    SELECT source, COUNT(*) AS nonces FROM groups GROUP BY source
)
SELECT COALESCE(tb.source, nn.source) AS source,
       COALESCE(tb.total, 0) AS total,
       COALESCE(tb.broken, 0) AS broken,
       COALESCE(nn.nonces, 0) AS nonces
FROM tb FULL JOIN nn ON tb.source = nn.source
"""
)

_XKEY_GROUP_ARRAYS_SQL = _XKEY_GROUPS_CTE + "\nSELECT source, pubkeys FROM groups ORDER BY source\n"


@dataclass(frozen=True)
class XkeyStats:
    pairs: int
    total: int
    broken: int
    nonces: int
    clusters: int

    @property
    def unbroken(self) -> int:
        return self.total - self.broken


def _xkey_clusters(pg_conn) -> dict[str, int]:
    result: dict[str, int] = {}
    parent: dict[bytes, bytes] = {}
    current_source: str | None = None

    def find(x: bytes) -> bytes:
        root = x
        while parent[root] != root:
            root = parent[root]
        while parent[x] != root:
            parent[x], x = root, parent[x]
        return root

    def components() -> int:
        return sum(1 for node, par in parent.items() if node == par)

    for source, pubkeys in pg_conn.execute(_XKEY_GROUP_ARRAYS_SQL):
        if source != current_source:
            if current_source is not None:
                result[current_source] = components()
            parent = {}
            current_source = source
        keys = [bytes(pk) for pk in pubkeys]
        for pk in keys:
            if pk not in parent:
                parent[pk] = pk
        root_first = find(keys[0])
        for pk in keys[1:]:
            root = find(pk)
            if root != root_first:
                parent[root] = root_first
    if current_source is not None:
        result[current_source] = components()
    return result


def xkey_stats_by_source(pg_conn) -> dict[str, XkeyStats]:
    pairs = {source: count for source, count in pg_conn.execute(_XKEY_PAIRS_SQL).fetchall()}
    counts = {
        source: (total, broken, nonces)
        for source, total, broken, nonces in pg_conn.execute(_XKEY_COUNTS_SQL).fetchall()
    }
    clusters = _xkey_clusters(pg_conn)
    return {
        source: XkeyStats(
            pairs=pairs[source],
            total=total,
            broken=broken,
            nonces=nonces,
            clusters=clusters[source],
        )
        for source, (total, broken, nonces) in counts.items()
    }


class ConsistencyError(ValueError):
    pass


_KNOWN_NONCE_CLASS_IDENT: dict[int, str] = {
    3: "keqd",
    6: "keqh",
    7: "keqqx",
    8: "keqqy",
}
_KNOWN_NONCE_CLASSES: tuple[int, ...] = tuple(_KNOWN_NONCE_CLASS_IDENT)
_SMALL_NONCE_CLASS: int = 5
_SINGLE_SIG_CLASSES: tuple[int, ...] = (*_KNOWN_NONCE_CLASSES, _SMALL_NONCE_CLASS)
_SMALL_PRIVATEKEY_CLASS: int = 9


@dataclass(frozen=True)
class Totals:
    total_recovered: int
    by_algo: dict[int, int]
    hnp_recovered: int
    reuse_recovered: int
    intra_reuse_recovered: int
    cross_reuse_recovered: int
    single_sig_recovered: int
    known_nonce_recovered: int
    small_nonce_recovered: int
    small_privatekey_recovered: int
    ehnp_recovered: int
    known_nonce_by_class: dict[int, int]
    bias_by_class: dict[str, int]


def totals_by_pubkey(sqlite_conn) -> Totals:
    algo_by_pubkey: dict[bytes, int] = {}
    for row in sqlite_conn.execute("SELECT DISTINCT pubkey, algo FROM key_scope"):
        pubkey = bytes(row["pubkey"])
        if pubkey in algo_by_pubkey and algo_by_pubkey[pubkey] != row["algo"]:
            raise ConsistencyError(
                f"pubkey {pubkey.hex()} has disagreeing algo across scopes "
                f"({algo_by_pubkey[pubkey]} vs {row['algo']}) — a pubkey's algo must be "
                "scope-invariant; this is schema drift, not a legitimate case"
            )
        algo_by_pubkey[pubkey] = row["algo"]

    by_algo: dict[int, int] = {}
    for algo in algo_by_pubkey.values():
        by_algo[algo] = by_algo.get(algo, 0) + 1

    def _distinct_pubkeys_with_class(class_codes: tuple[int, ...]) -> int:
        placeholders = ", ".join(str(c) for c in class_codes)
        row = sqlite_conn.execute(
            "SELECT COUNT(DISTINCT ks.pubkey) FROM key_scope ks "  # noqa: S608
            f"JOIN finding f ON f.scope_id = ks.scope_id WHERE f.class IN ({placeholders})"
        ).fetchone()
        return row[0]

    def _distinct_pubkeys_with_bias(bias_class: str) -> int:
        row = sqlite_conn.execute(
            "SELECT COUNT(DISTINCT ks.pubkey) FROM key_scope ks "
            "JOIN finding f ON f.scope_id = ks.scope_id "
            "WHERE f.class = 1 AND f.bias_class = ?",
            (bias_class,),
        ).fetchone()
        return row[0]

    ehnp_row = sqlite_conn.execute(
        "SELECT COUNT(DISTINCT ks.pubkey) FROM key_scope ks "
        "JOIN finding f ON f.scope_id = ks.scope_id "
        "WHERE f.class = 1 AND f.position = 'offset'"
    ).fetchone()

    total_row = sqlite_conn.execute("SELECT COUNT(DISTINCT pubkey) FROM key_scope").fetchone()

    return Totals(
        total_recovered=total_row[0],
        by_algo=by_algo,
        hnp_recovered=_distinct_pubkeys_with_class((1,)),
        reuse_recovered=_distinct_pubkeys_with_class((2, 4)),
        intra_reuse_recovered=_distinct_pubkeys_with_class((replay.CLASS_INTRA_KEY_REUSE,)),
        cross_reuse_recovered=_distinct_pubkeys_with_class((replay.CLASS_CROSS_KEY_REUSE,)),
        single_sig_recovered=_distinct_pubkeys_with_class(_SINGLE_SIG_CLASSES),
        known_nonce_recovered=_distinct_pubkeys_with_class(_KNOWN_NONCE_CLASSES),
        small_nonce_recovered=_distinct_pubkeys_with_class((_SMALL_NONCE_CLASS,)),
        small_privatekey_recovered=_distinct_pubkeys_with_class((_SMALL_PRIVATEKEY_CLASS,)),
        ehnp_recovered=ehnp_row[0],
        known_nonce_by_class={
            code: _distinct_pubkeys_with_class((code,)) for code in _KNOWN_NONCE_CLASSES
        },
        bias_by_class={
            col.bias_class: _distinct_pubkeys_with_bias(col.bias_class)
            for col in signature_sources.BIAS_COLS
        },
    )


def broken_keys_by_source(sqlite_conn) -> dict[str, int]:
    return {
        source: broken
        for source, broken in sqlite_conn.execute(
            "SELECT source, COUNT(DISTINCT pubkey) FROM key_scope "
            "WHERE source <> '@pooled' GROUP BY source"
        )
    }


def min_bias_by_curve_from_config(attack_params: dict) -> dict[str, int]:
    result: dict[str, int] = {}
    for cfg_name, cfg in attack_params["curves"].items():
        canon = _CANON_BY_UPPER.get(cfg_name)
        if canon is None:
            raise ValueError(f"attack-params.json curve {cfg_name!r} is not a known curve")
        mins = [
            int(entry["min_bias"])
            for algo_cfg in cfg["algos"].values()
            for group in ("end", "offset")
            for entry in algo_cfg.get(group, {}).values()
            if isinstance(entry, dict) and "min_bias" in entry
        ]
        if not mins:
            raise ValueError(f"attack-params.json curve {cfg_name!r} has no min_bias entries")
        result[canon] = min(mins)
    return result


_TRIVIAL_ATTACK_LABEL: dict[str, str] = {
    "reuse": "intra-key nonce reuse",
    "xkey": "a cross-key shared nonce",
    "singlesig": "a single-signature break (k=d/h/Qx/Qy or a small nonce)",
    "smallprivatekey": "a small private key",
}


def _matrix_spec() -> tuple[tuple[str, str, str], ...]:
    spec: list[tuple[str, str, str]] = [("hnp", "f.class = 1", "the HNP lattice")]
    for col in signature_sources.TRIVIAL_COLS:
        in_list = ", ".join(str(c) for c in col.classes)
        spec.append((
            col.attack_key,
            f"f.class IN ({in_list})",
            _TRIVIAL_ATTACK_LABEL[col.attack_key],
        ))
    spec.extend([
        ("knownnonce", "f.class IN (3, 6, 7, 8)", "the nonce equals a known value (k=d/h/Qx/Qy)"),
        ("keqd", "f.class = 3", "known-value nonce k = private key d"),
        ("keqh", "f.class = 6", "known-value nonce k = message hash"),
        ("keqqx", "f.class = 7", "known-value nonce k = public-key x-coordinate"),
        ("keqqy", "f.class = 8", "known-value nonce k = public-key y-coordinate"),
        ("smallnonce", "f.class = 5", "a small brute-forceable nonce"),
        (
            "window",
            "f.class = 1 AND f.window_offset > 0",
            "a verified scanning-window-only recovery (oldest-N window not itself biased)",
        ),
        ("ehnp", "f.class = 1 AND f.position = 'offset'", "the extended HNP (offset position)"),
    ])
    for col in signature_sources.BIAS_COLS:
        spec.append((
            col.attack_key,
            f"f.class = 1 AND f.bias_class = '{col.bias_class}'",
            f"a {col.head.lower()} nonce bias (HNP)",
        ))
    return tuple(spec)


_MATRIX_SPEC: tuple[tuple[str, str, str], ...] = _matrix_spec()
_MATRIX_ATTACKS: tuple[str, ...] = tuple(key for key, _pred, _label in _MATRIX_SPEC)
_MATRIX_ATTACK_LABEL: dict[str, str] = {key: label for key, _pred, label in _MATRIX_SPEC}

_MATRIX_CASE_SQL = (
    "SELECT ks.source AS source, ks.algo AS algo, ks.pubkey AS pubkey, "  # noqa: S608
    + ", ".join(
        f"MAX(CASE WHEN {pred} THEN 1 ELSE 0 END) AS {key}" for key, pred, _label in _MATRIX_SPEC
    )
    + " FROM key_scope ks LEFT JOIN finding f ON f.scope_id = ks.scope_id "
    "WHERE ks.source <> '@pooled' GROUP BY ks.scope_id"
)


def matrix_counts(
    sqlite_conn, *, window_verified_keys: frozenset[bytes] = frozenset()
) -> dict[tuple[str, int], dict[str, int]]:
    counts: dict[tuple[str, int], dict[str, int]] = {}
    for row in sqlite_conn.execute(_MATRIX_CASE_SQL):
        bucket = counts.setdefault((row["source"], row["algo"]), dict.fromkeys(_MATRIX_ATTACKS, 0))
        pubkey = bytes(row["pubkey"])
        for attack in _MATRIX_ATTACKS:
            value = row[attack]
            if attack == "window" and pubkey not in window_verified_keys:
                value = 0
            bucket[attack] += value
    return counts


_BADSIGS_CASE_SQL = (
    "SELECT ks.source AS source, ks.algo AS algo, ks.pubkey AS pubkey, "  # noqa: S608
    + ", ".join(
        f"MAX(CASE WHEN {pred} THEN 1 ELSE 0 END) AS {key}" for key, pred, _label in _MATRIX_SPEC
    )
    + " FROM key_scope ks "
    "JOIN finding f ON f.scope_id = ks.scope_id "
    "JOIN signature_finding sf ON sf.finding_id = f.finding_id AND sf.biased = 1 "
    "WHERE ks.source <> '@pooled' "
    "GROUP BY ks.scope_id, sf.sig_id"
)


def badsigs_counts(
    sqlite_conn, *, window_verified_keys: frozenset[bytes] = frozenset()
) -> dict[tuple[str, int], dict[str, int]]:
    counts: dict[tuple[str, int], dict[str, int]] = {}
    for row in sqlite_conn.execute(_BADSIGS_CASE_SQL):
        bucket = counts.setdefault((row["source"], row["algo"]), dict.fromkeys(_MATRIX_ATTACKS, 0))
        pubkey = bytes(row["pubkey"])
        for attack in _MATRIX_ATTACKS:
            value = row[attack]
            if attack == "window" and pubkey not in window_verified_keys:
                value = 0
            bucket[attack] += value
    return counts


_TRIVIAL_ONLY_CLASSES: dict[str, frozenset[int]] = {
    col.attack_key: frozenset(col.classes) for col in signature_sources.TRIVIAL_COLS
}
_ONLY_FAMILIES: tuple[tuple[str, str, frozenset[int]], ...] = (
    ("hnp", "hnp", frozenset({replay.CLASS_HNP})),
    ("reuse", "intrakeyreuse", _TRIVIAL_ONLY_CLASSES["reuse"]),
    ("xkey", "crosskeyreuse", _TRIVIAL_ONLY_CLASSES["xkey"]),
    *((ident, ident, frozenset({code})) for code, ident in _KNOWN_NONCE_CLASS_IDENT.items()),
    ("knownnonce", "knownnonce", frozenset(_KNOWN_NONCE_CLASSES)),
    ("smallnonce", "smallnonce", frozenset({_SMALL_NONCE_CLASS})),
    ("singlesig", "singlesig", _TRIVIAL_ONLY_CLASSES["singlesig"]),
    ("smallprivatekey", "smallprivatekey", _TRIVIAL_ONLY_CLASSES["smallprivatekey"]),
)
_ONLY_ATTACKS: tuple[str, ...] = tuple(key for key, _stem, _cls in _ONLY_FAMILIES)


@dataclass(frozen=True)
class OnlyCounts:
    key_grand: dict[str, int]
    key_by_group: dict[tuple[str, int], dict[str, int]]
    sig_grand: dict[str, int]
    sig_by_group: dict[tuple[str, int], dict[str, int]]


def _pubkey_only_families(sqlite_conn) -> dict[bytes, tuple[str, ...]]:
    classes_by_pubkey: dict[bytes, set[int]] = {}
    for pubkey, cls in sqlite_conn.execute(
        "SELECT DISTINCT ks.pubkey, f.class FROM key_scope ks "
        "JOIN finding f ON f.scope_id = ks.scope_id"
    ):
        classes_by_pubkey.setdefault(bytes(pubkey), set()).add(cls)
    result: dict[bytes, tuple[str, ...]] = {}
    for pubkey, classes in classes_by_pubkey.items():
        if not classes:
            continue
        families = tuple(key for key, _stem, cls_set in _ONLY_FAMILIES if classes <= cls_set)
        if families:
            result[pubkey] = families
    return result


def only_counts(sqlite_conn) -> OnlyCounts:
    only_families = _pubkey_only_families(sqlite_conn)

    key_grand: dict[str, int] = dict.fromkeys(_ONLY_ATTACKS, 0)
    for families in only_families.values():
        for family in families:
            key_grand[family] += 1

    key_by_group: dict[tuple[str, int], dict[str, int]] = {}
    for pubkey, source, algo in sqlite_conn.execute(
        "SELECT DISTINCT ks.pubkey, ks.source, ks.algo FROM key_scope ks "
        "JOIN finding f ON f.scope_id = ks.scope_id WHERE ks.source <> '@pooled'"
    ):
        families = only_families.get(bytes(pubkey))
        if not families:
            continue
        bucket = key_by_group.setdefault((source, algo), dict.fromkeys(_ONLY_ATTACKS, 0))
        for family in families:
            bucket[family] += 1

    sig_grand: dict[str, int] = dict.fromkeys(_ONLY_ATTACKS, 0)
    sig_by_group: dict[tuple[str, int], dict[str, int]] = {}
    for pubkey, source, algo, bad in sqlite_conn.execute(
        "SELECT ks.pubkey, ks.source, ks.algo, COUNT(DISTINCT sf.sig_id) FROM key_scope ks "
        "JOIN finding f ON f.scope_id = ks.scope_id "
        "JOIN signature_finding sf ON sf.finding_id = f.finding_id AND sf.biased = 1 "
        "WHERE ks.source <> '@pooled' GROUP BY ks.pubkey, ks.source, ks.algo"
    ):
        families = only_families.get(bytes(pubkey))
        if not families:
            continue
        bucket = sig_by_group.setdefault((source, algo), dict.fromkeys(_ONLY_ATTACKS, 0))
        for family in families:
            sig_grand[family] += bad
            bucket[family] += bad

    return OnlyCounts(key_grand, key_by_group, sig_grand, sig_by_group)


def render_matrix(entries: Sequence[tuple]) -> tuple[str, list[str]]:
    names = [entry[0] for entry in entries]
    seen: set[str] = set()
    duplicates = {name for name in names if name in seen or seen.add(name)}
    if duplicates:
        raise ValueError(
            f"duplicate numbers.tex macro name(s), naming rule collided: {sorted(duplicates)}"
        )
    lines = [
        _with_comment(
            f"\\newcommand{{\\{entry[0]}}}{{{_num(entry[1])}}}",
            entry[2] if len(entry) > 2 else "",
        )
        for entry in entries
    ]
    return "\n".join(lines) + ("\n" if lines else ""), []


@dataclass(frozen=True)
class ChainFunds:
    native_base: int
    decimals: int
    symbol: str
    usd_total: float

    @property
    def whole_coins(self) -> Decimal:
        with localcontext() as ctx:
            ctx.prec = max(len(str(abs(self.native_base))) + 1, 28)
            return Decimal(self.native_base).scaleb(-self.decimals)


@dataclass(frozen=True)
class BitcoinAlgoFunds:
    ecdsa: ChainFunds
    schnorr: ChainFunds


@dataclass(frozen=True)
class Gathered:
    population: dict[tuple[str, int], signature_sources.SourcePopulation]
    totals: Totals
    sixbit_needed_sigs: int
    min_bias_by_curve: dict[str, int]
    ch_comptime_by_source: dict[str, float] | None
    funds_by_chain: dict[str, ChainFunds] | None
    bitcoin_algo_funds: BitcoinAlgoFunds | None = None
    cross_facts: CrossSourceFacts | None = None
    prov_facts: ProvenanceFacts | None = None


def gather(
    sqlite_conn,
    pg_conn,
    *,
    attack_params,
    prov_facts,
    ch_comptime_by_source=None,
    funds_by_chain=None,
    bitcoin_algo_funds=None,
    cross_facts=None,
    pop=None,
) -> Gathered:
    return Gathered(
        population=signature_sources.population(pg_conn) if pop is None else pop,
        totals=totals_by_pubkey(sqlite_conn),
        sixbit_needed_sigs=sixbit_needed_sigs(attack_params),
        min_bias_by_curve=min_bias_by_curve_from_config(attack_params),
        ch_comptime_by_source=ch_comptime_by_source,
        funds_by_chain=funds_by_chain,
        bitcoin_algo_funds=bitcoin_algo_funds,
        cross_facts=cross_facts,
        prov_facts=prov_facts,
    )


def _corpus_sigs(g: Gathered, *, algo: int | None = None) -> int:
    return sum(
        p.signatures for (_source, a), p in g.population.items() if algo is None or a == algo
    )


def _corpus_keys(g: Gathered, *, algo: int | None = None) -> int:
    return sum(p.keys for (_source, a), p in g.population.items() if algo is None or a == algo)


def _corpus_evaluated(g: Gathered, *, algo: int | None = None) -> int:
    return sum(p.evaluated for (_source, a), p in g.population.items() if algo is None or a == algo)


def _corpus_by_curve(g: Gathered, *, sigs: bool) -> dict[int, int]:
    totals: dict[int, int] = {}
    for p in g.population.values():
        per_curve = p.signatures_by_curve if sigs else p.keys_by_curve
        for curve, n in per_curve.items():
            totals[curve] = totals.get(curve, 0) + n
    return totals


def _corpus_curve_entries(g: Gathered, *, sigs: bool) -> list[tuple[str, int, str]]:
    kind = "sigs" if sigs else "keys"
    entries: list[tuple[str, int, str]] = []
    for curve, n in sorted(_corpus_by_curve(g, sigs=sigs).items()):
        curve_label = codes.curve_name(curve)
        cid = curve_ident(curve_label)
        comment = (
            f"signatures on {curve_label} keys" if sigs else f"{curve_label} keys in the corpus"
        )
        entries.append((f"total{cid}{kind}", n, comment))
    return entries


def _numsources(g: Gathered) -> int:
    return len({source for source, _algo in g.population})


def _numcurves(g: Gathered) -> int:
    return len({code for p in g.population.values() for code in p.curve_codes})


def _sixbit(g: Gathered) -> int:
    return g.sixbit_needed_sigs


_HOURS_PER_YEAR = 24 * 365


def _total_cpu_hours(g: Gathered) -> float | Unavailable:
    if g.ch_comptime_by_source is None:
        return Unavailable("no ClickHouse client configured (--ch-url/BN_CH_URL absent)")
    return sum(g.ch_comptime_by_source.values()) / 3.6e9


def _total_cpu_years(g: Gathered) -> float | Unavailable:
    hours = _total_cpu_hours(g)
    return hours if isinstance(hours, Unavailable) else hours / _HOURS_PER_YEAR


def _totalfundsusd(g: Gathered) -> int | Unavailable:
    if g.funds_by_chain is None:
        return Unavailable("no --funds-dir configured")
    return int(sum(cf.usd_total for cf in g.funds_by_chain.values()))


_CROSSSOURCE_UNSCANNED = "full cross-source population not scanned (run with --cross-source-scan)"


def _crosssource_total_keys(g: Gathered) -> int | Unavailable:
    if g.cross_facts is None:
        return Unavailable("no cross-source facts gathered")
    if not g.cross_facts.scanned_full:
        return Unavailable(_CROSSSOURCE_UNSCANNED)
    return g.cross_facts.total_keys


def _crosssource_broken(g: Gathered) -> int | Unavailable:
    if g.cross_facts is None:
        return Unavailable("no cross-source facts gathered")
    return g.cross_facts.broken_keys


def _crosssource_combo_entries(g: Gathered) -> list[tuple[str, int, str]]:
    if g.cross_facts is None:
        return []
    scanned = g.cross_facts.scanned_full
    entries: list[tuple[str, int, str]] = []
    for combo in g.cross_facts.combos:
        ident = combo_ident(combo.sources)
        label = " + ".join(combo.sources)
        if scanned:
            entries.append((
                f"{ident}crosssourcekeys",
                combo.keys,
                f"{label}: distinct keys signing across these sources",
            ))
        entries.append((
            f"{ident}crosssourcebroken",
            combo.broken,
            f"{label}: of those, recovered (broken) keys",
        ))
    return entries


def _windowsrecovered(g: Gathered) -> int | Unavailable:
    if g.prov_facts is None:
        return Unavailable("no provenance facts gathered")
    return g.prov_facts.scanning_window_only_verified


def _source_signatures(g: Gathered, *, source: str) -> int | Unavailable:
    if not any(s == source for s, _algo in g.population):
        return Unavailable(f"no {source!r} data in this build's population")
    return sum(p.signatures for (s, _algo), p in g.population.items() if s == source)


def _known_nonce_class(g: Gathered, *, code: int) -> int:
    return g.totals.known_nonce_by_class[code]


def _assert_per_source_splits_consistent(
    population: dict[tuple[str, int], signature_sources.SourcePopulation],
) -> None:
    for (source, algo), p in population.items():
        curve_keys = sum(p.keys_by_curve.values())
        if curve_keys != p.keys:
            raise ConsistencyError(
                f"per-curve keys for ({source!r}, algo {algo}) sum to {curve_keys}, not the "
                f"group's {p.keys} — a bn.keys row carries one curve, so this is read drift"
            )
        curve_sigs = sum(p.signatures_by_curve.values())
        if curve_sigs != p.signatures:
            raise ConsistencyError(
                f"per-curve signatures for ({source!r}, algo {algo}) sum to {curve_sigs}, not "
                f"the group's {p.signatures} — this is read drift, not a legitimate case"
            )


def _source_corpus_overall(
    groups: dict[int, signature_sources.SourcePopulation], sid: str, source: str
) -> list[tuple[str, int, str]]:
    return [
        (
            f"{sid}totalkeys",
            sum(p.keys for p in groups.values()),
            f"{source}: total keys (per-(pubkey,source))",
        ),
        (
            f"{sid}totalsigs",
            sum(p.signatures for p in groups.values()),
            f"{source}: total signatures",
        ),
        (
            f"{sid}totaltwosigkeys",
            sum(p.evaluated for p in groups.values()),
            f"{source}: keys with >= 2 signatures (HNP-eligible)",
        ),
    ]


def _source_corpus_splits(
    groups: dict[int, signature_sources.SourcePopulation], sid: str, source: str
) -> list[tuple[str, int, str]]:
    entries: list[tuple[str, int, str]] = []
    for algo in sorted(groups):
        entries.append((
            f"{sid}totalkeys{_ALGO_SUFFIX[algo]}",
            groups[algo].keys,
            f"{source} {_ALGO_LABEL[algo]}: keys",
        ))
        entries.append((
            f"{sid}totalsigs{_ALGO_SUFFIX[algo]}",
            groups[algo].signatures,
            f"{source} {_ALGO_LABEL[algo]}: signatures",
        ))
        entries.append((
            f"{sid}totaltwosigkeys{_ALGO_SUFFIX[algo]}",
            groups[algo].evaluated,
            f"{source} {_ALGO_LABEL[algo]}: keys with >= 2 signatures (HNP-eligible)",
        ))
    keys_by_curve: dict[int, int] = {}
    sigs_by_curve: dict[int, int] = {}
    for p in groups.values():
        for curve, n in p.keys_by_curve.items():
            keys_by_curve[curve] = keys_by_curve.get(curve, 0) + n
        for curve, n in p.signatures_by_curve.items():
            sigs_by_curve[curve] = sigs_by_curve.get(curve, 0) + n
    for curve in sorted(keys_by_curve):
        cid = curve_ident(codes.curve_name(curve))
        curve_label = codes.curve_name(curve)
        entries.append((
            f"{sid}totalkeys{cid}",
            keys_by_curve[curve],
            f"{source} {curve_label}: keys",
        ))
        entries.append((
            f"{sid}totalsigs{cid}",
            sigs_by_curve[curve],
            f"{source} {curve_label}: signatures",
        ))
    return entries


def _source_groups(
    population: dict[tuple[str, int], signature_sources.SourcePopulation], source: str
) -> dict[int, signature_sources.SourcePopulation]:
    return {algo: p for (s, algo), p in population.items() if s == source}


def _per_source_entries(
    population: dict[tuple[str, int], signature_sources.SourcePopulation],
) -> list[tuple[str, int, str]]:
    entries: list[tuple[str, int, str]] = []
    for source in sorted({s for s, _algo in population}):
        groups = _source_groups(population, source)
        sid = source_ident(source)
        entries.extend(_source_corpus_overall(groups, sid, source))
        entries.extend(_source_corpus_splits(groups, sid, source))
    return entries


_MANUAL_HEADER = "Manual — a human fills these in (\\todo{?}); never auto-derived"
_MANUAL_MACROS: tuple[Macro, ...] = (
    Manual(
        "minbiasfloor",
        comment="theoretical infeasibility floor (~4 bits); a research claim, not DB-derivable",
    ),
    Manual(
        "cardanoepochs",
        comment="distinct Cardano epochs spanned; cardano metadata has no slot, so hand-filled",
    ),
    Manual(
        "solanaepochs",
        comment="distinct Solana epochs (slot // 432000); avoided as a full-partition scan",
    ),
    Manual(
        "bitcoinblockheight",
        comment="highest Bitcoin block height ingested; avoided as a full-partition scan",
    ),
    Manual(
        "ethereumblockheight",
        comment="highest eth-mainnet block height ingested; avoided as a full-partition scan",
    ),
)

_RECOVERY_HEADER = "Recovery totals — distinct pubkeys, by algorithm and by attack"
_RECOVERY_MACROS: tuple[Macro, ...] = (
    Derived(
        "totalrecovered",
        derive=lambda g: g.totals.total_recovered,
        comment="distinct pubkeys recovered, all sources and algorithms",
    ),
    Derived(
        "ecdsarecovered",
        derive=lambda g: g.totals.by_algo.get(1, 0),
        comment="recovered ECDSA keys",
    ),
    Derived(
        "schnorrrecovered",
        derive=lambda g: g.totals.by_algo.get(2, 0),
        comment="recovered Schnorr keys",
    ),
    Derived(
        "eddsarecovered",
        derive=lambda g: g.totals.by_algo.get(3, 0),
        comment="recovered EdDSA keys",
    ),
    Derived(
        "hnprecovered",
        derive=lambda g: g.totals.hnp_recovered,
        comment="recovered via the HNP lattice (prefix/suffix/offset bias)",
    ),
    Derived(
        "reuserecovered",
        derive=lambda g: g.totals.reuse_recovered,
        comment="recovered via nonce reuse: intra-key (NR) + cross-key shared nonce (SN)",
    ),
    Derived(
        "intrakeyreuserecovered",
        derive=lambda g: g.totals.intra_reuse_recovered,
        comment="recovered via intra-key nonce reuse (NR column); distinct pubkeys",
    ),
    Derived(
        "crosskeyreuserecovered",
        derive=lambda g: g.totals.cross_reuse_recovered,
        comment="recovered via a cross-key shared nonce (SN column); distinct pubkeys",
    ),
    Derived(
        "singlesigrecovered",
        derive=lambda g: g.totals.single_sig_recovered,
        comment="any single-signature break (k=d/h/Qx/Qy or small nonce); distinct pubkeys",
    ),
    Derived(
        "knownnoncerecovered",
        derive=lambda g: g.totals.known_nonce_recovered,
        comment="recovered via a known-value nonce (k=d/h/Qx/Qy); distinct pubkeys",
    ),
    Derived(
        "keqdrecovered",
        derive=lambda g: _known_nonce_class(g, code=3),
        comment="known-value subset: nonce k = private key d",
    ),
    Derived(
        "keqhrecovered",
        derive=lambda g: _known_nonce_class(g, code=6),
        comment="known-value subset: nonce k = message hash",
    ),
    Derived(
        "keqqxrecovered",
        derive=lambda g: _known_nonce_class(g, code=7),
        comment="known-value subset: nonce k = public-key x-coordinate",
    ),
    Derived(
        "keqqyrecovered",
        derive=lambda g: _known_nonce_class(g, code=8),
        comment="known-value subset: nonce k = public-key y-coordinate",
    ),
    Derived(
        "smallnoncerecovered",
        derive=lambda g: g.totals.small_nonce_recovered,
        comment="recovered via a small brute-forceable nonce",
    ),
    Derived(
        "smallprivatekeyrecovered",
        derive=lambda g: g.totals.small_privatekey_recovered,
        comment="recovered via a small private key (pubkey Bloom probe)",
    ),
    Derived(
        "ehnprecovered",
        derive=lambda g: g.totals.ehnp_recovered,
        comment="recovered via extended HNP (offset position); a subset of hnprecovered",
    ),
    Derived(
        "windowsrecovered",
        derive=_windowsrecovered,
        comment="verified scanning-window-only recoveries (provenance metric 1b); distinct pubkeys",
    ),
    *(
        Derived(
            _col.total_macro,
            derive=lambda g, _bc=_col.bias_class: g.totals.bias_by_class[_bc],
            comment=f"recovered via a {_col.head.lower()} nonce bias (HNP); distinct pubkeys",
        )
        for _col in signature_sources.BIAS_COLS
    ),
)

_KEYS_HEADER = "Corpus size — key counts (per-(pubkey,source); matches sources.tex # Keys)"
_KEYS_MACROS: tuple[Macro, ...] = (
    Derived(
        "totalkeys",
        derive=lambda g: _corpus_keys(g),
        comment="total keys, all sources (per-(pubkey,source); not distinct-pubkey)",
    ),
    Derived(
        "totalecdsakeys",
        derive=lambda g: _corpus_keys(g, algo=1),
        comment="ECDSA keys in the corpus",
    ),
    Derived(
        "totalschnorrkeys",
        derive=lambda g: _corpus_keys(g, algo=2),
        comment="Schnorr keys in the corpus",
    ),
    Derived(
        "totaleddsakeys",
        derive=lambda g: _corpus_keys(g, algo=3),
        comment="EdDSA keys in the corpus",
    ),
    Derived(
        "totaltwosigkeys",
        derive=lambda g: _corpus_evaluated(g),
        comment="keys with >= 2 signatures (HNP-eligible), all sources",
    ),
    Derived(
        "totalecdsatwosigkeys",
        derive=lambda g: _corpus_evaluated(g, algo=1),
        comment="ECDSA keys with >= 2 signatures (HNP-eligible)",
    ),
    Derived(
        "totalschnorrtwosigkeys",
        derive=lambda g: _corpus_evaluated(g, algo=2),
        comment="Schnorr keys with >= 2 signatures (HNP-eligible)",
    ),
    Derived(
        "totaleddsatwosigkeys",
        derive=lambda g: _corpus_evaluated(g, algo=3),
        comment="EdDSA keys with >= 2 signatures (HNP-eligible)",
    ),
)

_SIGNATURE_HEADER = "Corpus size — signature counts"
_SIGNATURE_MACROS: tuple[Macro, ...] = (
    Derived("totalsigs", derive=lambda g: _corpus_sigs(g), comment="total signatures, all sources"),
    Derived(
        "totalecdsasigs",
        derive=lambda g: _corpus_sigs(g, algo=1),
        comment="signatures on ECDSA keys",
    ),
    Derived(
        "totalschnorrsigs",
        derive=lambda g: _corpus_sigs(g, algo=2),
        comment="signatures on Schnorr keys",
    ),
    Derived(
        "totaleddsasigs",
        derive=lambda g: _corpus_sigs(g, algo=3),
        comment="signatures on EdDSA keys",
    ),
)

_BREADTH_HEADER = "Corpus breadth (whole ingested population, not the recovered subset)"
_BREADTH_MACROS: tuple[Macro, ...] = (
    Derived("numchains", derive=_numsources, comment="distinct sources (chains) in the corpus"),
    Derived("numsources", derive=_numsources, comment="distinct sources in the corpus"),
    Derived("numcurves", derive=_numcurves, comment="distinct curves in the corpus"),
)

_CROSSSOURCE_HEADER = "Cross-source key reuse — same pubkey signing on >= 2 sources"
_CROSSSOURCE_MACROS: tuple[Macro, ...] = (
    Derived(
        "crosssourcekeys",
        derive=_crosssource_total_keys,
        comment="distinct keys signing on >= 2 sources (needs --cross-source-scan; else MISSING)",
    ),
    Derived(
        "crosssourcebroken",
        derive=_crosssource_broken,
        comment="of those, recovered (broken) keys; distinct pubkeys",
    ),
)

_ATTACKPARAM_HEADER = "Attack parameters"
_ATTACKPARAM_MACROS: tuple[Macro, ...] = (
    Derived(
        "sixbitneededsigs",
        derive=_sixbit,
        comment="signatures to break a 6-bit-biased secp256k1 ECDSA key (overhead law + config)",
    ),
)

_CPU_HEADER = "Compute time — CPU-hours and CPU-years from bn.attempts_ledger"
_TOTALCPUHOURS = Derived(
    "totalcpuhours",
    derive=_total_cpu_hours,
    kind="cpuhours",
    comment="total fleet compute across all sources (CPU-hours)",
)
_TOTALCPUYEARS = Derived(
    "totalcpuyears",
    derive=_total_cpu_years,
    kind="cpuyears",
    comment="total fleet compute across all sources (CPU-years)",
)

_MINBIAS_HEADER = "Minimum configured nonce bias per curve (bits)"

_FUNDS_HEADER = "Vulnerable funds (per-chain native coin; the cross-chain total in USD)"
_TOTALFUNDSUSD = Derived(
    "totalfundsusd",
    derive=_totalfundsusd,
    comment="cross-chain USD in recovered-key wallets with on-chain activity, native + tokens",
)

_BANNER_WIDTH = 78


def _banner(title: str) -> str:
    mid = f" {title} "
    pad = max(_BANNER_WIDTH - len(mid), 6)
    left = pad // 2
    return "%" * left + mid + "%" * (pad - left)


def _source_display(source: str) -> str:
    return source[:1].upper() + source[1:]


def _assert_algo_totals_consistent(totals: Totals) -> None:
    algo_sum = sum(totals.by_algo.values())
    if algo_sum != totals.total_recovered:
        raise ConsistencyError(
            f"ecdsa+schnorr+eddsa recovered ({algo_sum}) != totalrecovered "
            f"({totals.total_recovered}) — a pubkey's algo must be scope-invariant, so "
            "this is schema drift, not a legitimate case"
        )


def _assert_bitcoin_algo_funds_consistent(g: Gathered) -> None:
    if g.funds_by_chain is None or g.bitcoin_algo_funds is None:
        return
    aggregate = g.funds_by_chain.get("bitcoin")
    if aggregate is None:
        return
    split = g.bitcoin_algo_funds.ecdsa.native_base + g.bitcoin_algo_funds.schnorr.native_base
    if split != aggregate.native_base:
        raise ConsistencyError(
            f"bitcoin ECDSA+Schnorr native funds ({split}) != the aggregate \\bitcoinfunds "
            f"base ({aggregate.native_base}) — the per-attack split must partition every "
            "recovered-key wallet exactly; this is schema/read drift, not a legitimate case"
        )


def _cpu_source_macros(gathered: Gathered) -> tuple[Derived, ...]:
    sources = sorted({source for source, _algo in gathered.population})

    def _hours(g: Gathered, *, _source: str) -> float | Unavailable:
        if g.ch_comptime_by_source is None:
            return Unavailable("no ClickHouse client configured (--ch-url/BN_CH_URL absent)")
        return g.ch_comptime_by_source.get(_source, 0.0) / 3.6e9

    def _years(g: Gathered, *, _source: str) -> float | Unavailable:
        hours = _hours(g, _source=_source)
        return hours if isinstance(hours, Unavailable) else hours / _HOURS_PER_YEAR

    macros: list[Derived] = []
    for source in sources:
        sid = source_ident(source)
        macros.append(
            Derived(
                f"{sid}cpuhours",
                derive=lambda g, _source=source: _hours(g, _source=_source),
                kind="cpuhours",
                comment=f"{source}: attack compute (CPU-hours)",
            )
        )
        macros.append(
            Derived(
                f"{sid}cpuyears",
                derive=lambda g, _source=source: _years(g, _source=_source),
                kind="cpuyears",
                comment=f"{source}: attack compute (CPU-years)",
            )
        )
    return tuple(macros)


def _funds_chain_macros(gathered: Gathered) -> tuple[Derived, ...]:
    if gathered.funds_by_chain is None:
        return ()
    return tuple(
        Derived(
            f"{source_ident(chain)}funds",
            derive=lambda g, _chain=chain: g.funds_by_chain[_chain].whole_coins,
            kind="coins",
            comment=(
                f"{chain}: native {cf.symbol or 'coin'} balance in recovered-key wallets "
                "with on-chain activity (whole coins)"
            ),
        )
        for chain, cf in sorted(gathered.funds_by_chain.items())
    )


_BITCOIN_FUNDS_ALGOS: tuple[tuple[int, str], ...] = ((1, "ECDSA"), (2, "Schnorr"))


def _bitcoin_algo_cf(gathered: Gathered, algo: int) -> ChainFunds:
    baf = gathered.bitcoin_algo_funds
    assert baf is not None
    return baf.ecdsa if algo == 1 else baf.schnorr


def _bitcoin_algo_funds_macros(gathered: Gathered) -> tuple[Derived, ...]:
    if gathered.bitcoin_algo_funds is None:
        return ()
    macros: list[Derived] = []
    for algo, label in _BITCOIN_FUNDS_ALGOS:
        ident = matrix_ident("bitcoin", algo=algo, multi_algo_source=True)
        macros.append(
            Derived(
                f"{ident}funds",
                derive=lambda g, _algo=algo: _bitcoin_algo_cf(g, _algo).whole_coins,
                kind="coins",
                comment=(
                    f"bitcoin {label}: native btc in recovered-key wallets with on-chain "
                    "activity (whole coins)"
                ),
            )
        )
        macros.append(
            Derived(
                f"{ident}fundsusd",
                derive=lambda g, _algo=algo: int(_bitcoin_algo_cf(g, _algo).usd_total),
                comment=(
                    f"bitcoin {label}: USD in recovered-key wallets with on-chain activity, "
                    "native + tokens"
                ),
            )
        )
    return tuple(macros)


def _assert_no_macro_name_collisions(
    fixed_names: Sequence[str], dynamic_names: Sequence[str]
) -> None:
    all_names = list(fixed_names) + list(dynamic_names)
    seen: set[str] = set()
    duplicates = {name for name in all_names if name in seen or seen.add(name)}
    if duplicates:
        raise ValueError(
            f"duplicate numbers.tex macro name(s) across the fixed+dynamic registries: "
            f"{sorted(duplicates)}"
        )


def _group_block(header: str, tex: str) -> str:
    return f"% {header}\n{tex.rstrip(chr(10))}"


def _source_matrix_entries(
    source: str,
    groups: dict[int, signature_sources.SourcePopulation],
    matrix: dict[tuple[str, int], dict[str, int]],
    badsigs: dict[tuple[str, int], dict[str, int]],
) -> list[tuple[str, int, str]]:
    multi_algo = len(groups) > 1
    entries: list[tuple[str, int, str]] = []
    summed: dict[str, int] = dict.fromkeys(_MATRIX_ATTACKS, 0)
    summed_sigs: dict[str, int] = dict.fromkeys(_MATRIX_ATTACKS, 0)
    zero = dict.fromkeys(_MATRIX_ATTACKS, 0)
    for algo in sorted(groups):
        ident = matrix_ident(source, algo=algo, multi_algo_source=multi_algo)
        counts = matrix.get((source, algo), zero)
        sigs = badsigs.get((source, algo), zero)
        for attack in _MATRIX_ATTACKS:
            summed[attack] += counts[attack]
            summed_sigs[attack] += sigs[attack]
            label = _MATRIX_ATTACK_LABEL[attack]
            entries.append((
                f"{ident}brokenkeys{attack}",
                counts[attack],
                f"{source} {_ALGO_LABEL[algo]}: keys recovered via {label}",
            ))
            entries.append((
                f"{ident}badsigs{attack}",
                sigs[attack],
                f"{source} {_ALGO_LABEL[algo]}: bad signatures flagged via {label}",
            ))
    if multi_algo:
        base = source_ident(source)
        for attack in _MATRIX_ATTACKS:
            label = _MATRIX_ATTACK_LABEL[attack]
            entries.append((
                f"{base}brokenkeys{attack}",
                summed[attack],
                f"{source} (all algos): keys recovered via {label}",
            ))
            entries.append((
                f"{base}badsigs{attack}",
                summed_sigs[attack],
                f"{source} (all algos): bad signatures flagged via {label}",
            ))
    return entries


def _source_only_entries(
    source: str,
    groups: dict[int, signature_sources.SourcePopulation],
    only: OnlyCounts,
) -> list[tuple[str, int, str]]:
    multi_algo = len(groups) > 1
    entries: list[tuple[str, int, str]] = []
    summed_keys: dict[str, int] = dict.fromkeys(_ONLY_ATTACKS, 0)
    summed_sigs: dict[str, int] = dict.fromkeys(_ONLY_ATTACKS, 0)
    zero = dict.fromkeys(_ONLY_ATTACKS, 0)
    for algo in sorted(groups):
        ident = matrix_ident(source, algo=algo, multi_algo_source=multi_algo)
        keys = only.key_by_group.get((source, algo), zero)
        sigs = only.sig_by_group.get((source, algo), zero)
        for attack in _ONLY_ATTACKS:
            summed_keys[attack] += keys[attack]
            summed_sigs[attack] += sigs[attack]
            label = _MATRIX_ATTACK_LABEL[attack]
            entries.append((
                f"{ident}brokenkeys{attack}only",
                keys[attack],
                f"{source} {_ALGO_LABEL[algo]}: keys broken by {label} and no other attack",
            ))
            entries.append((
                f"{ident}badsigs{attack}only",
                sigs[attack],
                f"{source} {_ALGO_LABEL[algo]}: bad signatures of keys broken by {label} and "
                "no other attack",
            ))
    if multi_algo:
        base = source_ident(source)
        for attack in _ONLY_ATTACKS:
            label = _MATRIX_ATTACK_LABEL[attack]
            entries.append((
                f"{base}brokenkeys{attack}only",
                summed_keys[attack],
                f"{source} (all algos): keys broken by {label} and no other attack",
            ))
            entries.append((
                f"{base}badsigs{attack}only",
                summed_sigs[attack],
                f"{source} (all algos): bad signatures of keys broken by {label}, no other attack",
            ))
    return entries


_BADSIGS_TOTAL_HEADER = "Bad-signature totals — exploited signatures per attack (all sources)"


def _badsigs_total_entries(
    badsigs: dict[tuple[str, int], dict[str, int]],
) -> list[tuple[str, int, str]]:
    totals: dict[str, int] = dict.fromkeys(_MATRIX_ATTACKS, 0)
    for per_attack in badsigs.values():
        for attack in _MATRIX_ATTACKS:
            totals[attack] += per_attack[attack]
    return [
        (
            f"{attack}badsigs",
            totals[attack],
            f"bad signatures flagged via {_MATRIX_ATTACK_LABEL[attack]}, all sources",
        )
        for attack in _MATRIX_ATTACKS
    ]


_ONLY_TOTAL_HEADER = (
    "Exclusive-recovery totals — keys/signatures broken by exactly one attack family (all sources)"
)


def _only_total_entries(only: OnlyCounts) -> list[tuple[str, int, str]]:
    entries: list[tuple[str, int, str]] = [
        (
            f"{stem}only",
            only.key_grand[attack],
            f"keys broken by {_MATRIX_ATTACK_LABEL[attack]} and no other attack, all sources",
        )
        for attack, stem, _classes in _ONLY_FAMILIES
    ]
    entries += [
        (
            f"{attack}badsigsonly",
            only.sig_grand[attack],
            f"bad signatures of keys broken by {_MATRIX_ATTACK_LABEL[attack]} and no other attack, "
            "all sources",
        )
        for attack, _stem, _classes in _ONLY_FAMILIES
    ]
    return entries


def _source_xkey_entries(source: str, xkey: dict[str, XkeyStats]) -> list[tuple[str, int, str]]:
    st = xkey.get(source, XkeyStats(pairs=0, total=0, broken=0, nonces=0, clusters=0))
    ident = source_ident(source)
    return [
        (f"{ident}xkeypairs", st.pairs, f"{source}: distinct key-pairs sharing a nonce"),
        (f"{ident}xkeytotal", st.total, f"{source}: distinct keys in cross-key reuse groups"),
        (f"{ident}xkeybroken", st.broken, f"{source}: of those, recovered (broken by any attack)"),
        (f"{ident}xkeyunbroken", st.unbroken, f"{source}: of those, not yet recovered"),
        (f"{ident}xkeynonces", st.nonces, f"{source}: distinct nonces reused across keys"),
        (
            f"{ident}xkeyclusters",
            st.clusters,
            f"{source}: connected-component clusters of reuse-linked keys",
        ),
    ]


def _render_pieces(
    pieces: Sequence[tuple[str, Sequence]], gathered: Gathered
) -> tuple[str, list[str]]:
    parts: list[str] = []
    warnings: list[str] = []
    for kind, payload in pieces:
        if not payload:
            continue
        if kind == "matrix":
            tex, _ = render_matrix(payload)
        elif kind == "derived":
            tex, piece_warnings = render(payload, gathered=gathered)
            warnings.extend(piece_warnings)
        else:  # pragma: no cover
            raise ValueError(f"unknown source-block piece kind {kind!r}")
        parts.append(tex.rstrip("\n"))
    return "\n".join(parts), warnings


def build(
    sqlite_conn,
    pg_conn,
    *,
    attack_params,
    ch_comptime_by_source=None,
    funds_by_chain=None,
    bitcoin_algo_funds=None,
    cross_facts=None,
    prov_facts,
    pop=None,
):
    signature_sources._assert_full_coverage(sqlite_conn)

    gathered = gather(
        sqlite_conn,
        pg_conn,
        attack_params=attack_params,
        ch_comptime_by_source=ch_comptime_by_source,
        funds_by_chain=funds_by_chain,
        bitcoin_algo_funds=bitcoin_algo_funds,
        cross_facts=cross_facts,
        prov_facts=prov_facts,
        pop=pop,
    )
    _assert_algo_totals_consistent(gathered.totals)
    _assert_per_source_splits_consistent(gathered.population)
    _assert_bitcoin_algo_funds_consistent(gathered)

    matrix = matrix_counts(
        sqlite_conn,
        window_verified_keys=prov_facts.scanning_window_only_verified_keys,
    )
    xkey = xkey_stats_by_source(pg_conn)
    badsigs = badsigs_counts(
        sqlite_conn,
        window_verified_keys=prov_facts.scanning_window_only_verified_keys,
    )
    broken_by_source = broken_keys_by_source(sqlite_conn)
    only = only_counts(sqlite_conn)
    cpu_by_name = {m.name: m for m in _cpu_source_macros(gathered)}
    funds_chain_macros = _funds_chain_macros(gathered)
    bitcoin_algo_funds_macros = _bitcoin_algo_funds_macros(gathered)

    warnings: list[str] = []

    general_groups: tuple[tuple[str, tuple[Macro, ...]], ...] = (
        (_RECOVERY_HEADER, _RECOVERY_MACROS),
        (_KEYS_HEADER, _KEYS_MACROS),
        (_SIGNATURE_HEADER, _SIGNATURE_MACROS),
        (_BREADTH_HEADER, _BREADTH_MACROS),
        (_CROSSSOURCE_HEADER, _CROSSSOURCE_MACROS),
        (_ATTACKPARAM_HEADER, _ATTACKPARAM_MACROS),
        (_CPU_HEADER, (_TOTALCPUHOURS, _TOTALCPUYEARS)),
        (_FUNDS_HEADER, (_TOTALFUNDSUSD, *funds_chain_macros, *bitcoin_algo_funds_macros)),
    )
    curve_keys_entries = _corpus_curve_entries(gathered, sigs=False)
    curve_sigs_entries = _corpus_curve_entries(gathered, sigs=True)
    crosssource_combo_entries = _crosssource_combo_entries(gathered)
    general_extra: dict[str, list[tuple[str, int, str]]] = {
        _KEYS_HEADER: curve_keys_entries,
        _SIGNATURE_HEADER: curve_sigs_entries,
        _CROSSSOURCE_HEADER: crosssource_combo_entries,
    }

    general_blocks: list[str] = [_banner("General")]
    for header, macros in general_groups:
        tex, group_warnings = render(macros, gathered=gathered)
        warnings.extend(group_warnings)
        extra = general_extra.get(header)
        if extra:
            extra_tex, _ = render_matrix(extra)
            tex = tex.rstrip("\n") + "\n" + extra_tex
        general_blocks.append(_group_block(header, tex))

    badsigs_total_entries = _badsigs_total_entries(badsigs)
    badsigs_total_tex, _ = render_matrix(badsigs_total_entries)
    general_blocks.append(_group_block(_BADSIGS_TOTAL_HEADER, badsigs_total_tex))

    only_total_entries = _only_total_entries(only)
    only_total_tex, _ = render_matrix(only_total_entries)
    general_blocks.append(_group_block(_ONLY_TOTAL_HEADER, only_total_tex))

    present_curves = {
        codes.curve_name(code)
        for (_source, _algo), pop in gathered.population.items()
        for code in pop.curve_codes
    }
    minbias_entries: list[tuple] = []
    for curve_name in sorted(present_curves):
        min_bias = gathered.min_bias_by_curve.get(curve_name)
        if min_bias is None:
            raise ConsistencyError(
                f"curve {curve_name!r} is present in the recovered population but has no "
                "min_bias configured in config/attack-params.json"
            )
        minbias_entries.append((
            f"{curve_ident(curve_name)}minbias",
            min_bias,
            f"{curve_name}: smallest configured nonce bias attempted (bits)",
        ))
    minbias_tex, _ = render_matrix(minbias_entries)
    general_blocks.append(_group_block(_MINBIAS_HEADER, minbias_tex))

    sources = sorted({s for s, _algo in gathered.population})
    source_blocks: list[str] = []
    all_names: list[str] = [macro.name for _header, macros in general_groups for macro in macros]
    all_names += [
        entry[0] for entry in (*curve_keys_entries, *curve_sigs_entries, *crosssource_combo_entries)
    ]
    all_names += [entry[0] for entry in minbias_entries]
    all_names += [entry[0] for entry in badsigs_total_entries]
    all_names += [entry[0] for entry in only_total_entries]
    for source in sources:
        sid = source_ident(source)
        groups = _source_groups(gathered.population, source)
        overall = _source_corpus_overall(groups, sid, source)
        splits = _source_corpus_splits(groups, sid, source)
        broken = [
            (
                f"{sid}brokenkeys",
                broken_by_source.get(source, 0),
                f"{source}: recovered (broken) keys; per-(pubkey,source), matches \\{sid}totalkeys",
            )
        ]
        xkey_entries = _source_xkey_entries(source, xkey)
        matrix_entries = _source_matrix_entries(source, groups, matrix, badsigs)
        only_entries = _source_only_entries(source, groups, only)
        alias: tuple[Macro, ...] = ()
        if source == "solana":
            alias = (
                Derived(
                    "solanasignatures",
                    derive=lambda g: _source_signatures(g, source="solana"),
                    comment="Solana signatures (alias of \\solanatotalsigs)",
                ),
            )
        cpu_macros = (cpu_by_name[f"{sid}cpuhours"], cpu_by_name[f"{sid}cpuyears"])

        pieces: tuple[tuple[str, Sequence], ...] = (
            ("matrix", overall),
            ("derived", alias),
            ("matrix", splits),
            ("matrix", broken),
            ("derived", cpu_macros),
            ("matrix", xkey_entries),
            ("matrix", matrix_entries),
            ("matrix", only_entries),
        )
        body, block_warnings = _render_pieces(pieces, gathered)
        warnings.extend(block_warnings)
        source_blocks.append(f"{_banner(_source_display(source))}\n{body}")

        all_names += [
            e[0]
            for e in (*overall, *splits, *broken, *xkey_entries, *matrix_entries, *only_entries)
        ]
        all_names += [m.name for m in (*alias, *cpu_macros)]

    _assert_no_macro_name_collisions(all_names, ())

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    blocks = general_blocks + source_blocks
    return f"% Generated: {timestamp}\n\n" + "\n\n".join(blocks) + "\n", warnings
