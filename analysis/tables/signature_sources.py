from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field

import psycopg

from analysis.bundle import curves
from analysis.numbers.naming import _ALGO_SUFFIX, matrix_ident, source_ident
from analysis.seed import catalog, replay
from analysis.writeback import codes

ALGO_BY_CODE: dict[int, str] = {1: "ECDSA", 2: "Schnorr", 3: "EdDSA"}

_EDWARDS_HEAD: dict[str, str] = {curves.EDWARDS25519: "Ed25519", curves.EDWARDS448: "Ed448"}


def _curve_head(code: int) -> str:
    name = codes.curve_name(code)
    if name.startswith("secp"):
        macro = rf"\secp{{{name[len('secp') :]}}}"
    elif name.startswith("brainpoolP"):
        macro = rf"\brainpoolp{{{name[len('brainpoolP') :]}}}"
    elif name in _EDWARDS_HEAD:
        macro = _EDWARDS_HEAD[name]
    else:  # pragma: no cover
        raise ValueError(f"no LaTeX curve head for {name!r}")
    return rf"\ch{{{macro}}}"


@dataclass(frozen=True)
class BiasCol:
    label: str
    head: str
    bias_class: str
    bias_type: str
    position: str

    @property
    def attack_key(self) -> str:
        return f"{self.bias_type}{self.position}"

    @property
    def total_macro(self) -> str:
        return f"{self.bias_type}{self.position}recovered"


BIAS_COLS: tuple[BiasCol, ...] = (
    BiasCol("ZP", "Zero Prefix", catalog.ZERO_PREFIX, "zero", "prefix"),
    BiasCol("ZS", "Zero Suffix", catalog.ZERO_SUFFIX, "zero", "suffix"),
    BiasCol("CP", "Common Prefix", catalog.COMMON_PREFIX, "common", "prefix"),
    BiasCol("CS", "Common Suffix", catalog.COMMON_SUFFIX, "common", "suffix"),
    BiasCol("ZO", "Zero Offset", catalog.ZERO_OFFSET, "zero", "offset"),
    BiasCol("CO", "Common Offset", catalog.COMMON_OFFSET, "common", "offset"),
)


@dataclass(frozen=True)
class TrivialCol:
    label: str
    head: str
    classes: tuple[int, ...]
    attack_key: str
    total_macro: str


TRIVIAL_COLS: tuple[TrivialCol, ...] = (
    TrivialCol("NR", "Reuse", (replay.CLASS_INTRA_KEY_REUSE,), "reuse", "intrakeyreuserecovered"),
    TrivialCol(
        "SN", "Cross-key", (replay.CLASS_CROSS_KEY_REUSE,), "xkey", "crosskeyreuserecovered"
    ),
    TrivialCol(
        "SS",
        "Single Signature",
        (
            replay.CLASS_K_EQUAL_D,
            replay.CLASS_SMALL_NONCE,
            replay.CLASS_K_EQUAL_H,
            replay.CLASS_K_EQUAL_QX,
            replay.CLASS_K_EQUAL_QY,
        ),
        "singlesig",
        "singlesigrecovered",
    ),
    TrivialCol(
        "SK",
        "Small Private Key",
        (replay.CLASS_SMALL_PRIVATEKEY,),
        "smallprivatekey",
        "smallprivatekeyrecovered",
    ),
)

_TRIVIAL_LABELS: tuple[str, ...] = tuple(col.label for col in TRIVIAL_COLS)
_BIAS_LABELS: tuple[str, ...] = tuple(col.label for col in BIAS_COLS)
COMPROMISE_LABELS: tuple[str, ...] = _TRIVIAL_LABELS + _BIAS_LABELS
COMPROMISE_COLS: tuple[TrivialCol | BiasCol, ...] = TRIVIAL_COLS + BIAS_COLS
COMPROMISE_HEADS: dict[str, str] = {col.label: col.head for col in COMPROMISE_COLS}

_TRIVIAL_CLASS_CODES: frozenset[int] = frozenset(c for col in TRIVIAL_COLS for c in col.classes)
_BIAS_CLASS_NAMES: frozenset[str] = frozenset(col.bias_class for col in BIAS_COLS)

NOTES: dict[tuple[str, str], str] = {}


def _assert_full_coverage(conn: sqlite3.Connection) -> None:
    trivial = ", ".join(str(c) for c in sorted(_TRIVIAL_CLASS_CODES))
    bias = ", ".join(f"'{name}'" for name in sorted(_BIAS_CLASS_NAMES))
    uncovered = conn.execute(
        f"SELECT f.class AS class, COALESCE(f.bias_class, '<null>') AS bias_class, "  # noqa: S608
        f"COUNT(*) AS n FROM finding f WHERE f.class NOT IN ({trivial}) "
        f"AND NOT (f.class = {replay.CLASS_HNP} AND f.bias_class IN ({bias})) "
        f"GROUP BY f.class, f.bias_class ORDER BY n DESC"
    ).fetchall()
    if uncovered:
        detail = "; ".join(
            f"class={r['class']} bias_class={r['bias_class']} ({r['n']} findings)"
            for r in uncovered
        )
        raise ValueError(
            "compromise columns do not cover every recovered finding — these would be "
            f"silently dropped from tab:signature_sources: {detail}. Add a column or fold the "
            "class into an existing one (BIAS_COLS / TRIVIAL_COLS)."
        )


def compromise_counts(conn: sqlite3.Connection) -> dict[tuple[str, int], dict[str, int]]:
    _assert_full_coverage(conn)
    case_exprs: list[str] = []
    for col in TRIVIAL_COLS:
        in_list = ", ".join(str(c) for c in col.classes)
        case_exprs.append(
            f"MAX(CASE WHEN f.class IN ({in_list}) THEN 1 ELSE 0 END) AS {col.label.lower()}"
        )
    case_exprs.extend(
        f"MAX(CASE WHEN f.class = {replay.CLASS_HNP} AND f.bias_class = '{col.bias_class}' "
        f"THEN 1 ELSE 0 END) AS {col.label.lower()}"
        for col in BIAS_COLS
    )
    per_scope = (
        "SELECT ks.source AS source, ks.algo AS algo, "  # noqa: S608
        + ", ".join(case_exprs)
        + " FROM key_scope ks LEFT JOIN finding f ON f.scope_id = ks.scope_id GROUP BY ks.scope_id"
    )
    counts: dict[tuple[str, int], dict[str, int]] = {}
    for row in conn.execute(per_scope):
        bucket = counts.setdefault(
            (row["source"], row["algo"]), dict.fromkeys(COMPROMISE_LABELS, 0)
        )
        for label in COMPROMISE_LABELS:
            bucket[label] += row[label.lower()]
    return counts


@dataclass(frozen=True)
class SourcePopulation:
    keys: int
    signatures: int
    evaluated: int
    curve_codes: frozenset[int]
    keys_by_curve: dict[int, int] = field(default_factory=dict)
    signatures_by_curve: dict[int, int] = field(default_factory=dict)


def population(conn: psycopg.Connection) -> dict[tuple[str, int], SourcePopulation]:
    keys: dict[tuple[str, int], int] = {}
    sigs: dict[tuple[str, int], int] = {}
    evaluated: dict[tuple[str, int], int] = {}
    codes_by_group: dict[tuple[str, int], set[int]] = {}
    keys_by_curve: dict[tuple[str, int], dict[int, int]] = {}
    sigs_by_curve: dict[tuple[str, int], dict[int, int]] = {}
    rows = conn.execute(
        "SELECT source, algo, curve, count(*) AS n_keys, "
        "count(*) FILTER (WHERE signature_count >= 2) AS n_eval, "
        "COALESCE(sum(signature_count), 0) AS n_sigs "
        "FROM bn.keys WHERE source <> '@pooled' "
        "GROUP BY source, algo, curve"
    ).fetchall()
    for source, algo, curve, n_keys, n_eval, n_sigs in rows:
        g = (source, algo)
        keys[g] = keys.get(g, 0) + n_keys
        sigs[g] = sigs.get(g, 0) + n_sigs
        evaluated[g] = evaluated.get(g, 0) + n_eval
        codes_by_group.setdefault(g, set()).add(curve)
        keys_by_curve.setdefault(g, {})[curve] = n_keys
        sigs_by_curve.setdefault(g, {})[curve] = n_sigs
    return {
        g: SourcePopulation(
            keys[g],
            sigs[g],
            evaluated[g],
            frozenset(codes_by_group[g]),
            keys_by_curve=keys_by_curve[g],
            signatures_by_curve=sigs_by_curve[g],
        )
        for g in keys
    }


@dataclass(frozen=True)
class SourceTargeting:
    enabled_pairs: frozenset[tuple[str, str]]
    window_swept: bool


def targeting(conn: psycopg.Connection) -> dict[str, SourceTargeting]:
    pairs: dict[str, set[tuple[str, str]]] = {}
    swept: set[str] = set()
    rows = conn.execute(
        "SELECT source, bias_type, position, enabled, window_mode FROM bn.attack_targeting"
    ).fetchall()
    for source, bias_type, position, enabled, window_mode in rows:
        if not enabled:
            continue
        pairs.setdefault(source, set()).add((bias_type, position))
        if window_mode is not None and window_mode != "none":
            swept.add(source)
    return {
        source: SourceTargeting(frozenset(pairs.get(source, set())), source in swept)
        for source in set(pairs) | swept
    }


@dataclass(frozen=True)
class Row:
    source: str
    algo: int
    curves: tuple[bool, ...]
    window_swept: bool
    keys: int
    signatures: int
    evaluated: int
    counts: dict[str, int]
    attempted: dict[str, bool]


def assemble(
    compromise: dict[tuple[str, int], dict[str, int]],
    pop: dict[tuple[str, int], SourcePopulation],
    targ: dict[str, SourceTargeting],
) -> tuple[list[Row], tuple[int, ...], list[str]]:
    curve_codes = tuple(sorted({c for p in pop.values() for c in p.curve_codes}))
    warnings: list[str] = []
    for g in compromise:
        if g in pop:
            continue
        source, algo = g
        if source == "@pooled":
            warnings.append(
                f"@pooled recoveries (algo {algo}) are excluded from the per-source table "
                "(cross-source scope); their counts are not shown here"
            )
        else:
            warnings.append(
                f"({source!r}, {algo}) has recovered keys but no bn.keys population row"
            )
    order = sorted(pop, key=lambda g: (g[1], -pop[g].signatures, g[0]))
    rows: list[Row] = []
    for source, algo in order:
        p = pop[source, algo]
        counts = compromise.get((source, algo), dict.fromkeys(COMPROMISE_LABELS, 0))
        t = targ.get(source)
        enabled = t.enabled_pairs if t is not None else frozenset()
        rows.append(
            Row(
                source=source,
                algo=algo,
                curves=tuple(code in p.curve_codes for code in curve_codes),
                window_swept=t.window_swept if t is not None else False,
                keys=p.keys,
                signatures=p.signatures,
                evaluated=p.evaluated,
                counts=dict(counts),
                attempted={
                    col.label: (col.bias_type, col.position) in enabled for col in BIAS_COLS
                },
            )
        )
    return rows, curve_codes, warnings


def _total_row(rows: list[Row], curve_codes: tuple[int, ...]) -> Row:
    counts = {label: sum(r.counts[label] for r in rows) for label in COMPROMISE_LABELS}
    attempted = {label: any(r.attempted[label] for r in rows) for label in _BIAS_LABELS}
    return Row(
        source="Total",
        algo=0,
        curves=tuple(False for _ in curve_codes),
        window_swept=False,
        keys=sum(r.keys for r in rows),
        signatures=sum(r.signatures for r in rows),
        evaluated=sum(r.evaluated for r in rows),
        counts=counts,
        attempted=attempted,
    )


_CAPTION_NOTES = r"""    % \caption{...} — write the caption; the facts this table encodes:
    %  * Overview of the ECDSA, Schnorr, and EdDSA keys and signatures collected per source.
    %  * Every key is evaluated (the trivial / degenerate checks apply to every key, single-
    %    signature ones included); "\# Keys >= 2 sig" is the subset the HNP lattice attack is
    %    eligible to run on, hence a smaller number than "\# Keys".
    %  * Stepping Window (checkmark): the key was additionally re-attacked over stepped / tiled
    %    / sliding windows of consecutive signatures, not only its oldest N, to catch time-
    %    bounded faulty-RNG episodes.
    %  * Compromised Keys columns: Reuse = intra-key nonce reuse; Cross-key = cross-key shared
    %    nonce; Single Signature = single-signature break (k = d, k = message hash, k = a
    %    public-key coordinate, or a small brute-forceable nonce); Zero / Common Prefix / Suffix /
    %    Offset = the corresponding zero- or common-value nonce-bias class.
    %  * Prefix and suffix biases are recovered by the standard HNP lattice; the interior offset
    %    cases (ZO, CO) require the extended HNP (EHNP) construction.
    %  * A dash (\nocover) in a bias column marks an attack not attempted for that dataset
    %    (per the targeting policy); 0 means attempted but no key recovered.
    %  * The Total row mixes two aggregations by design: "\# Keys / \# Signatures / \# Keys >= 2
    %    sig" are per-(pubkey,source) sums (a key ingested from two sources counts in each),
    %    whereas every Compromised-Keys total is a DISTINCT-PUBKEY count across all sources (a
    %    key recovered under several sources, or via a cross-source shared nonce, counts once).
    %    The recovered totals are therefore SMALLER than the visible column sum — that is the
    %    deduplication, not an error.
"""

_PREAMBLE = r"""\begin{landscape}
% Two-state marks shared with prior_work.tex (\markfull = present, \markempty = absent). That
% fragment defines them with unguarded \newsavebox, so guard here: define only if neither table
% has already, letting either be \input first (or this one stand alone).
\ifdefined\markfull\else
\newsavebox{\markfullbox}\newsavebox{\markemptybox}
\sbox{\markfullbox}{\tikz[baseline=-0.5ex]{\fill (0,0) circle (0.42ex);}}
\sbox{\markemptybox}{\tikz[baseline=-0.5ex]{\draw[line width=0.4pt] (0,0) circle (0.42ex);}}
\DeclareRobustCommand{\markfull}{\usebox{\markfullbox}}
\DeclareRobustCommand{\markempty}{\usebox{\markemptybox}}
\fi
\providecommand{\ch}[1]{\multicolumn{1}{c}{\rotatebox[origin=l]{90}{#1}}}
\providecommand{\chr}[1]{\multicolumn{1}{r}{\rotatebox[origin=l]{90}{#1}}}
\providecommand{\nocover}{---}
\newcommand{\swmark}{\checkmark}
\begin{table*}
"""


def _mark(present: bool) -> str:  # noqa: FBT001
    return r"\markfull" if present else r"\markempty"


def _window_cell(swept: bool) -> str:  # noqa: FBT001
    return r"\swmark" if swept else ""


def _agg_macro(source: str, algo: int, kind: str) -> str:
    return rf"\{source_ident(source)}{kind}{_ALGO_SUFFIX[algo]}"


def _assign_notes(rows: list[Row]) -> tuple[dict[tuple[str, str], int], list[str], list[str]]:
    numbered: dict[tuple[str, str], int] = {}
    texts: list[str] = []
    used: set[tuple[str, str]] = set()
    for row in rows:
        for label in COMPROMISE_LABELS:
            key = (row.source, label)
            if key in NOTES and key not in numbered and _cell_is_number(row, label):
                numbered[key] = len(texts) + 1
                texts.append(NOTES[key])
                used.add(key)
    warnings = [
        f"note for {key} not attached (source absent or cell is a dash)"
        for key in NOTES
        if key not in used
    ]
    return numbered, texts, warnings


def _cell_is_number(row: Row, label: str) -> bool:
    return not (label in _BIAS_LABELS and not row.attempted[label] and row.counts[label] == 0)


def _compromise_cell(
    row: Row, col: TrivialCol | BiasCol, macro: str, notes: dict[tuple[str, str], int]
) -> str:
    if not _cell_is_number(row, col.label):
        return r"\nocover"
    n = notes.get((row.source, col.label))
    return rf"\{macro}" + (rf"\tnote{{{n}}}" if n is not None else "")


def _render_row(row: Row, multi_algo: bool, notes: dict[tuple[str, str], int]) -> str:  # noqa: FBT001
    mid = matrix_ident(row.source, algo=row.algo, multi_algo_source=multi_algo)
    cells = [row.source, _window_cell(row.window_swept)]
    cells.extend(_mark(present) for present in row.curves)
    cells.extend([
        _agg_macro(row.source, row.algo, "totalkeys"),
        _agg_macro(row.source, row.algo, "totalsigs"),
        _agg_macro(row.source, row.algo, "totaltwosigkeys"),
    ])
    cells.extend(
        _compromise_cell(row, col, f"{mid}brokenkeys{col.attack_key}", notes)
        for col in COMPROMISE_COLS
    )
    return "    " + " & ".join(cells) + r" \\"


def _render_total(row: Row, ncurve: int, notes: dict[tuple[str, str], int]) -> str:
    cells = ["Total", *["~"] * (ncurve + 1)]
    cells.extend([r"\totalkeys", r"\totalsigs", r"\totaltwosigkeys"])
    cells.extend(_compromise_cell(row, col, col.total_macro, notes) for col in COMPROMISE_COLS)
    return "    " + " & ".join(cells) + r" \\"


def _header_rows(curve_codes: tuple[int, ...]) -> str:
    ncurve = len(curve_codes)
    ncomp = len(COMPROMISE_LABELS)
    curve_heads = " & ".join(_curve_head(code) for code in curve_codes)
    window_head = r"\ch{Stepping Window}"
    first_comp = ncurve + 6
    lead_blanks = " & ".join([""] * (first_comp - 1))
    row1 = (
        rf"    {lead_blanks} & \multicolumn{{{ncomp}}}{{c}}{{Compromised Keys}} \\ "
        rf"\cmidrule(lr){{{first_comp}-{first_comp + ncomp - 1}}}"
    )
    comp_heads = " & ".join(rf"\chr{{{COMPROMISE_HEADS[label]}}}" for label in COMPROMISE_LABELS)
    row2 = (
        rf"    Dataset & {window_head} & {curve_heads} & \# Keys & \# Signatures & "
        rf"\makecell[r]{{\# Keys\\$\geq 2$ sig}} & {comp_heads} \\"
    )
    return row1 + "\n" + row2 + "\n    \\midrule\n"


def _tabular_open(ncurve: int) -> str:
    spec = "l " + "c " * (ncurve + 1) + "r " * (3 + len(COMPROMISE_LABELS))
    return (
        "    \\label{tab:signature_sources}\n    \\scriptsize\n    \\centering\n"
        "    \\begin{threeparttable}\n"
        "    \\setlength{\\tabcolsep}{3pt}\n"
        f"    \\begin{{tabular}}{{{spec.strip()}}}\n    \\toprule\n"
    )


def _footer(note_texts: list[str]) -> str:
    close = "    \\bottomrule\n    \\end{tabular}\n"
    if note_texts:
        items = "\n".join(rf"        \item[{i}] {text}" for i, text in enumerate(note_texts, 1))
        close += "    \\begin{tablenotes}\\footnotesize\n" + items + "\n    \\end{tablenotes}\n"
    close += "    \\end{threeparttable}\n\\end{table*}\n\\end{landscape}\n"
    return close


def _algo_group_header(algo: int, ncol: int) -> str:
    return "    \\multicolumn{" + str(ncol) + "}{l}{\\emph{" + ALGO_BY_CODE[algo] + "}} \\\\"


def render_latex(rows: list[Row], curve_codes: tuple[int, ...]) -> tuple[str, list[str]]:
    notes, note_texts, warnings = _assign_notes(rows)
    ncol = 1 + 1 + len(curve_codes) + 3 + len(COMPROMISE_LABELS)
    algos_by_source: dict[str, set[int]] = {}
    for row in rows:
        algos_by_source.setdefault(row.source, set()).add(row.algo)
    multi_algo_sources = {s for s, algos in algos_by_source.items() if len(algos) > 1}
    body_parts: list[str] = []
    current_algo: int | None = None
    for row in rows:
        if row.algo != current_algo:
            if current_algo is not None:
                body_parts.append("    \\midrule")
            body_parts.append(_algo_group_header(row.algo, ncol))
            current_algo = row.algo
        body_parts.append(_render_row(row, row.source in multi_algo_sources, notes))
    body = "\n".join(body_parts)
    total = _render_total(_total_row(rows, curve_codes), len(curve_codes), notes)
    latex = (
        _PREAMBLE
        + _CAPTION_NOTES
        + _tabular_open(len(curve_codes))
        + _header_rows(curve_codes)
        + body
        + "\n    \\midrule\n"
        + total
        + "\n"
        + _footer(note_texts)
    )
    return latex, warnings


def build(
    sqlite_conn: sqlite3.Connection,
    pg_conn: psycopg.Connection,
    *,
    pop: dict[tuple[str, int], SourcePopulation] | None = None,
) -> tuple[str, list[str]]:
    rows, curve_codes, warnings = assemble(
        compromise_counts(sqlite_conn),
        population(pg_conn) if pop is None else pop,
        targeting(pg_conn),
    )
    latex, note_warnings = render_latex(rows, curve_codes)
    return latex, warnings + note_warnings
