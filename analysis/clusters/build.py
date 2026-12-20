from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from analysis.seed import replay

_MIN_FINGERPRINT_KEYS = 5

_LATTICE_BIAS_CLASSES = (
    "zero-prefix",
    "zero-suffix",
    "common-prefix",
    "common-suffix",
    "common-offset",
)


def _num(value: int) -> str:
    return f"{value:,}"


@dataclass(frozen=True)
class Fingerprint:
    source: str
    bias_class: str
    position: str
    bias_size: int
    keys: int
    height_min: int | None
    height_max: int | None


def fingerprints(conn: sqlite3.Connection) -> list[Fingerprint]:
    rows = conn.execute(
        "SELECT ks.source AS source, f.bias_class AS bias_class, f.position AS position, "  # noqa: S608
        "f.bias_size AS bias_size, COUNT(*) AS keys, "
        "MIN(ks.first_seen_height) AS hmin, MAX(ks.first_seen_height) AS hmax "
        "FROM finding f JOIN key_scope ks ON ks.scope_id = f.scope_id "
        f"WHERE f.class = {replay.CLASS_HNP} "
        "GROUP BY ks.source, f.bias_class, f.position, f.bias_size "
        "ORDER BY keys DESC, ks.source, f.bias_size"
    ).fetchall()
    return [
        Fingerprint(
            source=r["source"],
            bias_class=r["bias_class"],
            position=r["position"],
            bias_size=r["bias_size"],
            keys=r["keys"],
            height_min=r["hmin"],
            height_max=r["hmax"],
        )
        for r in rows
    ]


def fingerprints_latex(conn: sqlite3.Connection) -> str:
    fps = fingerprints(conn)
    head = [fp for fp in fps if fp.keys >= _MIN_FINGERPRINT_KEYS]
    tail = [fp for fp in fps if fp.keys < _MIN_FINGERPRINT_KEYS]
    tail_by_source: dict[str, tuple[int, int]] = {}
    for fp in tail:
        shapes, keys = tail_by_source.get(fp.source, (0, 0))
        tail_by_source[fp.source] = (shapes + 1, keys + fp.keys)

    lines = [
        r"\begin{table}",
        r"    \caption{\todo{caption}}",
        r"    \label{tab:bias_fingerprints}",
        r"    \small\centering",
        r"    \begin{tabular}{l l l r r r}",
        r"    \toprule",
        r"    Source & Bias class & Position & Size (bits) & Keys & Height range \\",
        r"    \midrule",
    ]
    for fp in head:
        span = (
            f"{_num(fp.height_min)}--{_num(fp.height_max)}"
            if fp.height_min is not None
            else r"\textemdash"
        )
        lines.append(
            f"    {fp.source} & {fp.bias_class} & {fp.position} & {fp.bias_size} & "
            f"{_num(fp.keys)} & {span} \\\\"
        )
    for source in sorted(tail_by_source):
        shapes, keys = tail_by_source[source]
        lines.append(
            f"    {source} & \\multicolumn{{2}}{{l}}{{other shapes ({shapes})}} & "
            f"& {_num(keys)} & \\textemdash \\\\"
        )
    lines += [r"    \bottomrule", r"    \end{tabular}", r"\end{table}", ""]
    return "\n".join(lines)


@dataclass(frozen=True)
class ReuseSource:
    source: str
    keys: int
    clusters: int
    biggest: int
    pairs: int
    small: int
    medium: int
    large: int


def reuse_clusters(conn: sqlite3.Connection) -> list[ReuseSource]:
    rows = conn.execute(
        "WITH cl AS ("  # noqa: S608
        "  SELECT ks.source AS source, f.shared_pattern AS pattern, COUNT(*) AS sz "
        "  FROM finding f JOIN key_scope ks ON ks.scope_id = f.scope_id "
        f"  WHERE f.class = {replay.CLASS_CROSS_KEY_REUSE} "
        "  GROUP BY ks.source, f.shared_pattern) "
        "SELECT source, COUNT(*) AS clusters, SUM(sz) AS keys, MAX(sz) AS biggest, "
        "  SUM(CASE WHEN sz = 2 THEN 1 ELSE 0 END) AS pairs, "
        "  SUM(CASE WHEN sz BETWEEN 3 AND 10 THEN 1 ELSE 0 END) AS small, "
        "  SUM(CASE WHEN sz BETWEEN 11 AND 100 THEN 1 ELSE 0 END) AS medium, "
        "  SUM(CASE WHEN sz > 100 THEN 1 ELSE 0 END) AS large "
        "FROM cl GROUP BY source ORDER BY keys DESC"
    ).fetchall()
    return [
        ReuseSource(
            source=r["source"],
            keys=r["keys"],
            clusters=r["clusters"],
            biggest=r["biggest"],
            pairs=r["pairs"],
            small=r["small"],
            medium=r["medium"],
            large=r["large"],
        )
        for r in rows
    ]


def reuse_clusters_latex(conn: sqlite3.Connection) -> str:
    srcs = reuse_clusters(conn)
    lines = [
        r"\begin{table}",
        r"    \caption{\todo{caption}}",
        r"    \label{tab:reuse_clusters}",
        r"    \small\centering",
        r"    \begin{tabular}{l r r r r r r r}",
        r"    \toprule",
        r"    \multirow{2}{*}{Source} & \multirow{2}{*}{Keys} & \multirow{2}{*}{Clusters} & "
        r"\multirow{2}{*}{Largest} & \multicolumn{4}{c}{Clusters by size} \\",
        r"    \cmidrule(l){5-8}",
        r"    & & & & 2 & 3--10 & 11--100 & $>100$ \\",
        r"    \midrule",
    ]
    for s in srcs:
        lines.append(
            f"    {s.source} & {_num(s.keys)} & {_num(s.clusters)} & {_num(s.biggest)} & "
            f"{_num(s.pairs)} & {_num(s.small)} & {_num(s.medium)} & {_num(s.large)} \\\\"
        )
    lines += [r"    \bottomrule", r"    \end{tabular}", r"\end{table}", ""]
    return "\n".join(lines)


@dataclass(frozen=True)
class Episode:
    source: str
    bias_class: str
    keys: int
    h_min: int
    h_p5: int
    h_med: int
    h_p95: int
    h_max: int


def _percentile(sorted_vals: list[int], p: float) -> int:
    idx = min(len(sorted_vals) - 1, int(p * len(sorted_vals)))
    return sorted_vals[idx]


def episodes(conn: sqlite3.Connection) -> list[Episode]:
    rows = conn.execute(
        "SELECT ks.source AS source, f.bias_class AS bias_class, "
        "ks.first_seen_height AS height "
        "FROM finding f JOIN key_scope ks ON ks.scope_id = f.scope_id "
        "WHERE ks.first_seen_height IS NOT NULL "
        "GROUP BY ks.scope_id, f.bias_class"
    ).fetchall()

    by_cohort: dict[tuple[str, str], list[int]] = {}
    for r in rows:
        by_cohort.setdefault((r["source"], r["bias_class"]), []).append(r["height"])

    out: list[Episode] = []
    for (source, bias_class), heights in by_cohort.items():
        heights.sort()
        out.append(
            Episode(
                source=source,
                bias_class=bias_class,
                keys=len(heights),
                h_min=heights[0],
                h_p5=_percentile(heights, 0.05),
                h_med=_percentile(heights, 0.5),
                h_p95=_percentile(heights, 0.95),
                h_max=heights[-1],
            )
        )
    out.sort(key=lambda e: (e.source, -e.keys))
    return out


def episodes_latex(conn: sqlite3.Connection) -> str:
    eps = episodes(conn)
    lines = [
        r"\begin{table}",
        r"    \caption{\todo{caption}}",
        r"    \label{tab:temporal_episodes}",
        r"    \small\centering",
        r"    \begin{tabular}{l l r r r r r r}",
        r"    \toprule",
        r"    Source & Bias class & Keys & Min & $p_{5}$ & Median & $p_{95}$ & Max \\",
        r"    \midrule",
    ]
    current: str | None = None
    for e in eps:
        if e.source != current:
            if current is not None:
                lines.append(r"    \midrule")
            current = e.source
        lines.append(
            f"    {e.source} & {e.bias_class} & {_num(e.keys)} & {_num(e.h_min)} & "
            f"{_num(e.h_p5)} & {_num(e.h_med)} & {_num(e.h_p95)} & {_num(e.h_max)} \\\\"
        )
    lines += [r"    \bottomrule", r"    \end{tabular}", r"\end{table}", ""]
    return "\n".join(lines)
