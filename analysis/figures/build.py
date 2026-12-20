from __future__ import annotations

import pathlib
import sqlite3

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

_FIG_STEM = "keys-by-bias-over-blockheight"


def keys_by_source_bias_height(conn: sqlite3.Connection) -> dict[str, dict[str, list[int]]]:
    rows = conn.execute(
        "SELECT ks.source AS source, ks.first_seen_height AS height, f.bias_class AS bias_class "
        "FROM key_scope ks JOIN finding f ON f.scope_id = ks.scope_id "
        "WHERE ks.first_seen_height IS NOT NULL "
        "ORDER BY ks.source, ks.first_seen_height"
    ).fetchall()
    out: dict[str, dict[str, list[int]]] = {}
    for row in rows:
        out.setdefault(row["source"], {}).setdefault(row["bias_class"], []).append(row["height"])
    return out


def render_keys_over_blockheight(
    data: dict[str, dict[str, list[int]]],
    out_dir: pathlib.Path,
    *,
    formats: tuple[str, ...] = ("png", "pdf"),
    bins: int = 50,
) -> list[pathlib.Path]:
    sources = sorted(data)
    if not sources:
        return []
    fig, axes = plt.subplots(
        len(sources), 1, figsize=(11, 3.2 * len(sources)), squeeze=False, constrained_layout=True
    )
    for ax, source in zip(axes[:, 0], sources, strict=True):
        by_class = data[source]
        classes = sorted(by_class)
        series = [by_class[c] for c in classes]
        ax.hist(series, bins=bins, stacked=True, label=classes)
        ax.set_title(f"{source}: recovered keys by block/slot height, by bias class")
        ax.set_xlabel("block / slot height (chain-native position)")
        ax.set_ylabel("recovered keys")
        ax.legend(fontsize="small", ncol=2, title="bias class")
    fig.suptitle("Recovered keys over time (block/slot height), by bias class", fontweight="bold")

    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[pathlib.Path] = []
    for fmt in formats:
        path = out_dir / f"{_FIG_STEM}.{fmt}"
        fig.savefig(path, dpi=150)
        written.append(path)
    plt.close(fig)
    return written
