from __future__ import annotations

import collections
import pathlib
from collections import Counter
from datetime import date, datetime
from typing import Literal

import matplotlib

matplotlib.use("Agg")
import matplotlib.dates as mdates  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402

_ALGO_NAME = {1: "ECDSA", 2: "Schnorr", 3: "EdDSA"}

_MARKER_SIZE_MIN = 10
_MARKER_SIZE_MAX = 400

_Y_BAND = 0.8

FIG_WIDTH = 12.0
FIG_ROW_HEIGHT = 0.5
FIG_MIN_HEIGHT = 6.0
FIG_HEIGHT_PAD = 0.2

YTICK_FONTSIZE = 14
XLABEL_FONTSIZE = 16
XTICK_FONTSIZE = 16

FIG_DPI = 600

OTHER_CAT = ("other", "")


def category_label(bias_class: str, size: int, n_keys: int) -> str:
    pretty = bias_class.replace("-", " ").title()
    return f"{pretty}\n{size} bits\n{n_keys} key{'s' * (n_keys != 1)}"


def _interpolate_size(count: int, lo: int, hi: int) -> float:
    if hi == lo:
        return (_MARKER_SIZE_MIN + _MARKER_SIZE_MAX) / 2
    t = (count - lo) / (hi - lo)
    return _MARKER_SIZE_MIN + t * (_MARKER_SIZE_MAX - _MARKER_SIZE_MIN)


def group(cls, min, max):
    return {(cls, x): (cls, f"{min}-{max}") for x in range(min, max + 1)}


CAT_BUCKETS = {
    "eth-mainnet": {
        **group("zero-prefix", 140, 142),
        **group("common-prefix", 140, 148),
    },
    "bitcoin": {
        **group("zero-prefix", 140, 142),
        **group("zero-prefix", 192, 196),
        **group("zero-prefix", 199, 204),
        **group("common-prefix", 140, 148),
        **group("common-prefix", 192, 194),
        **group("common-suffix", 204, 208),
        **group("common-suffix", 204, 208),
    },
}


def render_figure(
    rows: list[dict],
    out_stem: str,
    *,
    title: str,
    xlabel: str,
    height_bin: int,
    source: str,
    axis: Literal["height", "time"] = "height",
    time_bin_days: int = 7,
) -> list[str]:
    if axis == "time":

        def xbin(nrec: dict) -> datetime | None:
            t = nrec.get("time")
            if t is None:
                return None
            return datetime.combine(
                date.fromordinal((t.toordinal() // time_bin_days) * time_bin_days),
                datetime.min.time(),
            )

        _first_seen_sentinel = datetime.min
    else:

        def xbin(nrec: dict) -> int | None:
            return None if nrec["blk"] is None else (nrec["blk"] // height_bin) * height_bin

        _first_seen_sentinel = 0

    def first_seen(r: dict):
        return min(
            (xb for n in r["nonces"] if (xb := xbin(n)) is not None),
            default=_first_seen_sentinel,
        )

    def get_cat(bias_class, size) -> tuple[str, str]:
        cat_buckets = CAT_BUCKETS.get(source, {})
        return cat_buckets.get((bias_class, size), (bias_class, size))

    cat_counts = Counter(get_cat(r["bias_class"], r["size"]) for r in rows)

    def final_cat(r: dict) -> tuple:
        c = get_cat(r["bias_class"], r["size"])
        return c if cat_counts[c] > 2 else OTHER_CAT

    categories = sorted(
        {final_cat(r) for r in rows},
        key=lambda c: (
            0 if c == OTHER_CAT else 1,
            0 if "duplicate" in c[0] else 1,
            c[0],
            -int(str(c[1]).split("-")[0]) if c != OTHER_CAT else 0,
        ),
    )

    y_of_cat = {c: i for i, c in enumerate(categories)}

    members: dict[tuple, list[dict]] = collections.defaultdict(list)
    for r in rows:
        members[final_cat(r)].append(r)
    key_rank: dict[int, int] = {}
    for group in members.values():
        for rank, r in enumerate(sorted(group, key=first_seen)):
            key_rank[id(r)] = rank

    def y_of(r: dict) -> float:
        cat = final_cat(r)
        total = len(members[cat])
        base = y_of_cat[cat]
        if total <= 1:
            return float(base)
        return base + (key_rank[id(r)] / (total - 1) - 0.5) * _Y_BAND

    n = len(categories)

    bias_classes = sorted({r["bias_class"] for r in rows})
    m = len(bias_classes)
    if m <= 10:
        color_of_class = {c: plt.cm.tab10(i) for i, c in enumerate(bias_classes)}
    elif m <= 20:
        color_of_class = {c: plt.cm.tab20(i) for i, c in enumerate(bias_classes)}
    else:
        color_of_class = {c: plt.cm.hsv(i / max(1, m - 1)) for i, c in enumerate(bias_classes)}

    biased_pts: list[tuple[int, float, int, tuple, str]] = []
    unbiased_pts: list[tuple[int, float, int, tuple, str]] = []
    for r in rows:
        cat = final_cat(r)
        bcls = r["bias_class"]
        y = y_of(r)
        biased: collections.Counter = collections.Counter()
        unbiased: collections.Counter = collections.Counter()
        for nrec in r["nonces"]:
            xb = xbin(nrec)
            if xb is None:
                continue
            (biased if nrec["biased"] else unbiased)[xb] += 1
        biased_pts.extend((xb, y, c, cat, bcls) for xb, c in biased.items())
        unbiased_pts.extend((xb, y, c, cat, bcls) for xb, c in unbiased.items())

    def size_bounds(pts: list[tuple[int, float, int, tuple, str]]) -> dict[tuple, tuple[int, int]]:
        by_cat: dict[tuple, list[int]] = collections.defaultdict(list)
        for _, _, count, cat, _ in pts:
            by_cat[cat].append(count)
        return {cat: (min(cs), max(cs)) for cat, cs in by_cat.items()}

    biased_bounds = size_bounds(biased_pts)
    unbiased_bounds = size_bounds(unbiased_pts)

    fig, ax = plt.subplots(
        figsize=(FIG_WIDTH, max(FIG_MIN_HEIGHT, FIG_HEIGHT_PAD + n * FIG_ROW_HEIGHT))
    )

    if unbiased_pts:
        ax.scatter(
            [x for x, _, _, _, _ in unbiased_pts],
            [y for _, y, _, _, _ in unbiased_pts],
            s=[_interpolate_size(c, *unbiased_bounds[cat]) for _, _, c, cat, _ in unbiased_pts],
            marker="x",
            c="#999999",
            linewidths=0.8,
            alpha=0.5,
        )
    if biased_pts:
        ax.scatter(
            [x for x, _, _, _, _ in biased_pts],
            [y for _, y, _, _, _ in biased_pts],
            s=[_interpolate_size(c, *biased_bounds[cat]) for _, _, c, cat, _ in biased_pts],
            marker="o",
            facecolors="none",
            edgecolors=[color_of_class[bcls] for _, _, _, _, bcls in biased_pts],
            linewidths=0.5,
            alpha=0.7,
        )

    def ytick_label(cat: tuple) -> str:
        if cat == OTHER_CAT:
            n_keys = len(members[cat])
            return f"Other\n{n_keys} key{'s' * (n_keys != 1)}"
        bc, sz = cat
        return category_label(bc, sz, len(members[cat]))

    ax.set_yticks(range(n))
    ax.set_yticklabels([ytick_label(c) for c in categories], fontsize=YTICK_FONTSIZE)
    ax.set_ylim(-0.5, n - 0.5)
    ax.set_xlabel(xlabel, fontsize=XLABEL_FONTSIZE)
    ax.tick_params(axis="x", labelsize=XTICK_FONTSIZE)
    if axis == "time":
        ax.xaxis.set_major_locator(mdates.YearLocator())
        ax.xaxis.set_major_formatter(mdates.DateFormatter("%Y"))
        for label in ax.get_xticklabels():
            label.set_horizontalalignment("center")
    ax.grid(axis="x", alpha=0.3, linestyle="--")
    ax.axhline(-0.5, color="gray", linewidth=0.5)
    for i in range(n):
        ax.axhline(i + 0.5, color="gray", linewidth=0.5, alpha=0.3)

    fig.tight_layout()

    written = []
    for fmt in ("png", "pdf"):
        path = pathlib.Path(f"{out_stem}.{fmt}")
        fig.savefig(path, dpi=FIG_DPI)
        written.append(str(path))
    plt.close(fig)
    return written


def render_chain(
    records: list[dict],
    *,
    chain_display: str,
    height_bin: int,
    out_stem: str,
    source: str,
    axis: Literal["height", "time"] = "height",
    time_bin_days: int = 7,
) -> list[str]:
    written = []
    by_algo = {a: [r for r in records if r["algo"] == a] for a in (1, 2, 3)}
    for algo, rows in by_algo.items():
        if not rows:
            continue
        if axis == "time":
            title = (
                f"{chain_display} {_ALGO_NAME[algo]}: nonce-bias-recovered keys over time\n"
                "marker area ∝ biased sigs/bin; grey × = unbiased sig"
            )
            xlabel = "Signature Year"
        else:
            title = (
                f"{chain_display} {_ALGO_NAME[algo]}: nonce-bias-recovered keys over block height\n"
                "marker area ∝ biased sigs/bin; grey × = unbiased sig"
            )
            xlabel = f"block/slot height (~{height_bin:,}-block bins)"
        written += render_figure(
            rows,
            f"{out_stem}-{_ALGO_NAME[algo].lower()}",
            title=title,
            xlabel=xlabel,
            height_bin=height_bin,
            source=source,
            axis=axis,
            time_bin_days=time_bin_days,
        )
    return written
