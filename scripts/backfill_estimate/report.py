from __future__ import annotations

from typing import TextIO

from .controller import ControllerReport
from .model import MEASURED_ON_PARALLEL, Estimate

_LATEX_SPECIAL = {
    "\\": r"\textbackslash{}",
    "&": r"\&",
    "%": r"\%",
    "$": r"\$",
    "#": r"\#",
    "_": r"\_",
    "{": r"\{",
    "}": r"\}",
    "~": r"\textasciitilde{}",
    "^": r"\textasciicircum{}",
}


def tex_escape(s: str) -> str:
    return "".join(_LATEX_SPECIAL.get(ch, ch) for ch in s)


def _num(x: float, decimals: int = 0) -> str:
    return f"{x:,.{decimals}f}".replace(",", "{,}")


CAVEAT_CONTENTION = (
    "CAVEAT (contention): this is the INTRINSIC, uncontended floor (idle box, "
    "min-of-reps). Real fleet wall-time — and therefore billed core-hours — is "
    "higher by a deployment-specific contention factor (~2x observed; chiefly "
    "memory-bandwidth contention across the ~200 single-threaded workers per box). "
    "It is NOT baked in (density-specific)."
)


def caveat_contention_parallel(jobs: int | None) -> str:
    return (
        f"CAVEAT (contended measurement): t_full was measured at jobs={jobs} concurrency, "
        "so memory-bandwidth contention is already folded in — this is NOT the intrinsic "
        "floor. It is a lower bound on the real contended time (min-of-reps still picks the "
        "least-contended rep); fleet wall-time at a different per-box density will differ."
    )


CAVEAT_POOLED = (
    "CAVEAT (scope): per-source only. Pooled cross-source scope is NOT modelled — "
    "if this file's pubkeys overlap already-ingested sources (e.g. Bitcoin forks "
    "share pre-fork history), each overlapping pubkey fires a SECOND pooled band "
    "not counted here, so the true cost is higher."
)


def window_mode_label(window_mode: str, stride: int) -> str:
    if window_mode == "none":
        return "none (oldest-N single window)"
    if window_mode == "step":
        return f"step (every {stride}th window)"
    if window_mode == "tile":
        return "tile (disjoint 0,N,2N,... windows)"
    if window_mode == "slide":
        return "slide (every window; complete coverage)"
    return window_mode


def caveat_windowing(window_mode: str, stride: int) -> str:
    return (
        f"CAVEAT (windowing): window mode {window_mode_label(window_mode, stride)} multiplies "
        "each cell's per-ATTEMPT cost by its window count (fully counted in the headline). "
        "Per-job overhead and the controller relay-stage job count are still charged once per "
        "firing pubkey (the none shape); the real path chunks a cell's windows into several "
        "jobs, so those two are LOWER bounds — a sub-2% term next to the per-attempt total."
    )


def render(
    estimate: Estimate,
    controller: ControllerReport | None,
    histogram: dict,
    curve: str,
    source_normalized: bool,
    workers: int,
    stream: TextIO,
    *,
    measured_on: str,
    jobs: int | None,
    window_mode: str = "none",
    stride: int = 0,
) -> None:
    w = stream.write
    ch = estimate.fleet_core_hours
    contended = measured_on == MEASURED_ON_PARALLEL
    w("=== Backfill core-hour estimate ===\n")
    w(f"file:              {histogram.get('file', '?')}\n")
    w(f"curve / algo:      {curve} / {histogram.get('algo', '?')}\n")
    w(f"source normalized: {source_normalized}\n")
    w(f"window mode:       {window_mode_label(window_mode, stride)}\n")
    w("count:             distinct (r,msg_hash)\n")
    w(f"pubkeys:           {histogram.get('pubkeys', 0):,}\n")
    w(f"signatures:        {histogram.get('signatures', 0):,}\n")
    w(f"firing pubkeys:    {estimate.firing_pubkeys:,}\n")
    w(f"total attempts:    {estimate.total_attempts:,}\n")
    w("\n")
    label = f"contended @ jobs={jobs}" if contended else "intrinsic floor"
    w(f"FLEET CORE-HOURS ({label}):  {ch:,.0f} core-h  ({ch / 24:,.0f} core-days)\n")
    if workers > 0:
        wall = ch / workers
        w(f"  wall-clock @ {workers} workers:       {wall:,.1f} h  ({wall / 24:,.2f} d)\n")
    w("\n")

    w("by bias class:\n")
    w(f"  {'class':16s} {'core-h':>14s} {'%':>7s} {'attempts':>16s}\n")
    for cls in sorted(estimate.per_class, key=lambda k: -estimate.per_class[k].core_hours):
        s = estimate.per_class[cls]
        pct = 100.0 * s.core_hours / ch if ch > 0 else 0.0
        w(f"  {cls:16s} {s.core_hours:>14,.1f} {pct:>6.1f}% {s.attempts:>16,}\n")
    w("\n")

    w("heaviest signature-count buckets (per-pubkey band cost x pubkeys):\n")
    w(f"  {'N':>8s} {'pubkeys':>16s} {'attempts/pk':>14s} {'core-h':>14s}\n")
    rows = [
        (n, d["pubkeys"], d["attempts_per_pubkey"], d["pubkeys"] * d["per_pubkey_seconds"] / 3600.0)
        for n, d in estimate.per_count.items()
    ]
    for n, pk, apk, bucket_ch in sorted(rows, key=lambda r: -r[3])[:10]:
        w(f"  {n:>8} {pk:>16,} {apk:>14,} {bucket_ch:>14,.1f}\n")
    w("\n")

    if controller is None:
        w(
            "controller plane: not checked "
            "(give --ingest-rate/--relay-rate/--result-rate to run it)\n"
        )
    else:
        w("controller plane (measured-throughput bottleneck check; NOT in core-hours):\n")
        for st in controller.stages:
            marker = "  <== BINDING" if st is controller.binding else ""
            w(
                f"  {st.stage:16s} {st.items:>16,} items @ {st.rate_per_sec:>12,.0f}/s "
                f"-> {st.wall_hours:>10,.1f} h{marker}\n"
            )
        w(
            f"  binding constraint: {controller.binding.stage} "
            f"({controller.binding.wall_hours:,.1f} h to drain)\n"
        )
    w("\n")

    w((caveat_contention_parallel(jobs) if contended else CAVEAT_CONTENTION) + "\n")
    w(CAVEAT_POOLED + "\n")
    if window_mode != "none":
        w(caveat_windowing(window_mode, stride) + "\n")


def render_latex(
    estimate: Estimate,
    controller: ControllerReport | None,
    histogram: dict,
    curve: str,
    source_normalized: bool,
    workers: int,
    stream: TextIO,
    *,
    measured_on: str,
    jobs: int | None,
    window_mode: str = "none",
    stride: int = 0,
) -> None:
    w = stream.write
    ch = estimate.fleet_core_hours
    contended = measured_on == MEASURED_ON_PARALLEL
    basis = f"contended @ jobs={jobs}" if contended else "intrinsic floor"

    def comment(text: str) -> None:
        for line in text.splitlines() or [""]:
            w(f"% {line}\n")

    w("% Backfill core-hour estimate -- summary\n")
    w("\\begin{tabular}{lr}\n\\toprule\nquantity & value \\\\\n\\midrule\n")
    summary = [
        ("file", tex_escape(str(histogram.get("file", "?")))),
        ("curve / algo", tex_escape(f"{curve} / {histogram.get('algo', '?')}")),
        ("source normalized", tex_escape(str(source_normalized))),
        ("window mode", tex_escape(window_mode_label(window_mode, stride))),
        ("count", tex_escape("distinct (r,msg_hash)")),
        ("pubkeys", _num(histogram.get("pubkeys", 0))),
        ("signatures", _num(histogram.get("signatures", 0))),
        ("firing pubkeys", _num(estimate.firing_pubkeys)),
        ("total attempts", _num(estimate.total_attempts)),
        (
            f"fleet core-hours ({tex_escape(basis)})",
            f"{_num(ch)} ({_num(ch / 24)} core-days)",
        ),
    ]
    if workers > 0:
        wall = ch / workers
        summary.append((
            f"wall-clock @ {workers} workers",
            f"{_num(wall, 1)} h ({_num(wall / 24, 2)} d)",
        ))
    for label, val in summary:
        w(f"{label} & {val} \\\\\n")
    w("\\bottomrule\n\\end{tabular}\n\n")

    w("% by bias class\n")
    w("\\begin{tabular}{lrrr}\n\\toprule\nclass & core-h & \\% & attempts \\\\\n\\midrule\n")
    for cls in sorted(estimate.per_class, key=lambda k: -estimate.per_class[k].core_hours):
        s = estimate.per_class[cls]
        pct = 100.0 * s.core_hours / ch if ch > 0 else 0.0
        w(
            f"{tex_escape(cls)} & {_num(s.core_hours, 1)} & {_num(pct, 1)} & "
            f"{_num(s.attempts)} \\\\\n"
        )
    w("\\bottomrule\n\\end{tabular}\n\n")

    w("% heaviest signature-count buckets (per-pubkey band cost x pubkeys)\n")
    w("\\begin{tabular}{rrrr}\n\\toprule\n")
    w("$N$ & pubkeys & attempts/pk & core-h \\\\\n\\midrule\n")
    rows = [
        (n, d["pubkeys"], d["attempts_per_pubkey"], d["pubkeys"] * d["per_pubkey_seconds"] / 3600.0)
        for n, d in estimate.per_count.items()
    ]
    for n, pk, apk, bucket_ch in sorted(rows, key=lambda r: -r[3])[:10]:
        w(f"{_num(n)} & {_num(pk)} & {_num(apk)} & {_num(bucket_ch, 1)} \\\\\n")
    w("\\bottomrule\n\\end{tabular}\n\n")

    if controller is None:
        w("% controller plane: not checked (give --ingest-rate/--relay-rate/--result-rate)\n\n")
    else:
        w("% controller plane (measured-throughput bottleneck check; NOT in core-hours)\n")
        w("\\begin{tabular}{lrrrl}\n\\toprule\n")
        w("stage & items & rate (/s) & wall-h & binding \\\\\n\\midrule\n")
        for st in controller.stages:
            marker = "$\\leftarrow$" if st is controller.binding else ""
            w(
                f"{tex_escape(st.stage)} & {_num(st.items)} & {_num(st.rate_per_sec)} & "
                f"{_num(st.wall_hours, 1)} & {marker} \\\\\n"
            )
        w("\\bottomrule\n\\end{tabular}\n\n")

    comment(caveat_contention_parallel(jobs) if contended else CAVEAT_CONTENTION)
    comment(CAVEAT_POOLED)
    if window_mode != "none":
        comment(caveat_windowing(window_mode, stride))
