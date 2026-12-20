from __future__ import annotations

from datetime import UTC, datetime

from analysis.fingerprint.cross_source import Combo, CrossSourceFacts
from analysis.fingerprint.provenance import ProvenanceFacts
from analysis.fingerprint.report import ALGO_NAME, SOURCE_DISPLAY
from analysis.fingerprint.rollup import GroupFacts

_MAX_COMBOS = 15


def _display(source: str) -> str:
    return SOURCE_DISPLAY.get(source, source)


def _height(lo: int | None, hi: int | None) -> str:
    return f"{lo:,}–{hi:,}" if lo is not None and hi is not None else "—"


def _daterange(lo: int | None, hi: int | None) -> str | None:
    if lo is None or hi is None:
        return None
    lo_d = datetime.fromtimestamp(lo, tz=UTC).date().isoformat()
    hi_d = datetime.fromtimestamp(hi, tz=UTC).date().isoformat()
    return f"{lo_d}–{hi_d}"


def _fact_lines(f: GroupFacts) -> list[str]:
    sizes = ", ".join(str(s) for s in f.sizes)
    lines = [
        f"keys: {f.key_count:,} | biased sigs: {f.biased_sigs:,} | "
        f"unbiased sigs: {f.unbiased_sigs:,}",
        f"bias sizes (bits): {sizes}",
        f"block-height range: {_height(f.height_min, f.height_max)}",
        *([f"date range (wall-clock): {dr}"] if (dr := _daterange(f.time_min, f.time_max)) else []),
        f"switched to deterministic: {f.switched_to_deterministic}/{f.key_count} | "
        f"keys with an unbiased tail: {f.with_unbiased_tail}/{f.key_count}",
        f"value at risk: ${f.funds_usd:,.2f} across {f.funded_keys}/{f.key_count} funded keys",
    ]
    if f.structures:
        lines.append("structures: " + ", ".join(f.structures))
    if f.hash_derived:
        lines.append("hash-derived nonces seen: " + ", ".join(f.hash_derived))
    if f.standouts:
        lines.append("standout keys (most signatures):")
        for s in f.standouts:
            lines.append(
                f"  {s.pubkey[:16]}… biased={s.biased_sigs:,} unbiased={s.unbiased_sigs:,} "
                f"height {_height(s.first_height, s.last_height)}"
            )
    return lines


def _ordered(facts: list[GroupFacts]) -> list[GroupFacts]:
    return sorted(facts, key=lambda f: (f.source, f.algo, -f.key_count))


def _combo_lines(combos: tuple[Combo, ...], *, with_broken: bool) -> list[str]:
    lines = []
    for c in combos[:_MAX_COMBOS]:
        label = " + ".join(c.sources)
        lines.append(
            f"  {label}: {c.keys:,} | {c.broken:,}" if with_broken else f"  {label}: {c.keys:,}"
        )
    rest = combos[_MAX_COMBOS:]
    if rest:
        rk = sum(c.keys for c in rest)
        rb = sum(c.broken for c in rest)
        lines.append(
            f"  [+ {len(rest)} more combinations: {rk:,} keys | broken {rb:,}]"
            if with_broken
            else f"  [+ {len(rest)} more combinations: {rk:,} keys]"
        )
    return lines


def _cross_source_lines(cross: CrossSourceFacts) -> list[str]:
    lines = ["==== Cross-source key reuse — same pubkey signing on >= 2 sources ===="]
    pooled = f"via the pooled attack axis (@pooled): {cross.pooled_broken:,}"
    if cross.scanned_full:
        lines.append(
            f"reused keys total: {cross.total_keys:,} | "
            f"broken (recovered): {cross.broken_keys:,} | {pooled}"
        )
        lines.append("by source set (keys | broken):")
        lines += _combo_lines(cross.combos, with_broken=True)
    else:
        lines.append(f"broken (recovered) cross-source keys: {cross.broken_keys:,} | {pooled}")
        lines.append("(full reused population not scanned — run with --cross-source-scan)")
        lines.append("broken by source set (keys):")
        lines += _combo_lines(cross.combos, with_broken=False)
    lines.append("by vulnerability (distinct broken keys; a profile may list several):")
    for label, n in cross.vuln_breakdown:
        lines.append(f"  {label}: {n:,}")
    if cross.vuln_multi:
        lines.append(f"  (of which {cross.vuln_multi:,} carry more than one class)")
    return lines


def _provenance_lines(prov: ProvenanceFacts) -> list[str]:
    return [
        "==== Recovery method / provenance ====",
        f"HNP recoveries won ONLY via a non-zero scanning-window offset (no recovery at the "
        f"oldest-N window, offset 0): {prov.scanning_window_only:,} of {prov.hnp_keys:,} "
        f"HNP-recovered keys",
        f"  of those, verified genuinely scanning-window-only (the reconstructed oldest-N "
        f"offset-0 window is not itself fully biased, so the default attack could not have won): "
        f"{prov.scanning_window_only_verified:,} of {prov.scanning_window_only:,}",
        f"interior-offset (EHNP) recoveries — the fixed nonce run is neither a prefix nor a "
        f"suffix, so plain HNP prefix/suffix cannot recover them: {prov.interior_offset:,}",
    ]


def render_skeleton(facts: list[GroupFacts], cross: CrossSourceFacts, prov: ProvenanceFacts) -> str:
    out = [
        "% findings.tex — Findings section skeleton (generated; write prose in place).",
        "% Facts are LaTeX comments; each group's \\paragraph is commented-out — un-comment and",
        "% retitle it as you write. Regenerate to compare numbers: build-artifacts writes a fresh",
        "% findings.facts.tex sidecar once this file exists, so your prose is never overwritten.",
        "",
        r"\section{Findings}\label{sec:findings}",
        "",
        r"\subsection{Overview}",
        "% TODO: prose — aggregate results (tables/sources.tex) + the temporal scatter figures.",
        "",
    ]
    cur_source: str | None = None
    cur_algo: int | None = None
    for f in _ordered(facts):
        if f.source != cur_source:
            cur_source, cur_algo = f.source, None
            out += ["", f"\\subsection{{{_display(f.source)}}}", ""]
        if f.algo != cur_algo:
            cur_algo = f.algo
            out += [f"\\subsubsection{{{ALGO_NAME[f.algo]}}}", ""]
        out.append(f"% ── {_display(f.source)} · {ALGO_NAME[f.algo]} · {f.label} ──")
        out += ["% " + line for line in _fact_lines(f)]
        out.append(f"% \\paragraph{{{f.label}}}   % <- uncomment & retitle this group")
        out += ["% TODO: prose", ""]
    out += ["", r"\subsection{Cross-source key reuse}", ""]
    out += ["% " + line for line in _cross_source_lines(cross)]
    out += [r"% \paragraph{Cross-source key reuse}   % <- uncomment & retitle", "% TODO: prose", ""]
    out += ["", r"\subsection{Recovery method}", ""]
    out += ["% " + line for line in _provenance_lines(prov)]
    out += [r"% \paragraph{Recovery method}   % <- uncomment & retitle", "% TODO: prose", ""]
    out += [
        "",
        r"\subsection{Recurring failure modes}",
        "% TODO: synthesis — other cross-source patterns (IGO, switched-to-deterministic,",
        "% hash-derived nonces, catalog constants). Reuse-only sources (cardano/solana/dnssec)",
        "% land here once the reuse-chain rollup is built.",
        "",
    ]
    return "\n".join(out).rstrip() + "\n"


def render_facts(facts: list[GroupFacts], cross: CrossSourceFacts, prov: ProvenanceFacts) -> str:
    out = [
        "% findings.facts.tex — regenerated facts only (findings.tex exists; prose preserved).",
        "% Diff each group block against your findings.tex to update the numbers.",
        "",
    ]
    for f in _ordered(facts):
        out.append(f"% ==== {_display(f.source)} · {ALGO_NAME[f.algo]} · {f.label} ====")
        out += ["% " + line for line in _fact_lines(f)]
        out.append("")
    out += ["% " + line for line in _cross_source_lines(cross)]
    out.append("")
    out += ["% " + line for line in _provenance_lines(prov)]
    return "\n".join(out).rstrip() + "\n"
