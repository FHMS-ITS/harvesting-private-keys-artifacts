from __future__ import annotations

from datetime import UTC, datetime

from analysis.fingerprint.rollup import GroupFacts

ALGO_NAME = {1: "ECDSA", 2: "Schnorr", 3: "EdDSA"}
SOURCE_DISPLAY = {"bitcoin": "Bitcoin", "eth-mainnet": "Ethereum"}


def _height(lo: int | None, hi: int | None) -> str:
    return f"{lo:,}–{hi:,}" if lo is not None and hi is not None else "—"


def _daterange(lo: int | None, hi: int | None) -> str | None:
    if lo is None or hi is None:
        return None
    lo_d = datetime.fromtimestamp(lo, tz=UTC).date().isoformat()
    hi_d = datetime.fromtimestamp(hi, tz=UTC).date().isoformat()
    return f"{lo_d}–{hi_d}"


def _group_block(f: GroupFacts) -> str:
    sizes = ", ".join(str(s) for s in f.sizes)
    lines = [
        f"### {f.label}  (n={f.key_count})",
        f"- keys: {f.key_count:,} | biased sigs: {f.biased_sigs:,} | "
        f"unbiased sigs: {f.unbiased_sigs:,}",
        f"- bias sizes (bits): {sizes}",
        f"- block-height range: {_height(f.height_min, f.height_max)}",
        *(
            [f"- date range (wall-clock): {dr}"]
            if (dr := _daterange(f.time_min, f.time_max))
            else []
        ),
        f"- switched to deterministic: {f.switched_to_deterministic}/{f.key_count} | "
        f"keys with an unbiased tail: {f.with_unbiased_tail}/{f.key_count}",
        f"- value at risk: ${f.funds_usd:,.2f} across {f.funded_keys}/{f.key_count} funded keys",
    ]
    if f.structures:
        lines.append(f"- structures: {', '.join(f.structures)}")
    if f.hash_derived:
        lines.append(f"- hash-derived nonces seen: {', '.join(f.hash_derived)}")
    lines.append("- standout keys (most signatures):")
    for s in f.standouts:
        lines.append(
            f"  - `{s.pubkey[:16]}…` biased={s.biased_sigs:,} unbiased={s.unbiased_sigs:,} "
            f"height {_height(s.first_height, s.last_height)}"
        )
    return "\n".join(lines)


def render_markdown(facts: list[GroupFacts]) -> str:
    out = ["# Fingerprint fact blocks (Findings section)", ""]
    current: tuple[str, int] | None = None
    for f in facts:
        if (f.source, f.algo) != current:
            current = (f.source, f.algo)
            display = SOURCE_DISPLAY.get(f.source, f.source)
            out += ["", f"## {display} {ALGO_NAME[f.algo]}", ""]
        out.append(_group_block(f))
        out.append("")
    return "\n".join(out).strip() + "\n"
