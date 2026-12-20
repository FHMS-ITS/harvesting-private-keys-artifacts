from __future__ import annotations

import collections
import pathlib
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from analysis.block_time import block_to_timestamp_many
from analysis.fingerprint import rules
from analysis.fingerprint.evidence import KeyEvidence
from analysis.fingerprint.report import ALGO_NAME, SOURCE_DISPLAY
from analysis.fingerprint.structures import SWITCH_TARGETS, StructureEvidence
from analysis.scatter import extract as scatter_extract


@dataclass(frozen=True)
class NonceRow:
    index: int
    biased: bool
    nonce: int
    block_time: int | None
    block_height: int | None


@dataclass(frozen=True)
class KeyDetail:
    pubkey: bytes
    curve: str
    algo: int
    private_key: bytes
    bias_class: str
    position: str | None
    bias_size: int
    funds_usd: float | None
    structures: tuple[str, ...]
    rows: tuple[NonceRow, ...]

    @property
    def biased_count(self) -> int:
        return sum(row.biased for row in self.rows)

    @property
    def unbiased_count(self) -> int:
        return len(self.rows) - self.biased_count

    @property
    def height_range(self) -> tuple[int, int] | None:
        heights = [row.block_height for row in self.rows if row.block_height is not None]
        return (min(heights), max(heights)) if heights else None

    @property
    def time_range(self) -> tuple[int, int] | None:
        times = [row.block_time for row in self.rows if row.block_time is not None]
        return (min(times), max(times)) if times else None


@dataclass(frozen=True)
class GroupDetail:
    source: str
    algo: int
    label: str
    keys: tuple[KeyDetail, ...]

    @property
    def key_count(self) -> int:
        return len(self.keys)

    @property
    def biased_sigs(self) -> int:
        return sum(k.biased_count for k in self.keys)

    @property
    def unbiased_sigs(self) -> int:
        return sum(k.unbiased_count for k in self.keys)

    @property
    def sizes(self) -> tuple[int, ...]:
        return tuple(sorted({k.bias_size for k in self.keys}))

    @property
    def height_range(self) -> tuple[int, int] | None:
        bounds = [b for k in self.keys if (r := k.height_range) for b in r]
        return (min(bounds), max(bounds)) if bounds else None

    @property
    def structures(self) -> tuple[str, ...]:
        return tuple(sorted({t for k in self.keys for t in k.structures}))

    @property
    def funds_usd(self) -> float:
        return sum(k.funds_usd for k in self.keys if k.funds_usd is not None)

    @property
    def funded_keys(self) -> int:
        return sum(k.funds_usd is not None and k.funds_usd > 0 for k in self.keys)


def _structures(struct_map: dict, pubkey: bytes) -> tuple[str, ...]:
    struct = struct_map.get(pubkey)
    if struct is None:
        return ()
    tags = set(struct.tags)
    if struct.switched_target is not None:
        tags.add(struct.switched_target)
    return tuple(sorted(tags))


def build_group_details(
    source: str,
    *,
    evidences: list[KeyEvidence],
    histories: list[scatter_extract.KeyHistory],
    struct_map: dict[bytes, StructureEvidence],
    funds_by_key: dict[int, float] | None = None,
) -> list[GroupDetail]:
    funds_by_key = funds_by_key or {}
    group_of = {ev.pubkey: rules.primary_group(ev) for ev in evidences}

    missing = {
        sg.block_height
        for hist in histories
        for sg in hist.sigs
        if sg.block_time is None and sg.block_height is not None
    }
    time_fill = {
        h: int(ts.timestamp()) for h, ts in block_to_timestamp_many(source, missing).items()
    }

    by_group: dict[tuple[int, str], list[KeyDetail]] = collections.defaultdict(list)
    for hist in histories:
        bk = hist.key
        label = group_of[bk.pubkey]
        rows = tuple(
            NonceRow(
                index=i,
                biased=sg.biased,
                nonce=sg.nonce,
                block_time=(
                    sg.block_time if sg.block_time is not None else time_fill.get(sg.block_height)
                ),
                block_height=sg.block_height,
            )
            for i, sg in enumerate(hist.sigs, start=1)
        )
        by_group[(bk.algo, label)].append(
            KeyDetail(
                pubkey=bk.pubkey,
                curve=bk.curve,
                algo=bk.algo,
                private_key=bk.private_key,
                bias_class=bk.bias_class,
                position=bk.position,
                bias_size=bk.bias_size,
                funds_usd=funds_by_key.get(hist.key_id),
                structures=_structures(struct_map, bk.pubkey),
                rows=rows,
            )
        )

    groups = [
        GroupDetail(
            source=source,
            algo=algo,
            label=label,
            keys=tuple(sorted(keys, key=lambda k: k.biased_count + k.unbiased_count, reverse=True)),
        )
        for (algo, label), keys in by_group.items()
    ]
    groups.sort(key=lambda g: (g.algo, -g.key_count))
    return groups


def _fmt(unix: int | None, spec: str) -> str:
    if unix is None:
        return "?"
    return datetime.fromtimestamp(unix, tz=UTC).strftime(spec)


def _iso(unix: int | None) -> str:
    return _fmt(unix, "%Y-%m-%d %H:%M:%S")


def _date(unix: int | None) -> str:
    return _fmt(unix, "%Y-%m-%d")


def _height(bounds: tuple[int, int] | None) -> str:
    return f"{bounds[0]:,}–{bounds[1]:,}" if bounds else "—"


def _dates(bounds: tuple[int, int] | None) -> str:
    return f"{_date(bounds[0])} – {_date(bounds[1])}" if bounds else "—"


def _nonce_line(row: NonceRow) -> str:
    mark = "B" if row.biased else "U"
    height = "?" if row.block_height is None else f"{row.block_height:>12,}"
    return f"[{row.index:>5}] {mark}  h={height}  {_iso(row.block_time)}  k={row.nonce:064x}"


def _key_section(detail: KeyDetail, ordinal: int, total: int) -> list[str]:
    algo = ALGO_NAME.get(detail.algo, str(detail.algo))
    lines = [
        f"### `{detail.pubkey.hex()}`  (key {ordinal} of {total})",
        "",
        f"- **Private key (recovered):** `{detail.private_key.hex()}`",
        f"- **Curve / algorithm:** {detail.curve} / {algo}",
        f"- **Bias:** {detail.bias_class} {detail.position or ''} ({detail.bias_size}b)".rstrip(),
        f"- **Signatures:** {len(detail.rows):,} "
        f"(biased {detail.biased_count:,} / unbiased {detail.unbiased_count:,})",
        f"- **Block-height range:** {_height(detail.height_range)}",
        f"- **Date range:** {_dates(detail.time_range)}",
    ]
    if detail.funds_usd is not None:
        lines.append(f"- **Value at risk:** ${detail.funds_usd:,.2f}")
    if detail.structures:
        lines.append(f"- **Structural leads:** {', '.join(detail.structures)}")
    lines += [
        "",
        "```",
        *(_nonce_line(row) for row in detail.rows),
        "```",
        "",
    ]
    return lines


def render_markdown(group: GroupDetail) -> str:
    algo = ALGO_NAME.get(group.algo, str(group.algo))
    source_disp = SOURCE_DISPLAY.get(group.source, group.source)
    switched = sum(any(t in SWITCH_TARGETS for t in k.structures) for k in group.keys)
    unbiased_tail = sum(k.unbiased_count > 0 for k in group.keys)
    out = [
        f"# {group.label} — {source_disp} {algo}",
        "",
        f"- **Keys:** {group.key_count:,}",
        f"- **Signatures:** {group.biased_sigs + group.unbiased_sigs:,} "
        f"(biased {group.biased_sigs:,} / unbiased {group.unbiased_sigs:,})",
        f"- **Bias sizes (bits):** {', '.join(str(s) for s in group.sizes)}",
        f"- **Block-height range:** {_height(group.height_range)}",
        f"- **Switched to deterministic:** {switched}/{group.key_count} | "
        f"keys with an unbiased tail: {unbiased_tail}/{group.key_count}",
        f"- **Value at risk:** ${group.funds_usd:,.2f} across "
        f"{group.funded_keys}/{group.key_count} funded keys",
    ]
    if group.structures:
        out.append(f"- **Structures:** {', '.join(group.structures)}")
    out += [
        "",
        "Every key in this group, most-signing first; for each, its full signature history with "
        "every nonce reconstructed from the recovered private key. `B` = the nonce exhibits the "
        "bias (matches the counts in `findings.tex`).",
        "",
        f"## Keys ({group.key_count})",
        "",
    ]
    for i, detail in enumerate(group.keys, start=1):
        out += _key_section(detail, i, group.key_count)
    return "\n".join(out).rstrip() + "\n"


def _slug(label: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", label.lower())).strip("-")[:80]


def filename(group: GroupDetail) -> str:
    algo = ALGO_NAME.get(group.algo, str(group.algo)).lower()
    return f"{group.source}-{algo}-{_slug(group.label)}.md"


def write_group_details(details_dir: str | pathlib.Path, groups: list[GroupDetail]) -> list[str]:
    out_dir = pathlib.Path(details_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    names = [filename(g) for g in groups]
    dupes = {n for n in names if names.count(n) > 1}
    if dupes:
        raise ValueError(f"findings_details filename collision(s): {sorted(dupes)}")
    paths = []
    for group, name in zip(groups, names, strict=True):
        path = out_dir / name
        path.write_text(render_markdown(group), encoding="utf-8")
        paths.append(str(path))
    return paths
