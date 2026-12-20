from __future__ import annotations

import asyncio
import datetime
import sqlite3
from pathlib import Path

from nicegui import ui

from analysis.dashboard.format import align_view
from analysis.eval_viewer import bulk, materialize, review, search
from analysis.eval_viewer.data import Dataset, KeyDetail, KeyListItem

_STATUS_ALL, _STATUS_UNREVIEWED, _STATUS_FLAGGED = "all", "unreviewed", "flagged"

_SEARCH_FIELD_KINDS = {
    "source": "str",
    "algo": "str",
    "group": "str",
    "status": "str",
    "pubkey": "str",
    "bias_class": "str",
    "position": "str",
    "bias_size": "num",
    "bias_offset": "num",
    "window_offset": "num",
    "sigs": "num",
    "biased": "num",
    "unbiased": "num",
    "funds": "num",
}


def _search_fields(state: _State, it: KeyListItem) -> dict[str, list]:
    groups = state.ds.groups_for(it.pubkey)
    verdict = state.verdicts.get(it.pubkey)
    if verdict is None:
        status = _STATUS_UNREVIEWED
    elif verdict.verdict == review.ACCEPTED:
        status = "accepted"
    else:
        status = _STATUS_FLAGGED
    return {
        "source": list(it.sources),
        "algo": [state.ds.algo_name(it.algo)],
        "group": [it.primary_group],
        "status": [status],
        "pubkey": [it.pubkey.hex()],
        "bias_class": [g.bias_class for g in groups],
        "position": [g.position for g in groups],
        "bias_size": [g.bias_size for g in groups],
        "bias_offset": [g.bias_offset for g in groups if g.bias_offset is not None],
        "window_offset": [g.window_offset for g in groups if g.window_offset is not None],
        "sigs": [it.signature_count],
        "biased": [it.biased_sigs],
        "unbiased": [it.unbiased_sigs],
        "funds": [it.funds_usd],
    }


_BIAS_CLASSES = (
    "zero-prefix",
    "zero-suffix",
    "zero-offset",
    "common-prefix",
    "common-suffix",
    "common-offset",
    "small-nonce",
    "shared-nonce",
    "duplicate-nonce",
    "nonce-is-hash",
    "k-equal-d",
    "k-equal-qx",
    "k-equal-qy",
    "small-private-key",
    "unknown",
)
_POSITIONS = ("prefix", "suffix", "offset")
_ORIENTATIONS = ("as_is", "negated", "ambiguous")
_MAX_SIG_EDIT_ROWS = 500
_DEFAULT_EXPORT_PATH = "analysis/dashboard-overridden.sqlite"


def _fmt_time(t: int | None) -> str:
    if t is None:
        return "—"
    return datetime.datetime.fromtimestamp(t, tz=datetime.UTC).strftime("%Y-%m-%d %H:%M")


def _fmt_usd(x: float) -> str:
    return f"${x:,.2f}"


def _norm_int(v: float | int | None) -> int | None:
    return int(v) if v is not None else None


_MAX_CORR_CHIPS = 3


def _lead_label(ld) -> str:
    target = f"{ld.target}←{ld.target_input}" if ld.target_input else ld.target
    return f"{target} {ld.length_bits}b"


class _State:
    def __init__(
        self, dataset: Dataset, review_conn: sqlite3.Connection, review_db_path: str
    ) -> None:
        self.ds = dataset
        self.review = review_conn
        self.review_db_path = review_db_path
        self.verdicts = review.all_verdicts(review_conn)
        self.filter_source: str | None = None
        self.filter_status = _STATUS_ALL
        self.search_text = ""
        self.search_predicate: search.Predicate | None = None
        self.search_error: str | None = None
        self.pos = 0
        self.note_input = None
        self.current_labels: tuple[str, ...] = ()

    def view(self) -> list[KeyListItem]:
        out = []
        for it in self.ds.items:
            if self.filter_source and self.filter_source not in it.sources:
                continue
            v = self.verdicts.get(it.pubkey)
            if self.filter_status == _STATUS_UNREVIEWED and v is not None:
                continue
            if self.filter_status == _STATUS_FLAGGED and (v is None or v.verdict != review.REVIEW):
                continue
            if self.search_predicate is not None and not self.search_predicate(
                _search_fields(self, it)
            ):
                continue
            out.append(it)
        return out

    def set_search(self, text: str) -> None:
        self.search_text = text
        stripped = text.strip()
        if not stripped:
            self.search_predicate, self.search_error = None, None
            return
        try:
            self.search_predicate = search.compile_query(stripped, _SEARCH_FIELD_KINDS)
            self.search_error = None
        except search.SearchError as exc:
            self.search_predicate, self.search_error = None, str(exc)

    def current(self) -> KeyListItem | None:
        view = self.view()
        if not view:
            return None
        self.pos = max(0, min(self.pos, len(view) - 1))
        return view[self.pos]

    def save_verdict(self, pubkey: bytes, verdict: str, note: str, labels: tuple[str, ...]) -> None:
        review.save(self.review, pubkey, verdict, note or None, labels)
        self.verdicts = review.all_verdicts(self.review)


def serve(
    dataset: Dataset,
    review_conn: sqlite3.Connection,
    *,
    review_db_path: str,
    host: str,
    port: int,
) -> None:
    state = _State(dataset, review_conn, review_db_path)
    sources = sorted({s for it in dataset.items for s in it.sources})

    @ui.page("/")
    def page() -> None:  # noqa: C901
        ui.add_head_html("<style>.mono{font-family:ui-monospace,monospace}</style>")
        ui.add_head_html(
            """
            <script>
            document.addEventListener('DOMContentLoaded', function () {
              const tip = document.createElement('div');
              tip.style.cssText = 'position:fixed;z-index:9999;background:#333;color:#fff;'
                + 'padding:2px 6px;border-radius:4px;font:12px ui-monospace,monospace;'
                + 'pointer-events:none;white-space:nowrap;display:none;';
              document.body.appendChild(tip);
              const inNonce = (node) => {
                const el = node && node.nodeType === 3 ? node.parentElement : node;
                return el ? el.closest('.nonce-hex') : null;
              };
              const update = () => {
                const sel = window.getSelection();
                if (!sel || sel.isCollapsed || sel.rangeCount === 0
                    || !inNonce(sel.anchorNode) || !inNonce(sel.focusNode)) {
                  tip.style.display = 'none';
                  return;
                }
                const hex = (sel.toString().match(/[0-9a-fA-F]/g) || []).length;
                if (hex === 0) { tip.style.display = 'none'; return; }
                tip.textContent = (hex * 4) + ' bits';
                const r = sel.getRangeAt(0).getBoundingClientRect();
                tip.style.left = (r.left + r.width / 2) + 'px';
                tip.style.top = (r.top - 26) + 'px';
                tip.style.transform = 'translateX(-50%)';
                tip.style.display = 'block';
              };
              document.addEventListener('mouseup', update);
              document.addEventListener('keyup', update);
              document.addEventListener('selectionchange', () => {
                const sel = window.getSelection();
                if (!sel || sel.isCollapsed) tip.style.display = 'none';
              });
              document.addEventListener('scroll', () => { tip.style.display = 'none'; }, true);
            });
            </script>
            """
        )

        def go(delta: int) -> None:
            state.pos += delta
            content.refresh()

        def jump(to_one_based: float | None) -> None:
            if to_one_based is not None:
                state.pos = int(to_one_based) - 1
                content.refresh()

        def set_source(value: str | None) -> None:
            state.filter_source = value or None
            state.pos = 0
            content.refresh()

        def set_status(value: str) -> None:
            state.filter_status = value
            state.pos = 0
            content.refresh()

        def apply_search(value: str | None) -> None:
            state.set_search(value or "")
            state.pos = 0
            content.refresh()

        def refresh_after_override() -> None:
            state.ds.rebuild()
            content.refresh()

        def record(verdict: str, note: str, labels: tuple[str, ...]) -> None:
            item = state.current()
            if item is None:
                return
            state.save_verdict(item.pubkey, verdict, note, labels)
            ui.notify(f"{verdict}: {item.pubkey.hex()[:16]}…", type="positive")
            state.pos += 1
            content.refresh()

        def on_key(e) -> None:
            if not e.action.keydown:
                return
            if e.key.arrow_right:
                go(1)
            elif e.key.arrow_left:
                go(-1)
            elif e.key == "+" or e.key == "-":
                note = state.note_input.value if state.note_input is not None else ""
                verdict = review.ACCEPTED if e.key == "+" else review.REVIEW
                record(verdict, note, state.current_labels)

        ui.keyboard(on_key=on_key)

        with ui.header().classes("items-center gap-3 px-4"):
            ui.button(icon="chevron_left", on_click=lambda: go(-1)).props("flat color=white")
            ui.button(icon="chevron_right", on_click=lambda: go(1)).props("flat color=white")
            position_label = ui.label().classes("text-white text-sm w-28")
            ui.number(label="jump", min=1, format="%d").props("dark dense outlined").classes(
                "w-24"
            ).on("keydown.enter", lambda e: jump(e.sender.value))
            ui.select(
                [None, *sources],
                value=None,
                label="source",
                on_change=lambda e: set_source(e.value),
            ).props("dark dense outlined").classes("w-40")
            ui.select(
                [_STATUS_ALL, _STATUS_UNREVIEWED, _STATUS_FLAGGED],
                value=_STATUS_ALL,
                label="status",
                on_change=lambda e: set_status(e.value),
            ).props("dark dense outlined").classes("w-40")
            search_box = (
                ui
                .input(placeholder="filter, e.g.  source==bitcoin && bias_size>=140")
                .props("dark dense outlined clearable input-class=mono")
                .classes("w-96")
            )
            search_box.tooltip(
                "Wireshark-style filter (Enter to apply). "
                "Fields: " + ", ".join(sorted(_SEARCH_FIELD_KINDS)) + ". "
                "Operators: == != > >= < <=  ·  combine with && and ||  ·  group with ( )."
            )
            search_box.on("keydown.enter", lambda e: apply_search(e.sender.value))
            search_box.on("clear", lambda _e: apply_search(""))
            ui.button(
                "Bulk reclassify",
                icon="tune",
                on_click=lambda: _open_bulk_dialog(state, sources, refresh_after_override),
            ).props("flat color=white dense")
            ui.space()
            progress_label = ui.label().classes("text-white text-sm")

        @ui.refreshable
        def content() -> None:
            view = state.view()
            n_reviewed = len(state.verdicts)
            n_flagged = sum(1 for v in state.verdicts.values() if v.verdict == review.REVIEW)
            progress_label.set_text(
                f"{n_reviewed} reviewed · {n_flagged} flagged · {len(dataset.items)} HNP keys"
            )
            if state.search_error:
                ui.label(f"⚠ invalid filter — {state.search_error} (showing all)").classes(
                    "m-2 text-orange text-sm"
                )
            if not view:
                position_label.set_text("0 / 0")
                ui.label("No keys match the current filter.").classes("m-8 text-lg")
                return
            item = view[state.pos]
            position_label.set_text(f"{state.pos + 1} / {len(view)}")
            _render_detail(state, dataset.detail(item.pubkey), record, refresh_after_override)

        content()

    ui.run(host=host, port=port, title="HNP eval", reload=False, show=False, favicon="🔑")


def _render_detail(state: _State, d: KeyDetail, record, refresh) -> None:  # noqa: C901
    verdict = state.verdicts.get(d.pubkey)
    labels = tuple(g.group_label for g in d.groups)
    primary = d.groups[0]

    with ui.card().classes("w-full"), ui.row().classes("items-center gap-3 w-full"):
        if verdict is None:
            ui.badge("unreviewed").props("color=grey")
        elif verdict.verdict == review.ACCEPTED:
            ui.badge("accepted").props("color=green")
        else:
            ui.badge("flagged for review").props("color=orange")
        note = (
            ui
            .input(label="note", value=(verdict.note if verdict else "") or "")
            .props("dense outlined")
            .classes("flex-grow")
        )
        state.note_input = note
        state.current_labels = labels
        ui.button(
            "Accept", icon="check", on_click=lambda: record(review.ACCEPTED, note.value, labels)
        ).props("color=green")
        ui.button(
            "Flag", icon="flag", on_click=lambda: record(review.REVIEW, note.value, labels)
        ).props("color=orange")
        if verdict is not None and set(verdict.group_labels) != set(labels):
            ui.badge("grouping changed since review").props("color=red")
        ui.space()
        ui.button(
            "Export overridden dashboard",
            icon="download",
            on_click=lambda e: _open_export_dialog(state, e),
        ).props("color=blue")

    with ui.card().classes("w-full"):
        ui.label("Recovery").classes("text-lg font-bold")
        ui.label(f"pubkey  {d.pubkey.hex()}").classes("mono text-sm break-all")
        ui.label(
            f"sources: {', '.join(d.sources)}   ·   {d.curve} / {state.ds.algo_name(d.algo)}   ·   "
            f"{d.signature_count:,} signatures"
        )
        ui.label(f"recovered d = {d.recovered_private_key.hex()}").classes("mono text-sm break-all")
        ui.label(
            f"first seen: time {_fmt_time(d.first_seen_time)}  ·  height "
            f"{d.first_seen_height if d.first_seen_height is not None else '—'}"
        ).classes("text-sm")

    with ui.card().classes("w-full"):
        ui.label("Fingerprint / grouping (editable)").classes("text-lg font-bold")
        for g in d.groups:
            _render_group_editor(state, g, refresh)

    with ui.card().classes("w-full"):
        ui.label(f"Funds — {_fmt_usd(d.funds_usd)} at risk").classes("text-lg font-bold")
        if not state.ds.funds_available:
            ui.label(
                "no funds file with a pubkey map — regenerate funds-*.sqlite to enable"
            ).classes("text-sm text-grey")
        elif not d.wallets:
            ui.label("no funded wallets for this key").classes("text-sm text-grey")
        else:
            w_cols = [
                {"name": "chain", "label": "chain", "field": "chain", "align": "left"},
                {"name": "symbol", "label": "asset", "field": "symbol", "align": "left"},
                {"name": "address", "label": "address", "field": "address", "align": "left"},
                {"name": "usd", "label": "USD", "field": "usd", "align": "right"},
            ]
            w_rows = [
                {
                    "chain": w.chain,
                    "symbol": w.symbol,
                    "address": w.address,
                    "usd": _fmt_usd(w.usd) if w.usd is not None else "unpriced",
                }
                for w in d.wallets
            ]
            ui.table(columns=w_cols, rows=w_rows, pagination=10).props("dense").classes("w-full")

    with ui.card().classes("w-full"):
        with ui.row().classes("items-center gap-3 w-full"):
            ui.label(
                f"Nonces — biased {d.biased_sigs:,} · unbiased {d.unbiased_sigs:,} "
                "(chronological by block time)"
            ).classes("text-lg font-bold")
            ui.button("Negate all ±k", icon="swap_vert", on_click=lambda: _negate_all()).props(
                "dense flat color=primary"
            )
        columns = [
            {"name": "source", "label": "source", "field": "source", "align": "left"},
            {"name": "time", "label": "time", "field": "time", "align": "left"},
            {"name": "height", "label": "height", "field": "height", "align": "right"},
            {"name": "biased", "label": "biased", "field": "biased", "align": "center"},
            {"name": "orient", "label": "orient", "field": "orient", "align": "center"},
            {"name": "nonce", "label": "nonce", "field": "nonce", "align": "left"},
            {"name": "corr", "label": "correlations", "field": "corr", "align": "left"},
            {"name": "negate", "label": "±k", "field": "sig_id", "align": "center"},
        ]

        def _row_dicts(nonces) -> list[dict]:
            return [
                {
                    "sig_id": nz.sig_id,
                    "source": nz.source,
                    "time": _fmt_time(nz.block_time),
                    "height": nz.block_height if nz.block_height is not None else "—",
                    "biased": "●" if nz.biased else "",
                    "orient": nz.orientation,
                    "nonce": nz.nonce_hex,
                    "nonce_html": nz.nonce_hex,
                    "hl_idx": None,
                    "corr_leads": [
                        {"idx": i, "label": _lead_label(ld)}
                        for i, ld in enumerate(nz.correlations[:_MAX_CORR_CHIPS])
                    ],
                    "corr_more": max(0, len(nz.correlations) - _MAX_CORR_CHIPS),
                }
                for nz in nonces
            ]

        tbl = (
            ui
            .table(columns=columns, rows=_row_dicts(d.nonces), row_key="sig_id", pagination=25)
            .props("dense")
            .classes("w-full mono")
        )
        by_sig = {nz.sig_id: nz for nz in d.nonces}

        def _toggle_highlight(args: dict) -> None:
            sid, idx = int(args["sig_id"]), int(args["idx"])
            nz = by_sig.get(sid)
            if nz is None or idx >= len(nz.correlations):
                return
            for row in tbl.rows:
                if row["sig_id"] != sid:
                    continue
                if row.get("hl_idx") == idx:
                    row["hl_idx"] = None
                    row["nonce_html"] = row["nonce"]
                else:
                    lead = nz.correlations[idx]
                    av = align_view(
                        nonce=nz.nonce_raw,
                        curve=d.curve,
                        flipped=lead.flipped,
                        nonce_offset_bits=lead.nonce_offset_bits,
                        length_bits=lead.length_bits,
                    )
                    row["hl_idx"] = idx
                    row["nonce_html"] = str(av.nonce_hex)
                break
            tbl.update()

        tbl.add_slot(
            "body-cell-nonce",
            """
            <q-td :props="props">
              <span class="nonce-hex" v-html="props.row.nonce_html"></span>
            </q-td>
            """,
        )
        tbl.add_slot(
            "body-cell-corr",
            """
            <q-td :props="props">
              <q-chip v-for="lead in props.row.corr_leads" :key="lead.idx"
                      dense clickable size="sm"
                      :color="props.row.hl_idx === lead.idx ? 'orange' : 'blue-grey-2'"
                      :text-color="props.row.hl_idx === lead.idx ? 'white' : 'black'"
                      @click="$parent.$emit(
                        'corr_click', {sig_id: props.row.sig_id, idx: lead.idx})">
                {{ lead.label }}
              </q-chip>
              <span v-if="props.row.corr_more" class="text-grey text-caption">
                +{{ props.row.corr_more }}
              </span>
            </q-td>
            """,
        )
        tbl.on("corr_click", lambda e: _toggle_highlight(e.args))

        def _negate_orientation(row: dict) -> None:
            sid = int(row["sig_id"])
            fid = primary.finding_id
            raw = state.ds.raw_sig_values(fid).get(sid)
            base_orient = raw[1] if raw is not None else "as_is"
            existing = review.get_signature_override(state.review, state.ds.sig_key(fid, sid)) or {}
            cur_orient = existing.get("orientation", base_orient)
            flipped = "as_is" if cur_orient == "negated" else "negated"
            ov = dict(existing)
            if flipped == base_orient:
                ov.pop("orientation", None)
            else:
                ov["orientation"] = flipped
            if ov:
                review.save_signature_override(state.review, state.ds.sig_key(fid, sid), ov)
            else:
                review.delete_signature_override(state.review, state.ds.sig_key(fid, sid))
            state.ds.reload_overrides()
            tbl.rows[:] = _row_dicts(state.ds.detail(d.pubkey).nonces)
            tbl.update()

        def _negate_all() -> None:
            fid = primary.finding_id
            raw = state.ds.raw_sig_values(fid)
            for nz in d.nonces:
                sid = nz.sig_id
                base_orient = raw[sid][1] if sid in raw else "as_is"
                existing = (
                    review.get_signature_override(state.review, state.ds.sig_key(fid, sid)) or {}
                )
                cur_orient = existing.get("orientation", base_orient)
                flipped = "as_is" if cur_orient == "negated" else "negated"
                ov = dict(existing)
                if flipped == base_orient:
                    ov.pop("orientation", None)
                else:
                    ov["orientation"] = flipped
                if ov:
                    review.save_signature_override(state.review, state.ds.sig_key(fid, sid), ov)
                else:
                    review.delete_signature_override(state.review, state.ds.sig_key(fid, sid))
            state.ds.reload_overrides()
            tbl.rows[:] = _row_dicts(state.ds.detail(d.pubkey).nonces)
            tbl.update()

        tbl.add_slot(
            "body-cell-negate",
            """
            <q-td :props="props">
              <q-btn dense flat round size="sm" icon="swap_vert"
                     @click="() => $parent.$emit('negate', props.row)">
                <q-tooltip>negate (±k)</q-tooltip>
              </q-btn>
            </q-td>
            """,
        )
        tbl.on("negate", lambda e: _negate_orientation(e.args))
        _render_sig_editor(state, primary, d.nonces, refresh)


def _render_group_editor(state: _State, g, refresh) -> None:
    with ui.row().classes("items-center gap-2 w-full"):
        ui.label(f"[{g.source}]  {g.group_label}").classes("font-bold")
        if g.overrides is not None:
            cols = ", ".join(sorted(g.overrides))
            ui.badge("overridden", color="blue").tooltip(f"overridden: {cols}")
    with ui.row().classes("items-end gap-2 w-full"):
        bias_class_sel = (
            ui
            .select(list(_BIAS_CLASSES), value=g.bias_class, label="bias_class")
            .props("dense outlined")
            .classes("w-44")
        )
        position_sel = (
            ui
            .select(list(_POSITIONS), value=g.position, label="position")
            .props("dense outlined")
            .classes("w-28")
        )
        bias_size_num = (
            ui.number(value=g.bias_size, label="bias_size").props("dense outlined").classes("w-24")
        )
        bias_offset_num = (
            ui
            .number(value=g.bias_offset, label="bias_offset")
            .props("dense outlined")
            .classes("w-24")
        )
        window_offset_num = (
            ui
            .number(value=g.window_offset, label="window_offset")
            .props("dense outlined")
            .classes("w-28")
        )

        def _on_save(_) -> None:
            raw = state.ds.raw_finding_values(g.finding_id)
            ov: dict = {}
            if bias_class_sel.value != raw["bias_class"]:
                ov["bias_class"] = bias_class_sel.value
            if position_sel.value != raw["position"]:
                ov["position"] = position_sel.value
            bs = _norm_int(bias_size_num.value)
            if bs != raw["bias_size"]:
                ov["bias_size"] = bs
            bo = _norm_int(bias_offset_num.value)
            if bo != raw["bias_offset"]:
                ov["bias_offset"] = bo
            wo = _norm_int(window_offset_num.value)
            if wo != raw["window_offset"]:
                ov["window_offset"] = wo
            if ov:
                review.save_finding_override(state.review, state.ds.finding_key(g.finding_id), ov)
                ui.notify(f"saved override: {', '.join(sorted(ov))}", type="positive")
            else:
                review.delete_finding_override(state.review, state.ds.finding_key(g.finding_id))
                ui.notify("override cleared (matches dashboard)", type="positive")
            refresh()

        def _on_reset(_) -> None:
            review.delete_finding_override(state.review, state.ds.finding_key(g.finding_id))
            ui.notify("finding override reset", type="positive")
            refresh()

        ui.button("Save", icon="save", on_click=_on_save).props("color=blue dense")
        ui.button("Reset", icon="restore", on_click=_on_reset).props("color=grey dense")
    bits = [
        f"size group {g.size_group}",
        f"biased {g.biased_sigs:,} / unbiased {g.unbiased_sigs:,}",
    ]
    if g.structures:
        bits.append("structures: " + ", ".join(g.structures))
    if g.catalog_hits:
        bits.append("known value: " + ", ".join(g.catalog_hits))
    if g.switched_to_deterministic:
        bits.append("switched to deterministic")
    ui.label("   ·   ".join(bits)).classes("text-sm")


def _render_sig_editor(state: _State, primary, nonces, refresh) -> None:
    with ui.expansion("Edit per-signature overrides", icon="edit").classes("w-full").props("dense"):
        if not nonces:
            ui.label("no signatures for this finding").classes("text-sm text-grey")
            return
        if len(nonces) > _MAX_SIG_EDIT_ROWS:
            ui.label(
                f"Finding has {len(nonces):,} sigs; showing first {_MAX_SIG_EDIT_ROWS} for "
                "editing. 'Reset all' still clears every sig override for this finding."
            ).classes("text-sm text-orange")
        with ui.scroll_area().classes("w-full border").style("height: 320px"):
            sig_controls: dict[int, object] = {}
            for nz in nonces[:_MAX_SIG_EDIT_ROWS]:
                with ui.row().classes("items-center gap-2 w-full"):
                    ui.label(f"#{nz.ordinal}").classes("mono text-xs w-16")
                    cb = ui.checkbox("biased", value=nz.biased).props("dense")
                    osel = (
                        ui
                        .select(list(_ORIENTATIONS), value=nz.orientation)
                        .props("dense outlined")
                        .classes("w-32")
                    )
                    sig_controls[nz.sig_id] = (cb, osel)

        def _on_save_all(_) -> None:
            fid = primary.finding_id
            raw = state.ds.raw_sig_values(fid)
            n_changed = 0
            for sid, (cb, osel) in sig_controls.items():
                ctrl_biased = bool(cb.value)
                ctrl_orient = osel.value
                raw_biased, raw_orient = raw.get(sid, (ctrl_biased, ctrl_orient))
                ov: dict = {}
                if ctrl_biased != raw_biased:
                    ov["biased"] = 1 if ctrl_biased else 0
                if ctrl_orient != raw_orient:
                    ov["orientation"] = ctrl_orient
                if ov:
                    review.save_signature_override(state.review, state.ds.sig_key(fid, sid), ov)
                    n_changed += 1
                else:
                    review.delete_signature_override(state.review, state.ds.sig_key(fid, sid))
            ui.notify(f"saved {n_changed} per-sig override(s)", type="positive")
            refresh()

        def _on_reset_all(_) -> None:
            review.delete_signature_overrides_for_finding(
                state.review, state.ds.finding_key(primary.finding_id)
            )
            ui.notify("all per-sig overrides reset for this finding", type="positive")
            refresh()

        with ui.row().classes("gap-2 mt-2"):
            ui.button("Save all", icon="save", on_click=_on_save_all).props("color=blue dense")
            ui.button("Reset all", icon="restore", on_click=_on_reset_all).props("color=grey dense")


def _open_export_dialog(state: _State, _e) -> None:
    with ui.dialog() as dialog, ui.card().classes("w-[520px]"):

        @ui.refreshable
        def body(*, mode: str = "input", out: str | None = None) -> None:
            if mode == "running":
                ui.spinner(size="lg")
                ui.label(f"materializing {out} …").classes("text-sm")
                return
            if mode == "confirm":
                ui.label("File already exists. Overwrite?").classes("text-lg font-bold")
                ui.label(out or "").classes("mono text-sm break-all")
                with ui.row().classes("gap-2 mt-2"):

                    def _yes(_) -> None:
                        asyncio.ensure_future(_do_export(state, dialog, out, force=True, body=body))

                    def _no(_) -> None:
                        body.refresh(mode="input")

                    ui.button("Yes, overwrite", icon="delete", on_click=_yes).props("color=red")
                    ui.button("No", on_click=_no).props("color=grey")
                return
            path_input = ui.input(
                label="output path",
                value=_DEFAULT_EXPORT_PATH,
            ).classes("w-full")
            with ui.row().classes("gap-2 mt-2"):

                def _save(_) -> None:
                    out = (path_input.value or "").strip()
                    if not out:
                        ui.notify("enter an output path", type="warning")
                        return
                    if Path(out).exists():
                        body.refresh(mode="confirm", out=out)
                    else:
                        asyncio.ensure_future(
                            _do_export(state, dialog, out, force=False, body=body)
                        )

                ui.button("Save", icon="save", on_click=_save).props("color=primary")
                ui.button("Cancel", on_click=dialog.close).props("color=grey")

        body()
        dialog.open()


async def _do_export(state: _State, dialog, out_path: str, *, force: bool, body) -> None:
    body.refresh(mode="running", out=out_path)
    try:
        summary = await asyncio.to_thread(
            materialize.materialize_overridden_dashboard,
            state.ds.sqlite_path,
            state.review_db_path,
            out_path,
            force=force,
        )
        dialog.close()
        ui.notify(str(summary), type="positive")
    except Exception as exc:  # noqa: BLE001
        ui.notify(f"export failed: {exc}", type="negative")
        body.refresh(mode="input")


def _open_bulk_dialog(state: _State, sources: list[str], refresh) -> None:  # noqa: C901
    held: dict[str, object] = {"plan": None}

    with ui.dialog() as dialog, ui.card().classes("w-[680px]"):
        ui.label("Bulk reclassify").classes("text-lg font-bold")

        ui.label("Match findings where (raw dashboard values)").classes("text-sm text-grey mt-1")
        with ui.row().classes("items-end gap-2 w-full"):
            match_bc = (
                ui
                .select(
                    list(_BIAS_CLASSES), value=["common-prefix"], label="bias_class", multiple=True
                )
                .props("dense outlined")
                .classes("w-56")
            )
            size_min = ui.number(value=140, label="size ≥").props("dense outlined").classes("w-24")
            size_max = ui.number(value=148, label="size ≤").props("dense outlined").classes("w-24")
            match_pos = (
                ui
                .select([None, *_POSITIONS], value="prefix", label="position")
                .props("dense outlined")
                .classes("w-28")
            )
            match_src = (
                ui
                .select([None, *sources], value=None, label="source")
                .props("dense outlined")
                .classes("w-40")
            )

        ui.label("Set").classes("text-sm text-grey mt-2")
        with ui.row().classes("items-end gap-2 w-full"):
            set_bc = (
                ui
                .select(list(_BIAS_CLASSES), value="zero-prefix", label="bias_class")
                .props("dense outlined")
                .classes("w-44")
            )
            set_size = (
                ui.number(value=140, label="bias_size").props("dense outlined").classes("w-24")
            )
            auto_orient = ui.checkbox("auto-orient nonces to a zero prefix", value=True)
        with ui.row().classes("items-center gap-2 w-full"):
            accept_cb = ui.checkbox("also accept matched keys", value=True)
            note_input = (
                ui
                .input(label="verdict note (optional)")
                .props("dense outlined")
                .classes("flex-grow")
            )

        @ui.refreshable
        def preview() -> None:
            plan = held["plan"]
            if plan is None:
                ui.label("Preview to see what will change.").classes("text-sm text-grey")
                return
            ui.label(
                f"{plan.n_findings} findings · {len(plan.pubkeys)} keys will be reclassified"
            ).classes("text-sm font-bold")
            if plan.target.auto_orient:
                ui.label(
                    f"{plan.n_negated} sigs → negated · {plan.n_reoriented_as_is} → as_is · "
                    f"{plan.n_nonfit} fit neither orientation"
                ).classes("text-sm")
            skipped = plan.skipped_findings
            if skipped:
                ui.label(
                    f"⏭ {len(skipped)} finding(s) skipped — fewer biased sigs under the new class:"
                ).classes("text-sm text-orange")
                for fp in skipped[:10]:
                    ui.label(
                        f"    finding #{fp.finding_id} [{fp.source}] — "
                        f"biased {fp.before_biased} → {fp.after_fit} fit new band"
                    ).classes("mono text-xs text-orange")
                if len(skipped) > 10:
                    ui.label(f"    … and {len(skipped) - 10} more").classes("text-xs text-orange")

        def _invalidate() -> None:
            held["plan"] = None
            apply_btn.set_enabled(False)
            preview.refresh()

        dirty_ctrls = (
            match_bc,
            size_min,
            size_max,
            match_pos,
            match_src,
            set_bc,
            set_size,
            auto_orient,
        )
        for ctrl in dirty_ctrls:
            ctrl.on_value_change(lambda _e: _invalidate())

        def _preview(_) -> None:
            if not match_bc.value:
                ui.notify("pick at least one bias_class to match", type="warning")
                return
            if size_min.value is None or size_max.value is None or set_size.value is None:
                ui.notify("bias_size fields must be set", type="warning")
                return
            predicate = bulk.Predicate(
                bias_classes=frozenset(match_bc.value),
                bias_size_min=int(size_min.value),
                bias_size_max=int(size_max.value),
                position=match_pos.value,
                source=match_src.value,
            )
            target = bulk.Target(
                bias_class=set_bc.value,
                bias_size=int(set_size.value),
                auto_orient=bool(auto_orient.value),
            )
            try:
                held["plan"] = bulk.build_plan(state.ds, predicate, target)
            except ValueError as exc:
                ui.notify(str(exc), type="negative")
                return
            apply_btn.set_enabled(True)
            preview.refresh()

        def _apply(_) -> None:
            plan = held["plan"]
            if plan is None:
                return
            review.apply_bulk(state.review, plan.finding_overrides(), plan.sig_overrides())
            state.ds.rebuild()
            n_keys = len(plan.pubkeys)
            if accept_cb.value:
                note = (note_input.value or "").strip() or (
                    f"bulk: {'/'.join(sorted(plan.predicate.bias_classes))} → "
                    f"{plan.target.bias_class} {plan.target.bias_size}b"
                )
                item_by_pk = {it.pubkey: it for it in state.ds.items}
                for pk in plan.pubkeys:
                    it = item_by_pk.get(pk)
                    labels = (it.primary_group,) if it is not None else ()
                    review.save(state.review, pk, review.ACCEPTED, note, labels)
                state.verdicts = review.all_verdicts(state.review)
            dialog.close()
            ui.notify(
                f"reclassified {plan.n_findings} findings"
                + (f", accepted {n_keys} keys" if accept_cb.value else ""),
                type="positive",
            )
            refresh()

        ui.separator().classes("my-2")
        preview()
        with ui.row().classes("gap-2 mt-2"):
            ui.button("Preview", icon="search", on_click=_preview).props("color=primary")
            apply_btn = ui.button("Apply", icon="done_all", on_click=_apply).props("color=green")
            apply_btn.set_enabled(False)
            ui.button("Cancel", on_click=dialog.close).props("color=grey")

    dialog.open()
