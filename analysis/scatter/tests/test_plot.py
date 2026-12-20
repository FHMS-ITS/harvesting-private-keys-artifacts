from __future__ import annotations

import pathlib
from datetime import date

from analysis.scatter import plot


def _record(pubkey: str, bias_class: str, size: int, nonces: list[dict]) -> dict:
    biased = sum(1 for n in nonces if n["biased"])
    return {
        "pubkey": pubkey,
        "key_id": 1,
        "algo": 1,
        "bias_class": bias_class,
        "position": "prefix",
        "size": size,
        "biased_nonces": biased,
        "unbiased_nonces": len(nonces) - biased,
        "nonces": nonces,
    }


def _bitcoin_records(*, time: bool = False) -> list[dict]:
    recs = []
    for i, blk in enumerate((800_000, 800_100, 800_200)):
        if time:
            nonces = [
                {"blk": blk, "biased": True, "time": date(2024, 1, 1 + i)},
                {"blk": blk + 50, "biased": False, "time": date(2024, 1, 3 + i)},
            ]
        else:
            nonces = [
                {"blk": blk, "biased": True},
                {"blk": blk + 50, "biased": False},
            ]
        recs.append(_record(f"{i:040x}", "zero-prefix", 192, nonces))
    return recs


def test_render_height_axis_writes_png_and_pdf(tmp_path) -> None:
    records = _bitcoin_records()
    written = plot.render_chain(
        records,
        chain_display="Bitcoin",
        height_bin=1_000,
        out_stem=str(tmp_path / "scatter-bitcoin"),
        source="bitcoin",
        axis="height",
    )
    assert {pathlib.Path(w).suffix for w in written} == {".png", ".pdf"}
    for w in written:
        p = pathlib.Path(w)
        assert p.is_file() and p.stat().st_size > 0


def test_render_time_axis_writes_png_and_pdf(tmp_path) -> None:
    records = _bitcoin_records(time=True)
    written = plot.render_chain(
        records,
        chain_display="Bitcoin",
        height_bin=1_000,
        out_stem=str(tmp_path / "scatter-bitcoin"),
        source="bitcoin",
        axis="time",
        time_bin_days=7,
    )
    assert {pathlib.Path(w).suffix for w in written} == {".png", ".pdf"}
    for w in written:
        p = pathlib.Path(w)
        assert p.is_file() and p.stat().st_size > 0


def test_render_empty_records_writes_nothing(tmp_path) -> None:
    written = plot.render_chain(
        [],
        chain_display="Bitcoin",
        height_bin=1_000,
        out_stem=str(tmp_path / "scatter-bitcoin"),
        source="bitcoin",
        axis="height",
    )
    assert written == []
