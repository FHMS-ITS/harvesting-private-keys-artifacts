from __future__ import annotations

from analysis.tables import signature_sources
from analysis.tables.signature_sources import COMPROMISE_LABELS, Row, render_latex

CURVE_CODES = (1, 2, 3, 4, 8)


def _row(source: str, algo: int, *, curves: tuple[bool, ...], swept: bool, attempted: bool) -> Row:
    return Row(
        source=source,
        algo=algo,
        curves=curves,
        window_swept=swept,
        keys=10,
        signatures=100,
        evaluated=5,
        counts=dict.fromkeys(COMPROMISE_LABELS, 0),
        attempted=dict.fromkeys(
            (label for label in COMPROMISE_LABELS if label not in ("NR", "SN", "SS")), attempted
        ),
    )


def _rendered() -> str:
    rows = [
        _row("bitcoin", 1, curves=(True, False, False, False, False), swept=False, attempted=True),
        _row("cardano", 3, curves=(False, False, False, False, True), swept=True, attempted=False),
    ]
    latex, _ = render_latex(rows, CURVE_CODES)
    return latex


def test_curve_marks_are_tikz_not_fontawesome() -> None:
    latex = _rendered()
    assert r"\markfull" in latex
    assert r"\markempty" in latex
    for gone in (r"\faCircle", r"\faCircleO", r"\newcommand{\yes}"):
        assert gone not in latex, gone


def test_stepping_window_keeps_checkmark() -> None:
    latex = _rendered()
    assert r"\newcommand{\swmark}{\checkmark}" in latex
    assert r"\swmark" in latex


def test_compromise_heads_are_written_out() -> None:
    latex = _rendered()
    for head in ("Reuse", "Cross-key", "Single Signature", "Zero Prefix", "Common Offset"):
        assert rf"\chr{{{head}}}" in latex, head
    assert r"\providecommand{\chr}" in latex
    for abbr in ("NR", "SN", "SS", "ZP", "CP", "CO"):
        assert rf"\chr{{{abbr}}}" not in latex, abbr


def test_mark_definitions_are_guarded() -> None:
    assert r"\ifdefined\markfull" in latex_once()


def test_rotated_heads_use_ch() -> None:
    latex = _rendered()
    assert r"\ch{\secp{256k1}}" in latex
    assert r"\ch{Ed25519}" in latex
    assert r"\ch{Stepping Window}" in latex
    assert r"\curvehead" not in latex


def test_sizing_matches_prior_work() -> None:
    latex = _rendered()
    assert r"\scriptsize" in latex
    assert r"\setlength{\tabcolsep}{3pt}" in latex
    assert r"\cmidrule(lr){" in latex


def test_not_attempted_uses_nocover() -> None:
    latex = _rendered()
    assert r"\nocover" in latex
    assert r"\textemdash" not in latex


def latex_once() -> str:
    return _rendered()


def test_preamble_provides_ch_and_nocover() -> None:
    latex = _rendered()
    assert r"\providecommand{\ch}" in latex
    assert r"\providecommand{\nocover}{---}" in latex
    assert signature_sources is not None


def test_data_cells_reference_numbers_tex_macros_not_literals() -> None:
    latex = _rendered()
    assert r"\bitcointotalkeysecdsa" in latex
    assert r"\bitcointotalsigsecdsa" in latex
    assert r"\bitcointotaltwosigkeysecdsa" in latex
    assert r"\cardanototalkeyseddsa" in latex
    assert r"\bitcoinbrokenkeysreuse" in latex
    assert r"\bitcoinbrokenkeyszeroprefix" in latex
    assert r"\cardanobrokenkeysxkey" in latex
    for literal in ("10 &", "100 &", "& 5 &"):
        assert literal not in latex, literal


def test_total_row_uses_distinct_pubkey_macros() -> None:
    latex = _rendered()
    assert r"\totalkeys" in latex
    assert r"\totalsigs" in latex
    assert r"\totaltwosigkeys" in latex
    assert r"\intrakeyreuserecovered" in latex
    assert r"\crosskeyreuserecovered" in latex
    assert r"\singlesigrecovered" in latex
    assert r"\zeroprefixrecovered" in latex
    assert "DISTINCT-PUBKEY count across all sources" in latex
