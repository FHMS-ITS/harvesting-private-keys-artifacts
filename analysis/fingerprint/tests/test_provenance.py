from __future__ import annotations

import pytest

from analysis.fingerprint import provenance
from analysis.fingerprint.provenance import _Break


def _brk(source: str, offset: int | None) -> _Break:
    return _Break(source=source, offset=offset, window=(object(),))


def test_scanning_window_only_selects_keys_whose_every_break_is_nonzero_offset() -> None:
    by_pk = {
        b"A": [_brk("s1", 5)],
        b"B": [_brk("s1", 0)],
        b"C": [_brk("s1", 5), _brk("s2", 0)],
        b"D": [_brk("s1", None)],
        b"E": [_brk("s1", 3), _brk("s2", 7)],
    }
    assert provenance._scanning_window_only(by_pk) == {b"A", b"E"}


def test_verified_counts_only_keys_whose_every_break_is_unbiased(monkeypatch) -> None:
    by_pk = {b"A": [_brk("s1", 5)], b"E": [_brk("s1", 3), _brk("s2", 7)]}
    only = {b"A", b"E"}

    def fake_break(pg, dash, pubkey, brk, normalized):
        return "biased pre-window" if pubkey == b"E" and brk.source == "s2" else None

    monkeypatch.setattr(provenance, "_verify_break", fake_break)
    monkeypatch.setattr(provenance, "_normalized_by_source", lambda pg: {})

    verified, warnings = provenance._verify_scanning_window_only(None, None, only, by_pk)

    assert verified == {b"A"}
    assert len(warnings) == 1 and "biased pre-window" in warnings[0]


def test_verify_break_fails_loud_on_unregistered_source(monkeypatch) -> None:
    brk = _brk("ghost-source", 5)
    monkeypatch.setattr(provenance, "_scope_key", lambda *_: (1, "secp256k1", 1, b"\x11" * 32))
    monkeypatch.setattr(provenance, "_winning_bias", lambda *_: object())
    monkeypatch.setattr(provenance, "_oldest_window_sigs", lambda *_: [(b"", b"", b"")])

    with pytest.raises(ValueError, match="not a registered source"):
        provenance._verify_break(None, None, b"PK", brk, normalized={})
