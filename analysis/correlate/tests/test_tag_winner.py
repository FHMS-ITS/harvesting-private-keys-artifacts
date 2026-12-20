from __future__ import annotations

from analysis.correlate.build import _render_target_bits, _tag_scope_winner
from analysis.correlate.store import LeadResult


def _lead(length: int, *, target: str = "cross-field", flipped: bool = False) -> LeadResult:
    return LeadResult(
        flipped=flipped,
        target=target,
        target_input="d",
        nonce_offset_bits=0,
        target_offset_bits=0,
        length_bits=length,
    )


def _vw(marker: int, width: int = 16) -> tuple[bytes, int]:
    nbytes = (width + 7) // 8
    return (marker << (nbytes * 8 - width)).to_bytes(nbytes, "big"), width


def test_only_the_scope_max_lead_is_tagged() -> None:
    winner_vw = _vw(0xBEEF)
    per_sig = [
        ((_lead(20), _vw(0x1111)), (_lead(40), winner_vw)),
        ((_lead(30), _vw(0x2222)),),
    ]

    tagged = _tag_scope_winner(per_sig)

    assert tagged[0][1].target_bits == _render_target_bits(*winner_vw)
    assert tagged[0][0].target_bits is None
    assert tagged[1][0].target_bits is None


def test_tie_break_prefers_lower_ordinal_over_target() -> None:
    winner_vw = _vw(0x0510)
    per_sig = [
        ((_lead(40, target="zzz"), winner_vw),),
        ((_lead(40, target="aaa"), _vw(0x0511)),),
    ]

    tagged = _tag_scope_winner(per_sig)

    assert tagged[0][0].target_bits == _render_target_bits(*winner_vw)
    assert tagged[1][0].target_bits is None


def test_tie_break_prefers_smaller_target_within_a_signature() -> None:
    winner_vw = _vw(0x00A1)
    per_sig = [((_lead(40, target="zzz"), _vw(0x00FF)), (_lead(40, target="aaa"), winner_vw))]

    tagged = _tag_scope_winner(per_sig)

    assert tagged[0][1].target_bits == _render_target_bits(*winner_vw)
    assert tagged[0][0].target_bits is None
