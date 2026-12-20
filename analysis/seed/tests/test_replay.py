from __future__ import annotations

import pytest

from analysis.seed import replay

_DEGENERATE_GOLDEN = (
    '{"v":1,"class":3,"curve":1,"algo":1,'
    '"signatures":[{"r":"0a1b","msg_hash":"02c3","orientation":"as_is"}],'
    '"matched_param":{"k_eq_d":true}}'
)
_HNP_GOLDEN = (
    '{"v":1,"class":1,"curve":1,"algo":1,'
    '"signatures":[{"r":"aa","msg_hash":"bb","orientation":"as_is"},'
    '{"r":"cc","msg_hash":"dd","orientation":"negated"}],'
    '"window_offset":0,'
    '"bias":{"bias_type":1,"bias_position":1,"bias_size":7,"signature_count":5,"normalized":false},'
    '"reduction":{"reduction":"bkz","reduction_params":{}}}'
)


def test_degenerate_blob_matches_golden() -> None:
    blob = replay.degenerate_replay(
        replay.CLASS_K_EQUAL_D,
        curve=1,
        algo=1,
        sigs=[
            replay.ReplaySig(
                r=bytes.fromhex("0a1b"), msg_hash=bytes.fromhex("02c3"), orientation=replay.AS_IS
            )
        ],
    )
    assert replay.to_json(blob) == _DEGENERATE_GOLDEN


def test_hnp_blob_matches_golden() -> None:
    blob = replay.hnp_replay(
        curve=1,
        algo=1,
        sigs=[
            replay.ReplaySig(r=b"\xaa", msg_hash=b"\xbb", orientation=replay.AS_IS),
            replay.ReplaySig(r=b"\xcc", msg_hash=b"\xdd", orientation=replay.NEGATED),
        ],
        window_offset=0,
        bias={
            "bias_type": 1,
            "bias_position": 1,
            "bias_size": 7,
            "signature_count": 5,
            "normalized": False,
        },
        reduction={"reduction": "bkz", "reduction_params": {}},
    )
    assert replay.to_json(blob) == _HNP_GOLDEN


def test_ambiguous_orientation_rejected() -> None:
    with pytest.raises(ValueError, match="orientation"):
        replay.degenerate_replay(
            replay.CLASS_INTRA_KEY_REUSE,
            curve=1,
            algo=1,
            sigs=[replay.ReplaySig(r=b"\x01", msg_hash=b"\x02", orientation="ambiguous")],
        )


def test_hnp_class_rejected_as_degenerate() -> None:
    with pytest.raises(ValueError, match="degenerate"):
        replay.degenerate_replay(replay.CLASS_HNP, curve=1, algo=1, sigs=[])
