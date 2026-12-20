from __future__ import annotations

import pytest

from analysis.analyze.errors import NormalizedConflictError, ReplayBlobError
from analysis.analyze.evidence import parse_replay_blob, resolve_normalized
from analysis.classification.classify import AS_IS, CLASS_HNP, NEGATED, WinningWindowSig
from analysis.seed import replay

_R = bytes(range(32))
_H = bytes(range(32, 64))


def _hnp_blob() -> dict:
    return {
        "v": 1,
        "class": CLASS_HNP,
        "curve": 1,
        "algo": 1,
        "signatures": [{"r": _R.hex(), "msg_hash": _H.hex(), "orientation": replay.AS_IS}],
        "window_offset": 0,
        "bias": {
            "bias_type": 1,
            "bias_position": 1,
            "bias_size": 8,
            "signature_count": 1,
            "normalized": False,
        },
        "reduction": {"reduction": "bkz", "reduction_params": {}},
    }


def _degenerate_blob() -> dict:
    return {
        "v": 1,
        "class": replay.CLASS_INTRA_KEY_REUSE,
        "curve": 1,
        "algo": 1,
        "signatures": [{"r": _R.hex(), "msg_hash": _H.hex(), "orientation": replay.AS_IS}],
        "matched_param": {"intra_key_reuse": True},
    }


def test_absent_blob_is_discovery_fallback() -> None:
    assert parse_replay_blob(None, break_class=CLASS_HNP) == ((), None, None)


def test_migration_0038_shaped_hnp_blob_is_discovery_fallback() -> None:
    blob = {
        "v": 1,
        "class": CLASS_HNP,
        "curve": 1,
        "algo": 1,
        "signatures": [{"r": _R.hex(), "msg_hash": _H.hex()}],
    }
    assert parse_replay_blob(blob, break_class=CLASS_HNP) == ((), None, None)


def test_hnp_blob_with_bias_but_malformed_signatures_still_raises() -> None:
    blob = _hnp_blob()
    del blob["signatures"][0]["orientation"]
    with pytest.raises(ReplayBlobError, match="orientation"):
        parse_replay_blob(blob, break_class=CLASS_HNP)


def test_hnp_blob_parses_window_and_provenance() -> None:
    window, provenance, _window_offset = parse_replay_blob(_hnp_blob(), break_class=CLASS_HNP)
    assert window == (WinningWindowSig(r=_R, msg_hash=_H, orientation=AS_IS),)
    assert provenance == {"bias_type": 1, "bias_position": 1, "bias_size": 8}


def test_hnp_blob_parses_window_offset() -> None:
    _window, _provenance, window_offset = parse_replay_blob(_hnp_blob(), break_class=CLASS_HNP)
    assert window_offset == 0


def test_hnp_blob_nonzero_window_offset() -> None:
    blob = _hnp_blob()
    blob["window_offset"] = 7
    _window, _provenance, window_offset = parse_replay_blob(blob, break_class=CLASS_HNP)
    assert window_offset == 7


def test_negated_orientation_survives_round_trip() -> None:
    blob = _hnp_blob()
    blob["signatures"][0]["orientation"] = replay.NEGATED
    window, _, _ = parse_replay_blob(blob, break_class=CLASS_HNP)
    assert window[0].orientation == NEGATED


def test_degenerate_blob_window_empty() -> None:
    assert parse_replay_blob(_degenerate_blob(), break_class=replay.CLASS_INTRA_KEY_REUSE) == (
        (),
        None,
        None,
    )


def test_degenerate_blob_without_orientation_is_window_empty() -> None:
    blob = _degenerate_blob()
    del blob["signatures"][0]["orientation"]
    assert parse_replay_blob(blob, break_class=replay.CLASS_INTRA_KEY_REUSE) == ((), None, None)


def test_wrong_schema_version_raises() -> None:
    blob = _hnp_blob()
    blob["v"] = 2
    with pytest.raises(ReplayBlobError, match="v must be 1"):
        parse_replay_blob(blob, break_class=CLASS_HNP)


def test_class_mismatch_raises() -> None:
    with pytest.raises(ReplayBlobError, match="class"):
        parse_replay_blob(_hnp_blob(), break_class=replay.CLASS_SMALL_NONCE)


def test_missing_bias_is_discovery_fallback() -> None:
    blob = _hnp_blob()
    del blob["bias"]
    assert parse_replay_blob(blob, break_class=CLASS_HNP) == ((), None, None)


def test_incomplete_bias_raises() -> None:
    blob = _hnp_blob()
    del blob["bias"]["bias_size"]
    with pytest.raises(ReplayBlobError, match="bias_size"):
        parse_replay_blob(blob, break_class=CLASS_HNP)


def test_missing_window_offset_is_tolerated() -> None:
    blob = _hnp_blob()
    del blob["window_offset"]
    _window, _provenance, window_offset = parse_replay_blob(blob, break_class=CLASS_HNP)
    assert window_offset is None


def test_wrong_type_window_offset_raises() -> None:
    blob = _hnp_blob()
    blob["window_offset"] = "0"
    with pytest.raises(ReplayBlobError, match="window_offset"):
        parse_replay_blob(blob, break_class=CLASS_HNP)


def test_bad_orientation_raises() -> None:
    blob = _hnp_blob()
    blob["signatures"][0]["orientation"] = "ambiguous"
    with pytest.raises(ReplayBlobError, match="orientation"):
        parse_replay_blob(blob, break_class=CLASS_HNP)


def test_empty_signatures_raises() -> None:
    blob = _hnp_blob()
    blob["signatures"] = []
    with pytest.raises(ReplayBlobError, match="signatures"):
        parse_replay_blob(blob, break_class=CLASS_HNP)


def test_non_hex_r_raises() -> None:
    blob = _hnp_blob()
    blob["signatures"][0]["r"] = "nothex!"
    with pytest.raises(ReplayBlobError, match="hex"):
        parse_replay_blob(blob, break_class=CLASS_HNP)


def test_resolve_normalized_single_source() -> None:
    assert resolve_normalized(["bitcoin"], {"bitcoin": True, "ethereum": False}) is True


def test_resolve_normalized_agreeing_pool() -> None:
    assert (
        resolve_normalized(["bitcoin", "ethereum"], {"bitcoin": False, "ethereum": False}) is False
    )


def test_resolve_normalized_conflict_raises() -> None:
    with pytest.raises(NormalizedConflictError, match="disagree"):
        resolve_normalized(["bitcoin", "ethereum"], {"bitcoin": True, "ethereum": False})


def test_resolve_normalized_missing_source_raises() -> None:
    with pytest.raises(NormalizedConflictError, match="missing"):
        resolve_normalized(["mystery"], {"bitcoin": True})
