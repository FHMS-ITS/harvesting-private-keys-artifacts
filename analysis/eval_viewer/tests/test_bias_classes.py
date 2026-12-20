from __future__ import annotations

from analysis.classification.classify import (
    COMMON,
    DUPLICATE_NONCE,
    K_EQUAL_D,
    K_EQUAL_QX,
    K_EQUAL_QY,
    NONCE_IS_HASH,
    OFFSET,
    PREFIX,
    SHARED_NONCE,
    SMALL_NONCE,
    SUFFIX,
    UNKNOWN,
    ZERO,
)
from analysis.eval_viewer.app import _BIAS_CLASSES


def test_bias_classes_cover_every_classifier_output() -> None:
    hnp = {f"{t}-{p}" for t in (ZERO, COMMON) for p in (PREFIX, SUFFIX, OFFSET)}
    degenerate = {
        SMALL_NONCE,
        SHARED_NONCE,
        DUPLICATE_NONCE,
        NONCE_IS_HASH,
        K_EQUAL_D,
        K_EQUAL_QX,
        K_EQUAL_QY,
    }
    expected = hnp | degenerate | {UNKNOWN}
    missing = expected - set(_BIAS_CLASSES)
    assert not missing, f"_BIAS_CLASSES omits classifier outputs (ui.select would 500): {missing}"


def test_bias_classes_has_no_duplicates() -> None:
    assert len(_BIAS_CLASSES) == len(set(_BIAS_CLASSES))
