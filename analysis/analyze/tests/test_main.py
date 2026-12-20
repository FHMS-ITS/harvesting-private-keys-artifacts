from __future__ import annotations

import os

import pytest

from analysis.analyze.__main__ import _DEFAULT_JOBS, build_parser
from analysis.analyze.config import AnalyzeConfig
from analysis.analyze.errors import AnalyzeError


def test_jobs_defaults_to_a_machine_aware_slice_not_serial() -> None:
    assert _DEFAULT_JOBS >= 1
    assert _DEFAULT_JOBS <= 8
    if (os.cpu_count() or 1) > 1:
        assert _DEFAULT_JOBS > 1
    assert build_parser().parse_args([]).jobs == _DEFAULT_JOBS


def test_jobs_is_overridable() -> None:
    assert build_parser().parse_args(["--jobs", "64"]).jobs == 64


def _cfg(argv: list[str]) -> AnalyzeConfig:
    return AnalyzeConfig.from_args(build_parser().parse_args(argv))


def test_source_algo_curve_default_to_all() -> None:
    cfg = _cfg([])
    assert cfg.sources == ()
    assert cfg.algos == ()
    assert cfg.curves == ()


def test_source_algo_curve_parse_comma_lists_by_name() -> None:
    cfg = _cfg(["--sources", "bitcoin,eth-mainnet", "--algo", "ecdsa", "--curve", "secp256k1"])
    assert cfg.sources == ("bitcoin", "eth-mainnet")
    assert cfg.algos == (1,)
    assert cfg.curves == (1,)


def test_selectors_accept_singular_and_plural_aliases() -> None:
    cfg = _cfg(["--source", "bitcoin", "--algos", "ecdsa,eddsa", "--curves", "secp256k1"])
    assert cfg.sources == ("bitcoin",)
    assert cfg.algos == (1, 3)


def test_unknown_algo_or_curve_name_fails_loud() -> None:
    with pytest.raises(AnalyzeError, match="algo"):
        _cfg(["--algo", "rsa"])
    with pytest.raises(AnalyzeError, match="curve"):
        _cfg(["--curve", "p999"])
