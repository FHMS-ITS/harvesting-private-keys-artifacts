import pytest

from analysis.funds.__main__ import build_parser
from analysis.funds.config import (
    DEFAULT_COINGECKO_BASE_URL,
    DEFAULT_ESPLORA_URL,
    DEFAULT_SOLANA_RPC_URL,
    FundsConfig,
)
from analysis.funds.errors import InvalidConfigError, MissingEndpointError

_CARDANO_DBSYNC_ENV = "BN_CARDANO_DBSYNC_URL"

_ALL_ENV = (
    "BN_ERIGON_ETHEREUM_URL",
    "BN_ERIGON_GNOSIS_URL",
    "BN_ERIGON_POLYGON_URL",
    "BN_ERIGON_BSC_URL",
    "BN_ESPLORA_URL",
    "BN_COINGECKO_BASE_URL",
    "BN_COINGECKO_API_KEY",
    "BN_ERIGON_TRACE_NAMESPACE",
    "BN_PG_URL",
    "BN_SOLANA_RPC_URL",
    "BN_CARDANO_DBSYNC_URL",
)


@pytest.fixture(autouse=True)
def _clear_env(monkeypatch):
    for key in _ALL_ENV:
        monkeypatch.delenv(key, raising=False)


def _config(*argv: str) -> FundsConfig:
    return FundsConfig.from_args(build_parser().parse_args(list(argv)))


def test_coingecko_base_url_defaults_to_public_api():
    assert _config("bitcoin").coingecko_base_url == "https://api.coingecko.com/api/v3"


def test_coingecko_url_flag_wins_over_env(monkeypatch):
    monkeypatch.setenv("BN_COINGECKO_BASE_URL", "https://env.example/api/v3")
    cfg = _config("bitcoin", "--coingecko-url", "https://flag.example/api/v3")
    assert cfg.coingecko_base_url == "https://flag.example/api/v3"


def test_coingecko_env_wins_over_default(monkeypatch):
    monkeypatch.setenv("BN_COINGECKO_BASE_URL", "https://pro-api.coingecko.com/api/v3")
    assert _config("bitcoin").coingecko_base_url == "https://pro-api.coingecko.com/api/v3"


def test_blank_coingecko_env_falls_to_default(monkeypatch):
    monkeypatch.setenv("BN_COINGECKO_BASE_URL", "   ")
    assert _config("bitcoin").coingecko_base_url == DEFAULT_COINGECKO_BASE_URL


def test_coingecko_api_key_optional():
    assert _config("bitcoin").coingecko_api_key is None


def test_blank_coingecko_api_key_is_none(monkeypatch):
    monkeypatch.setenv("BN_COINGECKO_API_KEY", "")
    assert _config("bitcoin").coingecko_api_key is None


def test_coingecko_api_key_from_env(monkeypatch):
    monkeypatch.setenv("BN_COINGECKO_API_KEY", "cg-demo-key")
    assert _config("bitcoin").coingecko_api_key == "cg-demo-key"


def test_esplora_url_defaults_to_loopback():
    assert _config("bitcoin").esplora_url == "http://127.0.0.1:3000"
    assert DEFAULT_ESPLORA_URL == "http://127.0.0.1:3000"


def test_esplora_url_flag_wins_over_env(monkeypatch):
    monkeypatch.setenv("BN_ESPLORA_URL", "http://env:3000")
    cfg = _config("bitcoin", "--esplora-url", "http://flag:3000")
    assert cfg.esplora_url == "http://flag:3000"


def test_esplora_url_env_wins_over_default(monkeypatch):
    monkeypatch.setenv("BN_ESPLORA_URL", "http://esplora.internal:3000")
    assert _config("bitcoin").esplora_url == "http://esplora.internal:3000"


def test_erigon_url_flag_wins_over_env(monkeypatch):
    monkeypatch.setenv("BN_ERIGON_ETHEREUM_URL", "http://env-node:8545")
    cfg = _config("ethereum", "--erigon-url", "http://flag-node:8545")
    assert cfg.erigon_url_for("ethereum") == "http://flag-node:8545"


@pytest.mark.parametrize(
    ("chain", "env_key"),
    [
        ("ethereum", "BN_ERIGON_ETHEREUM_URL"),
        ("gnosis", "BN_ERIGON_GNOSIS_URL"),
        ("polygon", "BN_ERIGON_POLYGON_URL"),
        ("bsc", "BN_ERIGON_BSC_URL"),
    ],
)
def test_erigon_url_falls_back_to_chain_env(monkeypatch, chain, env_key):
    monkeypatch.setenv(env_key, f"http://{chain}-node:8545")
    assert _config(chain).erigon_url_for(chain) == f"http://{chain}-node:8545"


def test_erigon_urls_only_configured_chains(monkeypatch):
    monkeypatch.setenv("BN_ERIGON_ETHEREUM_URL", "http://localhost:8545")
    monkeypatch.setenv("BN_ERIGON_GNOSIS_URL", "   ")
    cfg = _config("ethereum")
    assert cfg.erigon_urls == {"ethereum": "http://localhost:8545"}
    assert "gnosis" not in cfg.erigon_urls


def test_erigon_url_unset_fails_loud_naming_flag_and_env():
    with pytest.raises(MissingEndpointError) as exc:
        _config("polygon").erigon_url_for("polygon")
    msg = str(exc.value)
    assert "polygon" in msg
    assert "--erigon-url" in msg
    assert "BN_ERIGON_POLYGON_URL" in msg


def test_erigon_url_for_unknown_chain_fails_loud():
    with pytest.raises(MissingEndpointError, match="unknown EVM chain"):
        _config("ethereum").erigon_url_for("dogecoin")


def test_pg_url_defaults_to_compose_dsn():
    args = build_parser().parse_args(["bitcoin"])
    assert args.pg_url == "postgres://biased_nonces:biased_nonces@127.0.0.1:5432/biased_nonces"


def test_pg_url_env_wins_over_default(monkeypatch):
    monkeypatch.setenv("BN_PG_URL", "postgres://env-host/db")
    assert build_parser().parse_args(["bitcoin"]).pg_url == "postgres://env-host/db"


def test_pg_url_flag_wins_over_env(monkeypatch):
    monkeypatch.setenv("BN_PG_URL", "postgres://env-host/db")
    args = build_parser().parse_args(["bitcoin", "--pg-url", "postgres://flag-host/db"])
    assert args.pg_url == "postgres://flag-host/db"


def test_solana_rpc_url_defaults_to_loopback_archive():
    assert _config("bitcoin").solana_rpc_url == "http://127.0.0.1:8899"


def test_solana_rpc_url_flag_wins_over_env(monkeypatch):
    monkeypatch.setenv("BN_SOLANA_RPC_URL", "http://env-node:8899")
    cfg = _config("bitcoin", "--solana-rpc-url", "http://flag-node:8899")
    assert cfg.solana_rpc_url == "http://flag-node:8899"


def test_solana_rpc_url_env_wins_over_default(monkeypatch):
    monkeypatch.setenv("BN_SOLANA_RPC_URL", "http://archive.internal:8899")
    assert _config("bitcoin").solana_rpc_url == "http://archive.internal:8899"


def test_blank_solana_env_falls_to_default(monkeypatch):
    monkeypatch.setenv("BN_SOLANA_RPC_URL", "   ")
    assert _config("bitcoin").solana_rpc_url == DEFAULT_SOLANA_RPC_URL


def test_cardano_dbsync_url_flag_wins_over_env(monkeypatch):
    monkeypatch.setenv(_CARDANO_DBSYNC_ENV, "postgresql://env/dbsync")
    cfg = _config("cardano", "--cardano-dbsync-url", "postgresql://flag/dbsync")
    assert cfg.cardano_dbsync_url() == "postgresql://flag/dbsync"


def test_cardano_dbsync_url_falls_back_to_env(monkeypatch):
    monkeypatch.setenv(_CARDANO_DBSYNC_ENV, "postgresql://env/dbsync")
    assert _config("cardano").cardano_dbsync_url() == "postgresql://env/dbsync"


def test_cardano_dbsync_url_unset_fails_loud_naming_flag_and_env():
    with pytest.raises(MissingEndpointError) as exc:
        _config("cardano").cardano_dbsync_url()
    msg = str(exc.value)
    assert "--cardano-dbsync-url" in msg and _CARDANO_DBSYNC_ENV in msg


def test_blank_cardano_dbsync_env_counts_as_unset(monkeypatch):
    monkeypatch.setenv(_CARDANO_DBSYNC_ENV, "   ")
    with pytest.raises(MissingEndpointError):
        _config("cardano").cardano_dbsync_url()


@pytest.mark.parametrize("namespace", ["ots", "trace"])
def test_trace_namespace_override_accepted(monkeypatch, namespace):
    monkeypatch.setenv("BN_ERIGON_TRACE_NAMESPACE", namespace)
    assert _config("ethereum").trace_namespace_override == namespace


def test_trace_namespace_override_unknown_fails_loud(monkeypatch):
    monkeypatch.setenv("BN_ERIGON_TRACE_NAMESPACE", "debug")
    with pytest.raises(InvalidConfigError, match="BN_ERIGON_TRACE_NAMESPACE"):
        _config("ethereum")


def test_trace_namespace_override_unset_is_none():
    assert _config("ethereum").trace_namespace_override is None


def test_solana_snapshot_path_none_by_default():
    assert _config("solana").solana_snapshot_path is None


def test_solana_snapshot_flag_selects_snapshot_mode():
    cfg = _config("solana", "--solana-snapshot", "/data/solana-balances-9.sqlite")
    assert cfg.solana_snapshot_path == "/data/solana-balances-9.sqlite"


def test_solana_snapshot_env_used_when_flag_absent(monkeypatch):
    monkeypatch.setenv("BN_SOLANA_SNAPSHOT", "/env/solana-balances-1.sqlite")
    assert _config("solana").solana_snapshot_path == "/env/solana-balances-1.sqlite"


def test_solana_snapshot_flag_wins_over_env(monkeypatch):
    monkeypatch.setenv("BN_SOLANA_SNAPSHOT", "/env/x.sqlite")
    cfg = _config("solana", "--solana-snapshot", "/flag/y.sqlite")
    assert cfg.solana_snapshot_path == "/flag/y.sqlite"


def test_frozen_dataclass():
    cfg = _config("bitcoin")
    with pytest.raises((AttributeError, TypeError)):
        cfg.coingecko_base_url = "http://evil"  # type: ignore[misc]
