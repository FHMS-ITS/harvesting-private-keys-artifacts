import argparse
import os
from dataclasses import dataclass

from analysis.funds.errors import InvalidConfigError, MissingEndpointError

_ERIGON_ENV_BY_CHAIN: dict[str, str] = {
    "ethereum": "BN_ERIGON_ETHEREUM_URL",
    "gnosis": "BN_ERIGON_GNOSIS_URL",
    "polygon": "BN_ERIGON_POLYGON_URL",
    "bsc": "BN_ERIGON_BSC_URL",
}

COINGECKO_BASE_URL_ENV = "BN_COINGECKO_BASE_URL"
PG_URL_ENV = "BN_PG_URL"
SOLANA_RPC_URL_ENV = "BN_SOLANA_RPC_URL"
SOLANA_SNAPSHOT_ENV = "BN_SOLANA_SNAPSHOT"
CARDANO_DBSYNC_URL_ENV = "BN_CARDANO_DBSYNC_URL"
ORD_URL_ENV = "BN_ORD_URL"
ESPLORA_URL_ENV = "BN_ESPLORA_URL"
_COINGECKO_API_KEY_ENV = "BN_COINGECKO_API_KEY"
_TRACE_NAMESPACE_ENV = "BN_ERIGON_TRACE_NAMESPACE"

DEFAULT_COINGECKO_BASE_URL = "https://api.coingecko.com/api/v3"

DEFAULT_PG_URL = "postgres://biased_nonces:biased_nonces@127.0.0.1:5432/biased_nonces"

DEFAULT_SOLANA_RPC_URL = "http://127.0.0.1:8899"

DEFAULT_ORD_URL = "http://127.0.0.1:80"

DEFAULT_ESPLORA_URL = "http://127.0.0.1:3000"

_VALID_TRACE_NAMESPACES = frozenset({"ots", "trace"})


def _env_or_none(key: str) -> str | None:
    value = os.environ.get(key)
    if value is None:
        return None
    return value.strip() or None


def env_default(key: str, fallback: str) -> str:
    return _env_or_none(key) or fallback


@dataclass(frozen=True)
class FundsConfig:
    erigon_urls: dict[str, str]
    erigon_url_override: str | None
    coingecko_base_url: str
    coingecko_api_key: str | None
    solana_rpc_url: str
    solana_snapshot_path: str | None
    cardano_dbsync_url_value: str | None
    ord_url: str
    esplora_url: str
    trace_namespace_override: str | None

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "FundsConfig":
        return cls(
            erigon_urls={
                chain: url
                for chain, env_key in _ERIGON_ENV_BY_CHAIN.items()
                if (url := _env_or_none(env_key)) is not None
            },
            erigon_url_override=args.erigon_url,
            coingecko_base_url=args.coingecko_url,
            coingecko_api_key=_env_or_none(_COINGECKO_API_KEY_ENV),
            solana_rpc_url=args.solana_rpc_url,
            solana_snapshot_path=(
                (args.solana_snapshot or "").strip() or _env_or_none(SOLANA_SNAPSHOT_ENV)
            ),
            cardano_dbsync_url_value=(
                (args.cardano_dbsync_url or "").strip() or _env_or_none(CARDANO_DBSYNC_URL_ENV)
            ),
            ord_url=args.ord_url,
            esplora_url=args.esplora_url,
            trace_namespace_override=cls._parse_trace_namespace(_env_or_none(_TRACE_NAMESPACE_ENV)),
        )

    @staticmethod
    def _parse_trace_namespace(raw: str | None) -> str | None:
        if raw is None:
            return None
        if raw not in _VALID_TRACE_NAMESPACES:
            valid = ", ".join(sorted(_VALID_TRACE_NAMESPACES))
            raise InvalidConfigError(
                f"{_TRACE_NAMESPACE_ENV} must be one of {{{valid}}}, got {raw!r}",
            )
        return raw

    def erigon_url_for(self, chain: str) -> str:
        if self.erigon_url_override is not None:
            return self.erigon_url_override
        url = self.erigon_urls.get(chain)
        if url is not None:
            return url
        env_key = _ERIGON_ENV_BY_CHAIN.get(chain)
        if env_key is None:
            known = ", ".join(sorted(_ERIGON_ENV_BY_CHAIN))
            raise MissingEndpointError(
                f"unknown EVM chain {chain!r}; known chains: {known}",
            )
        raise MissingEndpointError(
            f"no Erigon endpoint for chain {chain!r}: pass --erigon-url or set {env_key}",
        )

    def cardano_dbsync_url(self) -> str:
        if self.cardano_dbsync_url_value is None:
            raise MissingEndpointError(
                "no cardano-db-sync endpoint: pass --cardano-dbsync-url or set "
                f"{CARDANO_DBSYNC_URL_ENV} (a private DB with credentials — no default)",
            )
        return self.cardano_dbsync_url_value
