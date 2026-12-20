import os

PG_URL_ENV = "BN_PG_URL"


class MissingPgUrlError(RuntimeError):
    pass


def _env_or_none(key: str) -> str | None:
    value = os.environ.get(key)
    if value is None:
        return None
    return value.strip() or None


def require_pg_url(cli_value: str | None) -> str:
    url = (cli_value.strip() if cli_value else None) or _env_or_none(PG_URL_ENV)
    if not url:
        raise MissingPgUrlError(
            "no Postgres DSN: the seeder TRUNCATEs bn.* and never guesses a default — "
            f"pass --pg-url or set {PG_URL_ENV}"
        )
    return url
