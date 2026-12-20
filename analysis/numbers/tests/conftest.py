from __future__ import annotations

import pathlib
from collections.abc import Iterator

import psycopg
import pytest
from testcontainers.postgres import PostgresContainer

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
_MIGRATIONS = _REPO_ROOT / "deploy" / "migrations" / "postgres"

_MIGRATION_FILES = [
    "0001_init.sql",
    "0003_attack_params_active_unique.sql",
    "0005_signatures_metadata.sql",
    "0007_eddsa.sql",
    "0010_nonce_reuse.sql",
    "0012_small_nonce.sql",
    "0016_attack_targeting.sql",
    "0023_nonce_is_hash.sql",
    "0025_targeting_window_plan.sql",
    "0026_targeting_window_mode.sql",
    "0038_key_break_class.sql",
    "0040_drop_recoveries_collapse_status.sql",
    "0045_key_break_class_qx_qy.sql",
]


def _apply_migration(conn: psycopg.Connection, path: pathlib.Path) -> None:
    sql = path.read_text(encoding="utf-8")
    up = sql.split("-- +goose Down", 1)[0].replace("-- +goose Up", "")
    result = conn.pgconn.exec_(up.encode())
    if result.error_message:
        raise RuntimeError(f"apply {path.name}: {result.error_message.decode(errors='replace')}")


@pytest.fixture(scope="session")
def pg_url() -> Iterator[str]:
    with PostgresContainer("postgres:16-alpine") as container:
        url = (
            f"postgresql://{container.username}:{container.password}"
            f"@{container.get_container_host_ip()}:{container.get_exposed_port(5432)}"
            f"/{container.dbname}"
        )
        with psycopg.connect(url, autocommit=True) as conn:
            for name in _MIGRATION_FILES:
                _apply_migration(conn, _MIGRATIONS / name)
        yield url


@pytest.fixture
def pg_conn(pg_url: str) -> Iterator[psycopg.Connection]:
    with psycopg.connect(pg_url) as conn:
        yield conn
