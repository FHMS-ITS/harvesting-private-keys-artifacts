#!/usr/bin/env python3

from __future__ import annotations

import argparse
import os
import secrets
import socket
import string
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV = REPO_ROOT / ".env"

ASSUME_YES = False


def ask(prompt: str, default: str = "") -> str:
    if ASSUME_YES:
        print(f"  {prompt} (accepted)")
        return default
    suffix = f" [{default}]" if default else ""
    try:
        reply = input(f"  {prompt}{suffix}: ").strip()
    except EOFError:
        reply = ""
    return reply or default


def ask_required(prompt: str) -> str:
    if ASSUME_YES:
        sys.exit(
            f"  -y: no value to accept for '{prompt}' — supply it via the source "
            f".env (run on a box that has one), or drop -y"
        )
    while True:
        try:
            reply = input(f"  {prompt}: ").strip()
        except EOFError:
            sys.exit(f"  aborted: '{prompt}' is required")
        if reply:
            return reply
        print("    (required — no default)", file=sys.stderr)


def ask_or_require(prompt: str, default: str) -> str:
    return ask(prompt, default) if default else ask_required(prompt)


def confirm(question: str) -> bool:
    if ASSUME_YES:
        return True
    try:
        return input(f"  {question} [y/N]: ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def load_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        values[key.strip()] = val.strip()
    return values


def write_env(content: str, path: Path) -> None:
    path.write_text(content)
    path.chmod(0o600)


def detect_ram_gb() -> int | None:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // (1024 * 1024)
    except OSError:
        pass
    return None


def gen_secret() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(32))


def controller_env(v: dict[str, str]) -> str:
    return f"""\
COMPOSE_PROFILES=controller

DATA_DIR={v["DATA_DIR"]}
FILES_DIR={v["FILES_DIR"]}
BIND_ADDR={v["BIND_ADDR"]}

POSTGRES_VERSION=18.4
POSTGRES_USER={v["POSTGRES_USER"]}
POSTGRES_PASSWORD={v["POSTGRES_PASSWORD"]}
POSTGRES_DATABASE={v["POSTGRES_DATABASE"]}
POSTGRES_HOST_PORT={v["POSTGRES_HOST_PORT"]}
PG_MAX_CONNECTIONS={v["PG_MAX_CONNECTIONS"]}
PG_MAX_LOCKS_PER_TX={v["PG_MAX_LOCKS_PER_TX"]}
PG_SHARED_BUFFERS={v["PG_SHARED_BUFFERS"]}
PG_EFFECTIVE_CACHE_SIZE={v["PG_EFFECTIVE_CACHE_SIZE"]}
PG_MAINTENANCE_WORK_MEM={v["PG_MAINTENANCE_WORK_MEM"]}
PG_MAX_WAL_SIZE={v["PG_MAX_WAL_SIZE"]}
PG_FULL_PAGE_WRITES=on
PG_WAL_INIT_ZERO=off
PG_WAL_RECYCLE=off
PG_IDLE_IN_TX_TIMEOUT=120s
PG_AUTOVACUUM_MAX_WORKERS=6
PG_AUTOVACUUM_COST_LIMIT=2000
PG_AUTOVACUUM_WORK_MEM=2GB

RABBITMQ_VERSION=4.3.2-management
RABBITMQ_USER={v["RABBITMQ_USER"]}
RABBITMQ_PASSWORD={v["RABBITMQ_PASSWORD"]}
RABBITMQ_AMQP_HOST_PORT={v["RABBITMQ_AMQP_HOST_PORT"]}
RABBITMQ_MGMT_HOST_PORT=15672

CLICKHOUSE_VERSION=24.8
CLICKHOUSE_USER={v["CLICKHOUSE_USER"]}
CLICKHOUSE_PASSWORD={v["CLICKHOUSE_PASSWORD"]}
CLICKHOUSE_DATABASE={v["CLICKHOUSE_DATABASE"]}
CLICKHOUSE_TCP_HOST_PORT=9000
CLICKHOUSE_HTTP_HOST_PORT=8123

BN_API_GRPC_HOST_PORT=50051

BN_ATTACK_PARAMS_SOURCE=config

BN_SMALL_NONCE_MAX_BITS=24

SMALL_NONCE_BLOOM_DIR=./data/small-nonce-bloom

BN_LIVE_SLIDE_JOB_TARGET_MS=120000
BN_LIVE_SLIDE_MAX_EMBEDDED_SIGS=600000

BN_SCHEDULE_CONCURRENCY=4

BN_SCHEDULE_PUBLISH_CONFIRM=true
BN_SCHEDULE_CAP_GATE_MSGS=2000

BN_SCHEDULE_DISPATCH_REPLICAS=4

BN_SCHEDULE_CLAIM_BATCH=64

BN_SCHEDULE_BATCH=1000

BN_SCHEDULE_JOBS_PER_MESSAGE=32

BN_SCHEDULE_BATCH_TARGET_MS=0

BN_SCHEDULE_LEASE=30s

BN_SCHEDULE_MIN_POLL_INTERVAL=100ms

BN_QUEUE_SHARDS={v["BN_QUEUE_SHARDS"]}

BN_INGEST_SHARDS={v["BN_INGEST_SHARDS"]}

BN_RESULT_HANDLER_REPLICAS=1

BN_MAINTENANCE_VACUUM_INTERVAL=5s

PROMETHEUS_VERSION=v2.55.1
PROMETHEUS_HOST_PORT=9090
NODE_EXPORTER_VERSION=v1.8.2
GRAFANA_VERSION=11.4.0
GRAFANA_USER={v["GRAFANA_USER"]}
GRAFANA_PASSWORD={v["GRAFANA_PASSWORD"]}
GRAFANA_HOST_PORT={v["GRAFANA_HOST_PORT"]}
"""


def worker_env(v: dict[str, str]) -> str:
    return f"""\
COMPOSE_PROFILES=worker

DATA_DIR={v["DATA_DIR"]}

CONTROLLER_HOST={v["CONTROLLER_HOST"]}

RABBITMQ_VERSION=4.3.2-management
RABBITMQ_USER={v["RABBITMQ_USER"]}
RABBITMQ_PASSWORD={v["RABBITMQ_PASSWORD"]}
RABBITMQ_AMQP_HOST_PORT={v["RABBITMQ_AMQP_HOST_PORT"]}

PROMETHEUS_VERSION=v2.55.1
NODE_EXPORTER_VERSION=v1.8.2
HOST_LABEL={v["HOST_LABEL"]}
DOCKER_SOCK=${{DOCKER_HOST:+${{XDG_RUNTIME_DIR}}/docker.sock}}
ATTACK_WORKER_MEMORY={v["ATTACK_WORKER_MEMORY"]}
BN_PREFETCH={v["BN_PREFETCH"]}

BN_QUEUE_SHARDS={v["BN_QUEUE_SHARDS"]}
"""


def run_controller(out_path: Path) -> None:
    v: dict[str, str] = {}

    print("Backend credentials")
    v["POSTGRES_USER"] = ask("PostgreSQL user", "biased_nonces")
    v["POSTGRES_DATABASE"] = ask("PostgreSQL database", "biased_nonces")
    v["POSTGRES_HOST_PORT"] = ask("PostgreSQL host port", "5432")
    v["RABBITMQ_USER"] = ask("RabbitMQ user", "biased_nonces")
    v["RABBITMQ_AMQP_HOST_PORT"] = ask("RabbitMQ AMQP port", "5672")
    v["CLICKHOUSE_USER"] = ask("ClickHouse user (attempts ledger)", "bn")
    v["CLICKHOUSE_DATABASE"] = ask("ClickHouse database", "bn")
    v["POSTGRES_PASSWORD"] = gen_secret()
    v["RABBITMQ_PASSWORD"] = gen_secret()
    v["CLICKHOUSE_PASSWORD"] = gen_secret()
    print()
    print("  Generated secrets (also written to the env file, mode 600):")
    print(f"    POSTGRES_PASSWORD={v['POSTGRES_PASSWORD']}")
    print(f"    RABBITMQ_PASSWORD={v['RABBITMQ_PASSWORD']}")
    print(f"    CLICKHOUSE_PASSWORD={v['CLICKHOUSE_PASSWORD']}")
    print("  On this host you can now run `setup-env.py worker .env.worker` to pre-fill")
    print("  these into a worker env, then copy it to each worker box.")
    print()

    print("Storage")
    v["DATA_DIR"] = ask_required(
        "Bind-mount root for PG/RabbitMQ/Prometheus/Grafana state (DATA_DIR)"
    )
    v["FILES_DIR"] = ask(
        "Dir the backfill/scan one-shots read msgpack from (FILES_DIR, mounted at /files)",
        "./.scratch",
    )
    print()

    print("Networking")
    print("  BIND_ADDR is the interface the fleet-facing ports publish on: the data")
    print("  plane (PG/RabbitMQ) the workers dial and the ingest gRPC (api 50051)")
    print("  the extractors dial. Single-host/all-in-one: keep 127.0.0.1. Multi-host:")
    print("  set it to the LAN IP the worker/extractor hosts reach.")
    v["BIND_ADDR"] = ask("BIND_ADDR", "127.0.0.1")
    if v["BIND_ADDR"] == "127.0.0.1":
        print("  -> loopback only. Remote workers/extractors cannot reach this")
        print("     controller; run the worker via docker-compose.worker-local.yml on")
        print("     this same host, or re-run with a LAN IP for a multi-host fleet.")
    else:
        print(f"  -> firewall 5432/5672/50051 on {v['BIND_ADDR']} to the fleet hosts only.")
    print()

    print("PostgreSQL sizing")
    ram_gb = detect_ram_gb()
    if ram_gb is not None and ram_gb >= 4:
        sb_default, ecs_default = f"{ram_gb // 4}GB", f"{ram_gb * 3 // 5}GB"
        print(
            f"  detected {ram_gb}GB RAM -> suggesting "
            f"shared_buffers={sb_default}, effective_cache_size={ecs_default}"
        )
    else:
        sb_default, ecs_default = "96GB", "1200GB"
        print("  could not size from RAM -> using the full-fleet defaults (need a ~1.5TB box)")
    v["PG_SHARED_BUFFERS"] = ask("shared_buffers", sb_default)
    v["PG_EFFECTIVE_CACHE_SIZE"] = ask("effective_cache_size", ecs_default)
    v["PG_MAX_CONNECTIONS"] = ask("max_connections (Go I/O plane only; workers hold none)", "300")
    v["PG_MAX_LOCKS_PER_TX"] = ask("max_locks_per_transaction (fast-path lock slots; 1024 keeps dispatch's 64-partition bn.keys lockset in fast-path)", "1024")
    v["PG_MAINTENANCE_WORK_MEM"] = ask("maintenance_work_mem", "64GB")
    v["PG_MAX_WAL_SIZE"] = ask("max_wal_size", "128GB")
    print()

    print("Observability")
    v["GRAFANA_USER"] = ask("Grafana admin user", "admin")
    v["GRAFANA_HOST_PORT"] = ask("Grafana host port", "3000")
    v["GRAFANA_PASSWORD"] = gen_secret()
    print("  Generated Grafana admin password (loopback-only; reach via SSH tunnel):")
    print(f"    GRAFANA_PASSWORD={v['GRAFANA_PASSWORD']}")
    print()

    print("Fleet queue sharding")
    print("  BN_QUEUE_SHARDS (N) splits attack.scheduled/attack.result into N classic queues")
    print("  so the delivery ceiling scales with N. It MUST equal the workers'")
    print("  BN_QUEUE_SHARDS (the worker setup pre-fills it from this env). 1 = single queue;")
    print("  raise via the consumers-first rollout in the operator runbook.")
    v["BN_QUEUE_SHARDS"] = ask("Fleet-facing queue shards N", "1")
    print()

    print("Ingest queue sharding")
    print("  BN_INGEST_SHARDS (N) splits sig.ingest into N classic queues so the broker's")
    print("  accept/confirm ceiling scales with N. ONE ingest worker consumes all shards.")
    print("  Change via the drain-first cutover (operator runbook). Default 8.")
    v["BN_INGEST_SHARDS"] = ask("Ingest queue shards N", "8")
    print()

    write_env(controller_env(v), out_path)
    print()
    print(f"Wrote {out_path} (controller, mode 600).")
    print("Next:")
    print("  docker compose --profile controller up -d postgres rabbitmq clickhouse")
    print("  docker compose --profile controller run --rm bn-migrate                # PostgreSQL")
    print("  docker compose --profile controller run --rm bn-migrate migrate-ch up  # ClickHouse")
    print("  docker compose --profile controller up -d")


def run_worker(out_path: Path, source: dict[str, str]) -> None:
    v: dict[str, str] = {}

    print("Backend credentials")
    if source:
        print(f"  Pre-filled from {DEFAULT_ENV} — Enter accepts each (the worker must")
        print("  use the controller's credentials).")
    else:
        print("  No defaults — these MUST match the controller's .env (the worker")
        print("  authenticates with them). Paste the secrets the controller printed.")
    v["RABBITMQ_USER"] = ask_or_require("RabbitMQ user", source.get("RABBITMQ_USER", ""))
    v["RABBITMQ_PASSWORD"] = ask_or_require("RabbitMQ password", source.get("RABBITMQ_PASSWORD", ""))
    v["RABBITMQ_AMQP_HOST_PORT"] = ask("RabbitMQ AMQP port", source.get("RABBITMQ_AMQP_HOST_PORT", "5672"))
    print()

    print("Controller address")
    print("  CONTROLLER_HOST is the controller's reachable address — its BIND_ADDR")
    print("  (a LAN IP or DNS name). The worker builds its AMQP URL from it.")
    host_default = source.get("CONTROLLER_HOST", "")
    if not host_default and source.get("BIND_ADDR", "") not in ("", "127.0.0.1"):
        host_default = source["BIND_ADDR"]
    v["CONTROLLER_HOST"] = ask_or_require("CONTROLLER_HOST (controller LAN IP / hostname)", host_default)
    print()

    print("Worker tuning")
    v["ATTACK_WORKER_MEMORY"] = ask("Per-worker-container memory cap", source.get("ATTACK_WORKER_MEMORY", "5G"))
    v["BN_PREFETCH"] = ask("AMQP consumer prefetch (2 = default: one in-flight + one buffered; keep small 2-3)", source.get("BN_PREFETCH", "2"))
    v["BN_QUEUE_SHARDS"] = ask("Fleet-facing queue shards N (1 = single queue; raise to scale the delivery ceiling)", source.get("BN_QUEUE_SHARDS", "1"))
    v["HOST_LABEL"] = ask("Host label (tags this box's metrics)", socket.gethostname())
    print()

    v["DATA_DIR"] = "/srv/biased-nonces"

    write_env(worker_env(v), out_path)
    print()
    print(f"Wrote {out_path} (worker, mode 600).")
    print("Copy it to each worker box as its .env, then:")
    print("  docker compose --profile worker build")
    print("  docker compose --profile worker up -d --scale attack-worker=$(nproc)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate the docker-compose .env for one host role.",
        epilog=(
            "controller: PostgreSQL + RabbitMQ + the four bn-* services + "
            "Prometheus/Grafana. worker: an attack-worker host pointing at a controller."
        ),
    )
    parser.add_argument("role", choices=("controller", "worker"))
    parser.add_argument(
        "output",
        nargs="?",
        default=None,
        help="output env file (default: <repo root>/.env)",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="non-interactive: accept every default / pre-filled value (and "
        "overwrite an existing file, with a backup). Required fields with no "
        "default — a fresh worker's credentials — must then come from an existing "
        "source .env, else it errors.",
    )
    args = parser.parse_args()
    global ASSUME_YES
    ASSUME_YES = args.yes
    role: str = args.role
    out_path = Path(args.output).expanduser() if args.output else DEFAULT_ENV

    source = load_env(DEFAULT_ENV) if role == "worker" else {}

    os.umask(0o077)

    if out_path.exists():
        print(f"An env file already exists at {out_path}")
        if not confirm("Overwrite it (a backup goes to <name>.bak)?"):
            sys.exit("Aborted.")
        backup = out_path.parent / f"{out_path.name}.bak"
        backup.write_bytes(out_path.read_bytes())
        print(f"  backed up -> {backup}")

    print()
    hint = "Accepting all defaults (-y)." if ASSUME_YES else "Press Enter to accept a default."
    print(f"Generating {out_path} for the '{role}' role. {hint}")
    print()

    if role == "controller":
        run_controller(out_path)
    else:
        run_worker(out_path, source)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nAborted.")
