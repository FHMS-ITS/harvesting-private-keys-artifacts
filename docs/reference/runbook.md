# Operator runbook

Day-to-day procedures for running the pipeline. Each section is
self-contained — read top-to-bottom for a procedure, or jump in via
the table of contents.

## Bringing up the controller stack

Generate the controller `.env` first with `scripts/setup-env.py controller` — it
prompts for `DATA_DIR`, `BIND_ADDR` (see the warning below), the `PG_*` sizing
knobs, and the PostgreSQL/RabbitMQ credentials, the surest way to keep the
multi-host wiring consistent. To set the vars by hand instead:

```bash
export DATA_DIR=/srv/biased-nonces
docker compose --profile controller up -d
```

This starts: PostgreSQL (the primary store), ClickHouse (the attempts ledger),
RabbitMQ, the six long-running `bn-*` services, controller-side Prometheus, and Grafana.

!!! note "Automatic: `attack.scheduled` is bounded by `bn-rabbitmq-init`"
    `bn-schedule-dispatch` publishes `attack.scheduled` **transient** (non-persistent) for
    throughput. Transient
    messages are RAM-resident, so **without a byte cap** a dispatcher outrunning the fleet
    piles the backlog into RabbitMQ's memory and trips `vm_memory_high_watermark`,
    blocking **all** publishers — a full-pipeline stall. So a `reject-publish` cap
    bounds the queue: the broker nacks at the limit and the dispatcher backpressures (it
    pauses and leaves axes in `bn.pending_schedule`) instead.

    This cap is **broker state** (Mnesia): it survives a broker restart but **NOT a
    RabbitMQ data-volume wipe**. The `bn-rabbitmq-init` one-shot re-applies it (an
    idempotent `bn ensure-broker-policy`) on **every** controller bring-up, and
    `bn-schedule-dispatch` gates on it (`service_completed_successfully`) — so the transient
    publisher never starts against an uncapped queue. **No manual step is needed.**
    The 8 GiB cap holds tens of thousands of jobs (well under the watermark) so the fleet
    stays fed; the dispatcher backpressures on the broker nack (there is no outbox-depth gauge).

    Verify the policy is present with `rabbitmqctl list_policies` (or the mgmt UI). To
    (re-)apply it out of band — e.g. after a manual broker reset without a full
    `compose up` — either re-run the one-shot
    (`docker compose --profile controller run --rm bn-rabbitmq-init`) or set it directly:

    ```bash
    docker compose exec -T rabbitmq rabbitmqctl set_policy attack-scheduled-cap \
      '^attack\.scheduled$' '{"max-length-bytes":8589934592,"overflow":"reject-publish"}' \
      --apply-to queues
    ```

    The **`sig.ingest` reject-publish cap** (`sig-ingest-cap`, 50 GiB) is applied by the same
    `bn ensure-broker-policy` one-shot. It is the **disk-safety** backstop for the persistent
    ingest queue (which can otherwise fill the volume it shares with the nonce registry); the
    extractor's `--max-queue-depth` is the primary pacing (size it **under** this cap to avoid
    steady nack churn at the wall), and it is loss-safe the same way (publisher confirms → nack →
    retry → dedup). The 50 GiB value is a deliberately **tight** bound — *below* the historical
    ~77 GiB steady-state — so a runaway backlog can never balloon; it
    forces early extractor back-pressure instead. Because applying a max-length policy to a queue
    already *over* the limit trims from the **head** immediately (reject-publish does not save the
    pre-existing excess), only lower it while the live queue
    sits **under** the new cap. Relocate this queue to an SSD tier by setting `RABBITMQ_DIR` (the RabbitMQ data dir;
    default `${DATA_DIR}/rabbitmq`). `RABBITMQ_HOSTNAME` (default `bn-rabbitmq`) fixes the
    broker's node name, under which its queue data is stored: on an **existing** deployment
    set it to the current hostname before recreating, or the broker boots a fresh, empty node
    and orphans the old data on disk.

The attack-worker is **fetchless**: it never connects to Postgres — params ride
the job message and signatures are dispatcher-embedded.
The rest of this doc
relies on that fact for connection budgets and firewall scope, and does not
repeat it.

!!! warning "Worker-facing ports must bind a reachable interface (`BIND_ADDR`)"
    By default every port binds `127.0.0.1` — correct for an all-in-one host, but
    on a **multi-host fleet a host on another machine cannot reach a loopback-only
    port no matter how the firewall is set** (the service isn't listening on the
    external interface at all). Set `BIND_ADDR` in the controller's `.env` to the
    LAN IP the other hosts reach; the fleet-facing ports then listen there —
    RabbitMQ AMQP 5672 (the only data-plane port the workers dial), PostgreSQL
    5432 (remote `bn` one-shots, not the workers), and the ingest gRPC `bn api`
    50051 (extractors, and remote
    `bn verify-pipeline` / `bn backfill --api-addr`). The management ports
    (RabbitMQ 15672, Grafana 3000, Prometheus 9090) stay on `127.0.0.1`; reach
    them over an SSH tunnel. The segment is plaintext and assumed trusted,
    so
    `BIND_ADDR` must name an interface only the fleet can reach, and the firewall
    should still restrict 5432/5672/50051 to the fleet hosts.
    `scripts/setup-env.py controller` prompts for this.

## Sizing the controller

The Postgres memory knobs in `docker-compose.yaml` default to a ~1.5 TB-RAM
controller fronting the full ~1000-worker fleet: `shared_buffers=96GB`,
`effective_cache_size=1200GB`. **On a smaller controller `shared_buffers=96GB`
refuses to start** and the `postgres` container crash-loops. Override the `PG_*`
vars in `.env` (also in `.env.sample`, set by `scripts/setup-env.py`) to fit the
box — a common starting point is `PG_SHARED_BUFFERS` ≈ 25 % of RAM and
`PG_EFFECTIVE_CACHE_SIZE` ≈ 50–75 % of RAM. `PG_MAX_CONNECTIONS` covers only the
Go I/O plane. At the compose defaults the standing budget is `bn-api` 16 + `bn-result-handler`
16 + `bn-maintenance` 3 + `bn-reuse-solver` 6 (`BN_REUSE_SOLVER_CONCURRENCY` + 2) +
`bn-ingest-worker` 46 + `bn-schedule-dispatch` 80 (4 replicas × (16 + 4)) + one one-shot 16 +
~3 reserved superuser ≈ 186, well under the default 300.

The ingest-worker sizes its PG pool to `BN_INGEST_CONCURRENCY` + 7 + (`BN_REUSE_CONCURRENCY` − 1)
(32 + 7 + 7 = 46 at the defaults), and each `bn-schedule-dispatch` replica sizes its pool to
`BN_SCHEDULE_CONCURRENCY` + 4 (16 + 4 under compose), so raising either concurrency for a
backfill drain or to feed a bigger fleet raises connections 1:1. The default 300 has wide headroom; only bump `PG_MAX_CONNECTIONS` for very high concurrency
alongside several concurrent one-shots.

The container `ulimits.nofile` in `docker-compose.yaml` (default `262144`) covers
the file-descriptor budget at fleet scale. Each attack-worker holds one
long-lived AMQP connection (channels multiplex over it for free), so RabbitMQ's
fd pressure tracks connection count (≈ workers + a few dozen controller pools)
plus its own queue-index / message-store / mnesia files — well above the OS
default of 1024 that would otherwise cap the fleet. `postgres` faces only the
I/O-plane pools, far fewer. The `262144` default leaves orders of magnitude of
headroom and needs no per-box tuning.

Run migrations once before the `bn-*` services land. `bn migrate` requires an
explicit `up` (a bare `bn migrate` only prints help). The compose default command
already carries `migrate up`, so the first invocation needs no args:

```bash
docker compose --profile controller run --rm bn-migrate                 # PostgreSQL: migrate up
docker compose --profile controller run --rm bn-migrate migrate-ch up   # ClickHouse attempts ledger
```

Both migrators are idempotent — safe to re-run.

!!! warning "Bind-mount ownership"
    PostgreSQL and RabbitMQ chown their data dirs on start, so a root-owned
    `$DATA_DIR` is fine for them. Three other dirs are owned by **non-root**
    images that do *not* chown: `prometheus-controller` (65534), `grafana` (472)
    and `nonce-registry` (65532, the RocksDB store). On a root-owned
    `$DATA_DIR` Prometheus and Grafana crash-loop with `permission denied`, and
    `bn-ingest-worker` fails its registry `Open` outright.

    The `controller-data-init` one-shot chowns all three and the three services
    gate on it (`service_completed_successfully`), so a plain `up` handles this.
    You only need to run it by hand when you bypass the gate with `--no-deps`:

    ```bash
    docker compose --profile controller run --rm --no-deps controller-data-init
    ```

    Do **not** substitute a host-side `sudo install -d -o …`. Under rootless
    Docker the container UIDs are the host user's *subuids*, so a host chown to
    literal 65532 lands on the wrong identity inside the namespace — the init
    container, which is root *within* that namespace, is the only thing that can
    set these correctly.

    Grafana also binds host port 3000; set `GRAFANA_HOST_PORT` in `.env` if 3000
    is taken. Neither service is required for `bn verify-pipeline` or `bn backfill`
    — the core pipeline (PG, ClickHouse, RabbitMQ, the six `bn-*` services) is independent.

!!! danger "If Postgres refuses to start: `another postmaster already holds …`"
    That is the PGDATA lock (`deploy/postgres/pgdata-lock-entrypoint.sh`) working, not
    a fault. Another process still holds the data directory — typically a container
    orphaned by a docker daemon restart, whose processes systemd reparented and left
    running. `postmaster.pid` cannot catch that case, because every containerised
    postmaster is PID 1 to itself.

    Find it on the **host** — a healthy postmaster has a `containerd-shim` parent, an
    orphan does not:

    ```bash
    ps -eo pid,ppid,lstart,args | grep '[p]ostgres -c max_connections'
    ```

    **Kill an orphan with `kill -9` only — never `SIGTERM`, `docker stop` or
    `compose down`,** and kill its whole tree (checkpointer, background writer,
    walwriter, autovacuum launcher). A graceful stop runs a shutdown checkpoint, which
    would flush that cluster's stale shared buffers over the live data files;
    `SIGKILL` issues no writes.

## Small-nonce Bloom filters

Small-nonce detection for the six non-brainpool curves (secp256k1, P-256/384/521,
Ed25519, Ed448) uses a per-curve resident Bloom filter + inline BSGS confirm.
The three brainpool
curves are deprecated and have no small-nonce path (the former registry seed is gone).
Filters are built **offline** and loaded read-only at ingest
startup — the worker never builds them.

!!! warning "The coverage gate fails loud"
    A Bloom-capable curve whose filter is **not built** is REJECTED at ingest (the bundle
    requeues forever). Build a curve's filter **before** any source that emits it is enabled:
    build the curves you ingest, and do **not** turn on a new Bloom-capable source (e.g.
    `dnssec` → P-256/384/Ed448) until its filter exists.

Build to the SSD-tier bloom dir (`SMALL_NONCE_BLOOM_DIR`, default `./data/small-nonce-bloom`
— **never** the HDD `DATA_DIR` pool). The bn image runs as nonroot, so chown the dir via
`controller-data-init` first, then run the build one-shot at the ingest-worker image:

```bash
mkdir -p ./data/small-nonce-bloom
docker compose --profile controller run --rm --no-deps controller-data-init
docker compose --profile controller run --rm --no-deps bn-ingest-worker \
    build-small-nonce-bloom --curves secp256k1,ed25519 --max-bits 32 \
    --dir /var/lib/bn/small-nonce-bloom
```

Each 32-bit filter is ~14.4 GB resident and a multi-hour offline build (bounded by the
single Bloom-writer). It is `MAP_POPULATE`-resident, not `mlock`'d, so no `RLIMIT_MEMLOCK`
provisioning is needed. **Restart the ingest worker after building** so it loads the new
filters (read once at startup); confirm the boot log shows `small-nonce bloom loaded` per
built curve and `coverage loaded=<n> capable=6`.

### Historical backfill

At-ingest detection only catches signatures ingested **after** the filters were built. To give
the already-ingested corpus retroactive coverage, run the backfill one-shot (same
`bn-ingest-worker` image, which mounts the bloom dir). It streams every `bn.signatures` hash
partition concurrently (a plain per-partition Seq Scan — there is no r-index), probes the loaded
filters, and on the ~1e-6 hits confirms via BSGS and records the class-5 break outside any ingest
transaction. It is read-only except for the breaks it records, and the fleet need not be up:

```bash
docker compose --profile controller run -d --no-deps --name bn-smallnonce-backfill \
    bn-ingest-worker small-nonce backfill --dir /var/lib/bn/small-nonce-bloom --concurrency 4
docker logs -f bn-smallnonce-backfill   # per-partition progress + the final FP-sanity summary
```

- **`--concurrency N`** (pool sized 2N + 2) — start ~4-6 on the HDD/ZFS pool and watch `zpool iostat
  5`: raise N while the disks stay below 100 % util (the reader is client-CPU-bound), lower it if
  throughput collapses under seek-thrash. `--dir` / `--max-bits` / `--fp` MUST match the built filters.
- **Fail-loud coverage gate** — aborts if a curve present in `bn.pubkeys` is Bloom-capable but has
  no loaded filter, so no corpus curve is silently unmeasured.
- **Resumable + idempotent** — a per-partition marker under `<dir>/.backfill-state` skips completed
  partitions; a crash re-scans at most one partition (`ON CONFLICT DO NOTHING` breaks).
- **Final summary** — one line per loaded curve: `probes hits confirmed breaks fp_rate (cfg)
  OK|HIGH`, where `fp_rate = (hits − confirmed)/probes` should track `--fp`. A `HIGH` flag means the
  observed FP rate exceeds `--fp-high-factor × --fp` (default 4×) — investigate the filter, not the run.
- **Snapshot caveat** — the multi-hour per-partition snapshot holds the global xmin horizon, so do
  not run the reuse-recovery worker or `analyze` concurrently (harmless while ingest is dormant).

## Pre-production verification

Before flipping a freshly-deployed controller stack into production,
run [`bn verify-pipeline`](verify-pipeline.md) against the committed
verification corpus to confirm every cross-process edge is wired AND
the attack-params config covers the operating envelope:

```bash
# Stack up, both migrators applied, `bn target enable` run for the verify source
# (see the verify-pipeline page). Bring up at least one worker host (below) so
# attempts can run, then drive the synth corpus through the stack:
bn verify-pipeline \
    --corpus internal/verify/corpus/testdata/synth \
    --case-manifest internal/verify/corpus/testdata/config-mode.manifest.json \
    --attack-params-config config/attack-params.json \
    --api-addr controller.internal:50051 \
    --pg-url "$BN_PG_URL" --ch-url "$BN_CH_URL" \
    --report-json /tmp/verify-report.json
```

The runner submits every case, polls Postgres until each pubkey
reaches its expected terminal state, and exits non-zero on any
fail / error. To also verify legacy-result regressions, repeat the run with a
second `--corpus` pointed at the operator-owned converted JSONL (e.g.
`--corpus ~/biased_nonces/verify-corpus-legacy`).

On a green report, clear the verification artifacts before turning on production
ingest with `bn purge --apply` (dry-run first; see [Purge](purge.md)), then start
production ingest.

If verify fails, the failed-case logs identify the regressed cell
(curve, algo, bias_class, signature_count). Fix the underlying issue
(usually a cell missing from the attack-params config or a worker misconfiguration);
re-run verify; only then proceed to `bn purge --apply`.

## Bringing up a worker host

Each worker host runs the `worker` profile against a controller it
points at via `CONTROLLER_HOST`. Generate its `.env` with
`scripts/setup-env.py worker`, which prompts for `CONTROLLER_HOST` and the shared
credentials; or set them by hand:

```bash
export CONTROLLER_HOST=controller.internal
export DATA_DIR=/srv/biased-nonces
docker compose --profile worker up -d --scale attack-worker=64
```

!!! warning "Worker credentials must match the controller"
    The attack-worker dials only the controller's RabbitMQ, so its `RABBITMQ_*`
    values must be identical to the controller's or it connection-refused /
    auth-failed loops with no clear config error. `scripts/setup-env.py worker`
    prompts for them; prefer it over hand-syncing `export`s.

!!! tip "Generate the worker `.env` on the controller host"
    Right after the controller run, `scripts/setup-env.py worker .env.worker` reads
    the controller's `.env` and pre-fills the shared RabbitMQ credentials and
    `CONTROLLER_HOST` (from `BIND_ADDR`) — press Enter
    through them — then `scp .env.worker <worker-host>:…/.env` to each box, so no
    secrets are hand-copied. The output path defaults to `.env`.

The `--scale` value is per-host concurrent `attack-worker` replicas
(typically one per CPU core minus headroom). The host's Prometheus
discovers them via `docker_sd_configs` over the Docker socket and
`remote_write`s their series to the controller's receiver at
`${CONTROLLER_HOST}:9090` (see [observability](observability.md)). Set `HOST_LABEL` in the worker `.env` to a
value unique to the box so the controller can tell each host's series apart.

!!! note "Single-host (controller + worker on one box)"
    The `worker` profile assumes a **separate** worker host: the worker dials AMQP
    at `${CONTROLLER_HOST}:5672` and the host Prometheus pushes to
    `${CONTROLLER_HOST}:9090`, which can't resolve on a box that also runs the
    controller (its ports bind `127.0.0.1`, unreachable from inside a container).
    For an all-in-one host, layer the repo-root `docker-compose.worker-local.yml`
    override, which addresses each backend by its in-network service name:

    ```bash
    docker compose -f docker-compose.yaml -f docker-compose.worker-local.yml \
        --profile worker up -d --scale attack-worker=4 attack-worker
    ```

## Scaling workers up or down

```bash
docker compose --profile worker up -d --scale attack-worker=128
```

!!! note "Docker subnet caps the per-host container count"
    The project's bridge network is pinned to a `/22` (≈1022 usable IPs) so a host
    can run the documented ~200–256 workers plus its other containers — a default
    `/24` (~253) overflows with `no available IPv4 addresses`. To scale a single
    box beyond ~1000 containers, widen `DOCKER_NETWORK_SUBNET` in that host's
    `.env` (e.g. a `/21`); changing it recreates the network, so `down`/`up` the
    project. The range must not overlap the host LAN or an existing docker network.

The host Prometheus enumerates the new replicas over the Docker socket on its
next `docker_sd` refresh (30s) and scrapes them on the next scrape interval
(15s). On the controller dashboard, `count(last_over_time(bn_job_inflight[1m]))`
should reflect the new replica count within ~30 s. The `last_over_time([1m])`
window is deliberate: a bare `count(... bn_job_inflight)` keeps a drained or dead
worker in the total for the full 5m instant-query lookback, since stale markers
don't reliably survive the host→controller remote_write hop.

To drain a worker host before shutdown, scale to 0. On SIGTERM each worker stops
consuming and exits cleanly; any in-flight job is dropped unacked and the broker
redelivers it elsewhere (it is *not* waited out — a reduction can run minutes).
`bn_job_inflight` on this host falls to 0 once the workers have exited:

```bash
docker compose --profile worker up -d --scale attack-worker=0
# watch: bn_job_inflight on this host should reach 0
```

## Adding a worker host

1. Provision the host with docker + the repo + the worker .env
   (CONTROLLER_HOST + the RabbitMQ credentials + a unique `HOST_LABEL`).
2. Bring up the worker profile (above).
3. Nothing to change on the controller — the host's Prometheus starts
   `remote_write`ing to the controller's receiver on its own, and its
   series appear tagged with the `host` label. Just confirm the controller
   firewall admits the new host on 9090 (alongside 5432/5672/50051).

## Tuning alert thresholds

Edit `deploy/grafana/provisioning/alerting/rules.yaml` and reload
Grafana:

```bash
docker compose --profile controller restart grafana
```

All starting thresholds are operator-tunable. The alert set and its queries are
documented in [Observability](observability.md), the SSOT for alerting.

## Rolling back a migration

PostgreSQL and the ClickHouse ledger each roll back their most recent migration:

```bash
docker compose --profile controller run --rm bn-migrate migrate down
docker compose --profile controller run --rm bn-migrate migrate-ch down
```

`down` succeeds only when the migration file carries inverse SQL; otherwise it
refuses, and the change must be reverted in code and re-applied (see
[Migrations](migrations.md)).

## Calibrating attack-params (`tools calibrate`)

`tools calibrate` (the Rust `tools` binary) derives the config-mode scheduler's
`bias_loss` constants by running the *production* math layer against synthesised
planted-key bundles. For each `(curve, algo, bias class, normalized)` **cell** it
measures, at the cell's smallest (hardest) bias `--min-bias`, the smallest
signature count that recovers 100% of `--trials`, then inverts the count formula
to the cell's `bias_loss`.
It **replaces** the former `tools tune` + `tools fit-losses` pipeline. See
[the calibrator reference](calibrate.md) for the full flag surface and algorithm.

Run it per curve / bias-class — cells run **sequentially in one process** (fplll
is not thread-safe;
there is no `--jobs` flag), so parallelism comes from separate invocations sliced
by curve / bias-class, each writing its own `--out`. Set `--reduction` to the
production reduction (`bias_loss` is reduction-specific) and `--min-bias` to the
floor you intend to schedule:

```bash
# End classes (all four), raw — secp256k1 ECDSA, bkz-20:
tools calibrate --algo ECDSA --curve SECP256K1 --min-bias 8 \
    --reduction bkz --block-size 20 --no-normalized --out /srv/loss/secp256k1_ecdsa_end.jsonl

# Normalized rows — gated to a zero prefix/suffix cell (common/offset are
# calibrated raw-only); pass --normalized (here both orientations):
tools calibrate --algo ECDSA --curve SECP256K1 --bias-class zero-prefix --min-bias 8 \
    --reduction bkz --block-size 20 --normalized --no-normalized \
    --out /srv/loss/secp256k1_ecdsa_zero-prefix.jsonl

# secp256k1 Schnorr (BIP340):
tools calibrate --algo SCHNORR --curve SECP256K1 --min-bias 8 \
    --reduction bkz --block-size 20 --no-normalized --out /srv/loss/secp256k1_schnorr_end.jsonl
```

No `LD_LIBRARY_PATH` is needed to run `tools` / `attack-worker` straight from
`rust/target/`: `lattice-ffi` bakes the vendored `libflatter.so` dir (and the
conda math libs) into the binary's RUNPATH at build time.

The new config is **per (curve, algo, bias-class)**, so fill it from the
calibrator's full **per-cell JSONL** (`--out`), not the stderr summary. Each JSONL
record carries `(curve, algo, bias_type, bias_position, normalized, bias_loss)` —
set the matching `end.<class>` / `offset.{zero,common}` cell in
[`config/attack-params.json`](#changing-the-attack-params-envelope). The end-class
keys are `zero_prefix`, `zero_suffix`, `common_prefix`, `common_suffix`, and the
zero-normalized `zero_prefix_normalized` / `zero_suffix_normalized` (EdDSA blocks
omit the `*_normalized` cells — raw-only).

Each run still prints a **per-class conservative summary** to stderr — the max
`bias_loss` per `(curve, {end-raw, end-normalized, offset})` bucket — but that is a
conservative per-bucket **lower bound** (the max over every cell in the bucket),
coarser than the per-class config can hold; use it only as a sanity floor, and
read the JSONL for the actual per-class values. After editing the config,
**restart `bn-ingest-worker` and `bn-schedule-dispatch`** (both load it once at
startup). Config mode needs no seeding step —
the formula is evaluated directly from the file in the Go scheduler.

### Calibrate every curve in one command (`calibrate_all.py`)

`scripts/attack-params/calibration/calibrate_all.py` **is** that fan-out: it runs
the whole `(algo × curve × bias-class)` matrix as one `tools calibrate` **process
per cell** — up to `--jobs` at a time (default 200; each child is single-threaded,
so size `--jobs` to free cores) — and writes `config/attack-params.json`
directly, so you skip the manual per-cell JSONL → config transcription above. Run
it **from the repo root** with the release `tools` binary built:

```bash
# Build the tools binary once, THROUGH pixi — lattice-ffi's build.rs needs the
# conda env's CONDA_PREFIX + flatter/fplll libs, so a bare `cargo build` panics
# ("CONDA_PREFIX must be set"). Produces ./rust/target/release/tools:
pixi run -- cargo build --release --manifest-path rust/Cargo.toml --bin tools

# Preview the full job matrix (270 cells) without running anything:
python3 scripts/attack-params/calibration/calibrate_all.py --dry-run

# Calibrate every curve and write the scheduler config:
python3 scripts/attack-params/calibration/calibrate_all.py \
    --jobs 200 --cap 60 --config-out config/attack-params.json \
    --results-out /srv/loss/calibrate_all.jsonl
```

Matrix: ECDSA over all seven Weierstrass curves, Schnorr on secp256k1 only
(BIP340's SHA-256 challenge caps attackable unknown bits at 256), EdDSA on
Ed25519 + Ed448 (raw-only). The 256-bit curves get end cells (start `min_bias` 6)
plus a step-8 offset grid (`min_bias` 16); the large (>256-bit) curves get end
cells only, starting at `--large-min-bias` (default 8).

**Escalation.** Each cell starts at its floor and, if it does not recover within
`--cap` seconds (default 300), retries at `min_bias + 1`, `+ 2`, … until it
recovers; the written config records the `min_bias` that worked plus its
calibrated `bias_loss`. A tighter `--cap` therefore yields higher `min_bias`
floors — the config reflects *what recovers within the cap*. A cell that never
recovers up to `--max-min-bias` (default 64, clamped to `nbits − 1`) is printed
**UNSCHEDULED** on stderr and **omitted** from the config (no fabricated
`bias_loss`), and the script exits non-zero. Large-curve `min_bias 8` is
intractable under BKZ-20,
so expect those cells to escalate several steps (each ≤ `--cap`) before landing.

Other flags: `--algos ECDSA SCHNORR EDDSA` (a subset recalibrates one scheme),
`--max-min-bias`, `--trials` (default 100), `--reduction` / `--block-size`
(default `bkz` / 20, matching production), `--seed`, `--tools-bin` (default
`./rust/target/release/tools`). As with the manual flow, **restart `bn-ingest-worker`
and `bn-schedule-dispatch`** after the config is written so config mode reloads it.

## Changing the attack-params envelope

Which biases the scheduler attacks, and at what signature count, is set by the
`--attack-params-source` mode (`BN_ATTACK_PARAMS_SOURCE`, shared by `bn-ingest-worker` and
`bn-schedule-dispatch` through compose; restart both after changing it).

- **`config` mode (default production).** The scheduler computes the overhead-law
  formula directly from `config/attack-params.json`. That config is a
  **declarative per-(curve, algo, bias-class) selection**: a `curves.<CURVE>`
  block carries per-curve `reduction` / `reduction_params` and
  an `algos.<ALGO>` map whose `end.<class>` / `offset.{zero,common}` cells each
  carry their own `bias_loss` + `min_bias`. **Presence schedules a cell, absence
  silently opts it out** — to widen the envelope, add a cell; to narrow it, remove
  one (there is no `defaults`/`overrides` block and no `excluded` flag). The
  constants are calibrated offline by `tools calibrate`. Edit the file and
  **restart `bn-ingest-worker` and `bn-schedule-dispatch`** to reload it; each fails loud at startup on a
  malformed config (unknown curve/algo/class key, an illegal curve↔algo pairing, a
  normalized class under EdDSA, `bias_loss ≥ min_bias`, `min_bias < 4`, or a
  stale `defaults`/`overrides` file from the old schema). New feasibility is
  evaluated as keys cross their breakover on subsequent ingests; there is no
  in-place id catch-up.

- **`tuned` mode (deprecated).** Its data producer (`tools tune`) is retired and
  the mode is slated for removal — **config mode is production**. The
  `bn.attack_params` table and `bn seed-attack-params` still exist, but there is
  no longer a supported way to generate fresh tuned seed data. The mode reads
  whatever `bn.attack_params` frontier was last seeded; set
  `BN_ATTACK_PARAMS_SOURCE=tuned` and restart both services so they pick up that
  frontier (read at startup).

- **`off` mode (disable auto-scheduling).** Set `BN_ATTACK_PARAMS_SOURCE=off` and
  restart both services to stop the fleet auto-attacking the ingested population: it keeps persisting
  signatures, advancing counts/watermarks, and recovering reused nonces, but
  schedules **no** attack jobs. It needs neither a config file nor seeded rows.
  This is the lever for **running experiments in peace** — `bn experiment` /
  `bn schedule` still dispatch normally (they never go through the auto-scheduler),
  so you can drive targeted attacks by hand while the firehose stays quiet.
  (This replaces the old hack of selecting `tuned` with a single off-curve
  placeholder row to keep the scheduler idle.)

## Toggling attack_params (`bn params`)

`bn params` switches existing `bn.attack_params` rows on or off by filter without
re-seeding — e.g. to stop the scheduler issuing a class of attacks under `tuned`
mode, or to bring a previously deactivated class back. It only flips the `active`
flag; it never recalls in-flight jobs (those finish — the job already carries its
resolved params) and never catches up existing keys (there is no by-id catch-up;
`bn backfill-params` is retired).

```bash
# Preview, then deactivate every common-offset row with bias size 16..32:
bn params list       --type common --position offset --bias 16..32
bn params deactivate --type common --position offset --bias 16..32

# Bring them back. activate selects the NEWEST row per cell (undo a deactivate):
bn params activate   --type common --position offset --bias 16..32
```

- **Filters** (all optional, AND-combined): `--curve`, `--algo`, `--type`
  (`zero|common`), `--position` (`prefix|suffix|offset`), `--offset` (bit offset,
  requires `--position=offset`), `--bias` and `--count` (numeric: `N`, `N..M`,
  `N..`, `..M` — `..` is **inclusive both ends**), `--reduction`, `--normalized`,
  `--eliminate-alpha`. `list` also takes `--active`. A trailing UUID argument
  targets one row by id.
- **`--dry-run`** reports the count without changing anything; `--all` is
  required to operate with no filter (and is mutually exclusive with filters).
- **`activate` and the active-set invariant.** The scheduler relies on at most
  one active row per cell key, enforced by a partial unique index
  ([Database](database.md)). If reactivating a row would collide with the
  currently-active row for its cell, `activate` refuses and lists the keys; pass
  `--supersede` to deactivate the colliding row and activate the target in one
  transaction.

## Backfill from legacy msgpack

Pause live ingest first — the backfill shares the API + ingest-worker path, so
contention would hurt both. Stop the ingest worker but leave `bn-api` up so the
backfill can dial it:

```bash
docker compose --profile controller stop bn-ingest-worker
```

Then run `bn backfill` for each file (see
[Backfill](backfill.md) for the full schema + summary semantics):

```bash
for f in /data/legacy/*.msgpack; do
    docker compose --profile controller run --rm bn-migrate \
        backfill --from "$f" --source bitcoin --curve SECP256K1 --algo ECDSA
done
```

`--api-addr` is omitted above: the `bn-migrate` service presets
`BN_API_ADDR=bn-api:50051`. `--curve`/`--algo` can also be dropped **per file**
when the filename carries a recognized token (e.g.
`*_secp256k1_ecdsa.msgpack`) — resolution is strict and fail-loud, and an
explicit flag that disagrees with the filename is an error, so it never
silently ingests under the wrong curve (see [Backfill](backfill.md#curve-algo-resolution)).

Eyeball the reject summary at end-of-run; non-zero rejects are not a
failure, just legacy rows the live pipeline would have rejected too.

**Keeping `sig.ingest` from flooding.** An unpaced backfill submits faster than
the ingest worker drains, so `sig.ingest` (the queue between `bn api` and
`bn ingest-worker`) can balloon into the millions of ready messages. Two levers,
which compose: slow the producer with `--max-queue-depth D` (adaptive
backpressure, preferred) or `--rate R` (a static ceiling), and speed the consumer
by raising `--ingest-concurrency` (below) when Postgres has headroom. Both flags
and their semantics are in [Backfill](backfill.md).

If a backfill is **already** flooding, stop it (SIGINT / `docker compose stop`;
the replay is structurally idempotent and resumable, so interrupting loses
nothing) and relaunch with `--max-queue-depth` (or `--rate`). Resuming with
`--skip N` is optional and only saves re-scan time — round `N` *down* (under the
last `submitted=` from the progress log, minus a margin): under-skipping re-does
already-ingested records as harmless no-ops, but over-skipping silently drops
records that never landed. When unsure, `--skip 0`.

**Backfill throughput.** The ingest worker drains `sig.ingest` across an
in-process per-key pool, sized by `--ingest-concurrency` /
`BN_INGEST_CONCURRENCY` (default `32`) — distinct keys ingest in parallel, a
key's bundles stay serial. This is the lever that keeps the attack fleet fed on a
large backfill (a serial worker starves it): raise it when Postgres has CPU /
connection headroom, lower it when PG saturates. Run a **single** ingest-worker
process (the `ingest_seq` ordinal is a per-process atomic; replicas would
collide), scaling only by this flag.

The backfill emits **one bundle per pubkey** (splitting only a key whose
signatures exceed ~48 MiB); the pool isolates each slow key to one slot, so it
never starves the bulk.

**Fleet idle despite a backlog → scale `bn-schedule-dispatch`.** Ingest only
enqueues dirty axes into `bn.pending_schedule`; the standalone **`bn-schedule-dispatch`** service
turns those into
`attack.scheduled` jobs, and *its* rate is what actually feeds the fleet. If the
workers sit near-idle (<5% CPU) while `bn.pending_schedule` is deep and
`attack.scheduled` is at `ready=0`, the dispatcher — not ingest — is the bottleneck:
raise `--concurrency`/`BN_SCHEDULE_CONCURRENCY` (compose default `16`) and, past the 64-shard
per-replica ceiling, `BN_SCHEDULE_DISPATCH_REPLICAS` (default `4`) on
`bn-schedule-dispatch` until the fleet saturates. Confirm with
`sum(bn_job_inflight)` climbing toward the worker count and `attack.scheduled`
`ready` rising off 0. Never dial concurrency *down* to protect Postgres while the
fleet is unsaturated — give Postgres more cores / connection headroom instead
(the North Star is a saturated fleet, not a comfortable database).

## Where results and logs land

**Results (recovered keys).** A recovery writes the authoritative break to Postgres,
while the per-attempt ledger (every outcome) lives in ClickHouse. What you read
(full schema in [Database](database.md)):

- **`bn.keys`** (Postgres) is the authority for per-key state — `status`, `signature_count`,
  and the recovered scalar in `recovered_private_key` (`bytea`). Headline count:

  ```bash
  docker compose --profile controller exec postgres \
      psql -U "$POSTGRES_USER" -d "$POSTGRES_DATABASE" -c \
      "SELECT count(*) FILTER (WHERE recovered_private_key IS NOT NULL) AS recovered,
              count(*) AS total FROM bn.keys;"
  ```

- **`bn.key_break_class`** (Postgres) is the per-`(pubkey, source, class)` break
  profile — the HNP break (`class = 1`) carries its winning bias + window in the
  `replay` JSONB blob. It is the read side for *which* vulnerability broke each key.
- **`bn.attempts_ledger`** (ClickHouse) is the ledger of every lattice attempt
  (outcome, self-describing params, timing), collapsed per cell by the 7-column
  natural key — the read side for success-rate / cost analysis (`GROUP BY` the key,
  `min(outcome)` for the SUCCESS-precedent verdict).

For the recovered-key read side — recomputed nonces, bias classification, and
correlation leads — run the on-demand [`analyze`](analysis.md) command
(`pixi run analyze`) to build the dashboard-owned SQLite (it reads Postgres
read-only; nothing is materialised live into Postgres), then inspect it through the
loopback-only Flask [`dashboard`](dashboard.md). The per-key drill-down query is
under [Investigating a pubkey](#investigating-a-pubkey).

**Logs.** Every service logs to stdout/stderr under Docker's default `json-file`
driver — there is no app-side log file. Tail them per role:

```bash
# Controller services
docker compose --profile controller logs -f bn-ingest-worker
docker compose --profile controller logs -f bn-result-handler   # recovery events land here

# Worker host (all replicas multiplexed)
docker compose --profile worker logs -f attack-worker
```

Recovery and attempt **metrics** (not logs) are on each service's
`BN_METRICS_ADDR` (`:9100`), scraped by Prometheus and surfaced on the Grafana
dashboards (see [Observability](observability.md)). To cap on-disk log growth,
set a `logging:` driver option (e.g. `max-size`/`max-file`) per host in Docker's
daemon config; the compose file does not pin one.

## Postgres storage layout, durability & crash recovery

The reference deployment keeps the controller host's Postgres (`postgres:18`)
**entire cluster on one filesystem** — a single **ZFS** pool on SSDs — so its
durability settings are tuned around ZFS:

- **Everything on ZFS.** `PGDATA` (including `pg_wal`, the whole `pg_default`
  tablespace, and the `bn_ssd` tablespace at `/var/lib/postgresql/bn_ssd`) sits on the
  ZFS pool. ZFS is copy-on-write, so an 8 KB page write is atomic — a torn/partial page
  cannot occur, even on power loss.
- **`bn_ssd` is a logical grouping, not a separate device.** It holds **only indexes**
  (the `bn.pubkeys` unique index + every `bn.keys_NN` primary key) — no heap data — but
  lives on the same ZFS pool as everything else, so it is torn-page-safe like the rest
  of the cluster.

On a non-CoW filesystem (ext4, xfs, mdraid) keep `full_page_writes=on`: there a crash
can tear a page, and full-page images are what repair it.

Durability knobs (verify with `SHOW <name>;`):

| Setting | Value | Rationale |
|---|---|---|
| `fsync` | `on` | never disable |
| `data_checksums` | `on` | torn / bit-rot pages are **detected** (loud `ERROR: invalid page`), never silently wrong |
| `full_page_writes` | `off` | WAL-volume / throughput win; torn-page-safe **on ZFS** via CoW |
| `synchronous_commit` | `off` | commit returns before the WAL fsync; a crash loses <1 s of acknowledged commits but the DB stays consistent |
| `wal_compression` | `pglz` | |

**`synchronous_commit=off` is a durability trade, not a corruption risk.** On a
crash the last sub-second of committed transactions may roll back, but the
database is always internally consistent. It is deliberate — the right trade for
the ingest pipeline (see also the backfill [WAL-durability relief](backfill.md)
note). Likewise `full_page_writes=off` is fully safe **cluster-wide** — every
tablespace, heap, WAL, and index sits on ZFS.

**No torn-page carve-out on the controller host.** Because every tablespace —
including `bn_ssd` — is on ZFS, `full_page_writes=off` is torn-page-safe
for the whole cluster; there is no non-CoW surface an unclean shutdown could tear.
`data_checksums=on` still means any page damage from any cause surfaces as a loud
`ERROR: invalid page in block … of relation …`, never a silent wrong answer. **A
clean shutdown (`docker compose stop`, graceful SIGTERM) checkpoints and is always
safe.**

### Rebuilding a `bn_ssd` index from the heap

The authoritative heaps are on ZFS, so rebuilding any `bn_ssd` index from the heap
is always safe and lossless. On the controller host torn pages can't occur (all
ZFS/CoW), so this is a general repair for any index damage — a bug, a hardware
fault, or (on a non-CoW deployment) a torn page after
an unclean shutdown — not a routine post-crash step. Two paths:

- **Guaranteed, no dependencies** — unconditionally rebuild the whole tablespace
  (~105 GB; `CONCURRENTLY` keeps it online, cannot run inside a transaction block,
  needs transient 2× space). Emit one statement per index from the catalog and run
  them:

  ```sql
  SELECT format('REINDEX INDEX CONCURRENTLY %I.%I;', n.nspname, c.relname)
    FROM pg_class c
    JOIN pg_tablespace t ON c.reltablespace = t.oid
    JOIN pg_namespace n ON c.relnamespace = n.oid
   WHERE t.spcname = 'bn_ssd';
  ```

- **Verify-first** (avoids a full reindex when nothing is torn) — the `amcheck`
  extension is available (`CREATE EXTENSION IF NOT EXISTS amcheck;`).
  `bt_index_check` reads every page of the index (so a torn page trips the
  checksum) and validates B-tree structure; `true` also cross-checks the index
  against its heap:

  ```sql
  SELECT bt_index_check((n.nspname||'.'||c.relname)::regclass, true)
    FROM pg_class c
    JOIN pg_tablespace t ON c.reltablespace = t.oid
    JOIN pg_namespace n ON c.relnamespace = n.oid
   WHERE t.spcname = 'bn_ssd';
  ```

  Then `REINDEX INDEX CONCURRENTLY bn.<name>;` only the indexes that raised an
  error.

## Investigating a pubkey

1. PG lookup for the key's high-level state:

   ```sql
   SELECT signature_count, last_scheduled_signature_count, status,
          encode(recovered_private_key, 'hex')
     FROM bn.keys WHERE pubkey = decode('02...', 'hex');
   ```

2. Signature ledger (oldest first) — `bn.signatures` is keyed by the `key_id`
   surrogate, so resolve the pubkey first:

   ```sql
   SELECT s.ingest_seq, encode(s.r, 'hex'), encode(s.msg_hash, 'hex')
     FROM bn.signatures s
     JOIN bn.pubkeys k ON k.key_id = s.key_id
    WHERE k.pubkey = decode('02...', 'hex')
    ORDER BY s.ingest_seq
    LIMIT 100;
   ```

3. Attempts history with their params — the per-attempt ledger is the ClickHouse
   `bn.attempts_ledger`, **self-describing** (the bias columns are the row's natural
   key; no join; `attack_params_id` was dropped). It is
   an `AggregatingMergeTree`, so `GROUP BY` the natural key and collapse `min(outcome)`
   (SUCCESS-precedent);
   query it with `clickhouse-client`, matching the raw pubkey bytes via `unhex()`:

   ```sql
   SELECT bias_type, bias_position, bias_size, signature_count, normalized,
          min(outcome) AS outcome, max(completed_at_ms) AS completed_at_ms
     FROM bn.attempts_ledger
    WHERE pubkey = unhex('02...')
    GROUP BY pubkey, source, bias_type, bias_position, bias_size,
             signature_count, normalized;
   ```

   The winning bias + window for the HNP break (`class = 1`) also live in Postgres
   `bn.key_break_class.replay` — `replay->'bias'` and `replay->>'window_offset'`.

## Deploy procedure (controller)

1. SSH to the controller. `cd` to the repo root, `git pull`. The build only sees code committed on the
   checked-out ref, so **push the deploy branch to `origin` first**.
2. `BN_BUILD_REVISION=$(git rev-parse --short HEAD) docker compose --profile controller build`
   — rebuilds the `bn-*` image from `Dockerfile.bn`. The build arg stamps the
   `version` process label (`-X main.version`); omit it and the label is empty
   (see [observability](observability.md)).
3. `docker compose --profile controller run --rm bn-migrate` and
   `docker compose --profile controller run --rm bn-migrate migrate-ch up` —
   apply any pending PostgreSQL and ClickHouse migrations.
4. `docker compose --profile controller up -d` — rolling restart of
   the services that share the image.
5. Watch Grafana's per-stage dashboards for a minute; expect no spike
   in error rates or queue depth.

## Deploy procedure (worker host)

1. SSH to the worker host. `cd` to the repo root, `git pull`.
2. `BN_BUILD_REVISION=$(git rev-parse --short HEAD) docker compose --profile worker build`
   — rebuilds the `attack-worker` image from `Dockerfile.attack-worker`. The build
   arg stamps the worker's `version` label (`option_env!`); empty if omitted.
3. `docker compose --profile worker up -d` — rolling restart of the replicas
   (each in-flight job is dropped unacked on SIGTERM and the broker redelivers it,
   as in [Scaling workers](#scaling-workers-up-or-down)).

## Known follow-ups

- Wire `-ldflags "-X main.version=<sha>"` (Go) and `BN_BUILD_REVISION` (Rust) in
  CI so the `version` process label is populated in container/CI builds — empty in
  local builds.
- `--claim-batch` / `--band-size` / `--poll-interval` for `bn schedule-dispatch` are
  round-number values, not yet derived from a latency budget.
