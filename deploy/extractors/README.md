# Extractor deployments + the shared pot

Committed docker-compose projects for the streaming extractors, the batch
openintel extractor, and the optional aggregate **shared pot** flood governor. Each runs as its **own compose project**
(one per chain), co-located with the blockchain nodes and the controller stack on
the controller host. Each joins the controller's docker network (`${CONTROLLER_NETWORK}`)
to submit signatures to the local `bn-api:50051` and to expose `/metrics` for the
controller Prometheus — kept separate from the main `docker-compose.yaml`, so an
extractor can be redeployed without touching the controller.

## Layout

```
deploy/extractors/
  bitcoin/   ethereum/   cardano/   solana/   gnosis/   openintel/   # one project each
    docker-compose.yml                    # committed base (repo-relative build)
    .env.sample                           # committed — copy to .env (gitignored)
    docker-compose.override.yml.sample    # committed — copy to enable the shared pot
  shared-pot/                             # the optional Redis token bucket + dynamic controller
    docker-compose.yml  .env.sample
```

Each base `docker-compose.yml` references genuinely host-specific values as
`${VAR:?…}` (fail-loud if unset) or `${VAR:-default}`. The real values live in a
gitignored `.env` (copy `.env.sample`). Nothing host-specific — paths, the erigon
container IP, credentials — is committed.

## Bring up one extractor

```bash
cd deploy/extractors/<chain>
cp .env.sample .env          # then edit the required vars
docker compose -p <chain>-extractor up -d
docker compose -p <chain>-extractor logs -f
```

Keep the `-p <chain>-extractor` project name for stable container/network names.
Extractor state (resume anchors, progress) lives on a **host bind mount** — point
`${<CHAIN>_STATE_DIR}` (`BITCOIN_STATE_DIR`, `ETHEREUM_STATE_DIR`, `CARDANO_STATE_DIR`,
`GNOSIS_STATE_DIR`, `OPENINTEL_STATE_DIR`; solana uses `SOLANA_SCRATCH_DIR`/`SOLANA_STATE_DIR`) in `.env` at the
dir holding the existing state, so an existing deployment **cuts over** to this repo
compose seamlessly — same dir, same resume point.

**Prerequisites:** the controller stack must be up so its docker network exists —
set `CONTROLLER_NETWORK` in each `.env` to that network's name (find it with
`docker network ls`); `bn-api` and Prometheus resolve on it. The blockchain node
projects (bitcoind, erigon, cardano-node, …) must also be up so their external
networks exist.

## The shared pot (optional aggregate flood governor)

A default-OFF valve for a governed **backfill**: one Redis token bucket caps the
**combined** bundle-emission rate across *all* joined extractors, so a bulk
re-scan cannot re-flood `sig.ingest`. It is the multi-process twin of the
per-process `--max-bundles-per-sec`. Off by default; nothing joins it unless you
opt in.

**Enable it:**

```bash
# 1. Stand up the pot + its dynamic controller (see "Sizing" below for the bounds).
cd deploy/extractors/shared-pot
cp .env.sample .env          # set the rate bounds + setpoint + CONTROLLER_NETWORK
docker compose -p shared-pot up -d --build

# 2. Join each extractor you want governed.
cd ../<chain>
cp docker-compose.override.yml.sample docker-compose.override.yml
docker compose -p <chain>-extractor up -d      # picks up the override
```

The extractor then reads one env var, `BN_EXTRACTOR_SHARED_POT_URL=redis://shared-pot:6379`.
The **rate lives only in the pot**; extractors never carry it, so they cannot disagree. The
rate is not static — the **dynamic controller** (`shared-pot-controller`) drives it
to the true sustainable `sig.ingest` drain from the live ready-depth + drain rate, and is the
pot's sole rate writer. The controller joins `${CONTROLLER_NETWORK}` (like the extractors) to
read `prometheus-controller` and to expose `pot_controller_*` on `:9110` for it to scrape.

**Fail mode (default: closed).** If the pot's Redis is unreachable or not yet
seeded, a `closed` extractor **pauses** (blocks + retries) until it recovers — it
never over-emits. Set `BN_EXTRACTOR_SHARED_POT_FAIL_MODE=open` in the override to
keep extracting *uncapped* during a Redis outage instead (pair it with a
per-process `--max-bundles-per-sec` floor). The pot's Redis is ephemeral; a
restart is self-healed by the controller within one `T_CTRL` (it keeps writing
`rate`/`max_burst` every tick even while degraded), during which a `closed`
extractor briefly pauses (never floods).

**Observability.** Each extractor exposes `<chain>_extractor_shared_pot_degraded`
(1 while paused/uncapped due to the pot) and `<chain>_extractor_shared_pot_store_errors_total`.
Alert on the gauge to see a stall in real time. The controller exposes `pot_controller_*`
(rate, drain, ready-depth, `pot_controller_ceiling_pinned`) — see
[observability.md](../../docs/reference/observability.md) and the `bn-shared-pot-ceiling-pinned`
alert.

### Sizing the pot

You no longer set a static rate — the controller finds it. You set the **bounds +
setpoint** it operates within (in `.env`, as `BN_POT_CONTROLLER_<NAME>`): `RATE_FLOOR`
(the capacity-level hold value), `RATE_CEILING` (the emission ceiling, an upper clamp),
`Q_TARGET` (a positive ready-depth backlog, `≥ 2·PREFETCH` — 512 at the default
`BN_POT_CONTROLLER_PREFETCH=256` — so the ingest pool never idles; the controller
refuses to start below it), and `Q_HIGHWATER` (the hard-cut depth, above `Q_TARGET`,
that protects the 50 GiB disk cap). All are sized from a calibration session —
measure capacity by the *plateau* method (raise emit until the drain stops rising),
never from a producer `*_bundles_submitted_total` metric. If a backfill wants more
throughput than one ingest worker drains, **scale ingest, don't lower the pot**. See
[Sizing the shared pot](../../docs/extractors/solana.md#sizing-the-shared-pot) in the
solana docs.

## Tear down

```bash
docker compose -p <chain>-extractor down          # keeps the state dir (host bind)
docker compose -p shared-pot down                 # ephemeral; nothing persisted
```
