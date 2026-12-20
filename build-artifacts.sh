#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

REBUILD=0
DRY_RUN=0
SKIP_CORRELATIONS=0
SKIP_FUNDS=0
SKIP_XSCAN=0
JOBS="$(nproc 2>/dev/null || echo 8)"
FUNDS_AS_OF=""
FUNDS_CUTOFFS=""
OVERRIDES=""
PG_URL_ARG=""
CH_URL_ARG=""
OUT_DIR_ARG=""
SKIP_FUNDS_CHAINS_SET=" "
while [ $# -gt 0 ]; do
  case "$1" in
    --rebuild) REBUILD=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --skip-correlations) SKIP_CORRELATIONS=1 ;;
    --skip-funds) SKIP_FUNDS=1 ;;
    --skip-funds-chain) shift; SKIP_FUNDS_CHAINS_SET+="${1:?--skip-funds-chain needs a chain} " ;;
    --skip-cross-source-scan) SKIP_XSCAN=1 ;;
    --jobs) shift; JOBS="${1:?--jobs needs a value}" ;;
    --funds-as-of) shift; FUNDS_AS_OF="${1:?--funds-as-of needs a date}" ;;
    --funds-cutoffs) shift; FUNDS_CUTOFFS="${1:?--funds-cutoffs needs a value}" ;;
    --overrides) shift; OVERRIDES="${1:?--overrides needs a sidecar path}" ;;
    --pg-url) shift; PG_URL_ARG="${1:?--pg-url needs a DSN}" ;;
    --ch-url) shift; CH_URL_ARG="${1:?--ch-url needs a DSN}" ;;
    --out-dir) shift; OUT_DIR_ARG="${1:?--out-dir needs a directory}" ;;
    -h|--help) sed -n '2,57p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -n "$OVERRIDES" ] && [ ! -f "$OVERRIDES" ]; then
  echo "error: --overrides sidecar not found: $OVERRIDES" >&2
  exit 1
fi

if [ -n "$FUNDS_AS_OF" ] && [ -n "$FUNDS_CUTOFFS" ]; then
  echo "error: --funds-as-of and --funds-cutoffs are mutually exclusive" >&2
  exit 2
fi

FUNDS_CHAINS="bitcoin solana ethereum cardano gnosis polygon bsc"

for _sk in $SKIP_FUNDS_CHAINS_SET; do
  case " $FUNDS_CHAINS " in
    *" $_sk "*) ;;
    *) echo "error: --skip-funds-chain '$_sk' is not a known chain (one of: $FUNDS_CHAINS)" >&2
       exit 2 ;;
  esac
done
unset _sk

funds_chain_skipped() { case "$SKIP_FUNDS_CHAINS_SET" in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

declare -A FUNDS_CUTOFFS_MAP=()
if [ -n "$FUNDS_CUTOFFS" ]; then
  IFS=',' read -r -a _pairs <<<"$FUNDS_CUTOFFS"
  for _pair in "${_pairs[@]}"; do
    case "$_pair" in
      *=*) ;;
      *) echo "error: --funds-cutoffs pair '$_pair' has no '=' (expected chain=N)" >&2; exit 2 ;;
    esac
    _chain="${_pair%%=*}"
    _block="${_pair#*=}"
    if [ -z "$_chain" ] || [ -z "$_block" ]; then
      echo "error: --funds-cutoffs pair '$_pair' has an empty chain or block" >&2; exit 2
    fi
    case " $FUNDS_CHAINS " in
      *" $_chain "*) ;;
      *) echo "error: --funds-cutoffs chain '$_chain' is not a known chain (one of: $FUNDS_CHAINS)" >&2
         exit 2 ;;
    esac
    if ! [[ "$_block" =~ ^[0-9]+$ ]]; then
      echo "error: --funds-cutoffs block '$_block' for chain '$_chain' is not a non-negative integer" >&2
      exit 2
    fi
    FUNDS_CUTOFFS_MAP["$_chain"]="$_block"
  done
  unset _pairs _pair _chain _block
fi

REBUILD_ARGS=()
[ "$REBUILD" = 1 ] && REBUILD_ARGS=(--rebuild)

FUNDS_JOBS=$(( JOBS < 64 ? JOBS : 64 ))

STAMP="$(date +%Y-%m-%d_%H%M%S)"
if [ -n "$OUT_DIR_ARG" ]; then
  if [ -e "$OUT_DIR_ARG" ]; then
    echo "error: --out-dir $OUT_DIR_ARG already exists" >&2
    exit 1
  fi
  mkdir -p "$OUT_DIR_ARG"
  ART="$(cd "$OUT_DIR_ARG" && pwd)"
else
  ART="$REPO_ROOT/artifacts_${STAMP}"
fi
mkdir -p "$ART/tables" "$ART/figures" "$ART/funds"
LOG="$ART/build.log"
: > "$LOG"

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$LOG"; }

run() {
  printf '+ %s\n' "$*" | tee -a "$LOG"
  [ "$DRY_RUN" = 1 ] && return 0
  "$@" 2>&1 | tee -a "$LOG"
}

PIXI=(pixi run --manifest-path "$REPO_ROOT/pyproject.toml" -e analysis-writeback)
DASHBOARD="$REPO_ROOT/analysis/dashboard.sqlite"
CORRELATIONS="$REPO_ROOT/analysis/correlations.sqlite"
OVERRIDDEN="$REPO_ROOT/analysis/dashboard-overridden.sqlite"

OVERRIDE_ARGS=()
SCATTER_DASHBOARD="$DASHBOARD"
if [ -n "$OVERRIDES" ]; then
  OVERRIDE_ARGS=(--overrides "$OVERRIDES" --overridden-out "$OVERRIDDEN")
  SCATTER_DASHBOARD="$OVERRIDDEN"
fi

if [ -n "$PG_URL_ARG" ]; then
  export BN_PG_URL="$PG_URL_ARG"
else
  if [ ! -f "$REPO_ROOT/.env" ]; then
    echo "error: $REPO_ROOT/.env not found — cannot derive the Postgres DSN (or pass --pg-url)" >&2
    exit 1
  fi
  set -a; . "$REPO_ROOT/.env"; set +a
  export BN_PG_URL="postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@127.0.0.1:${POSTGRES_HOST_PORT}/${POSTGRES_DATABASE}"
fi

if [ -n "$CH_URL_ARG" ]; then
  export BN_CH_URL="$CH_URL_ARG"
  log "ClickHouse: --ch-url given — CPU-hours/years macros will be populated"
elif CH_CID="$(docker compose ps -q clickhouse 2>/dev/null || true)"; [ -n "$CH_CID" ]; then
  CH_PW="$(docker inspect "$CH_CID" \
    --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n 's/^CLICKHOUSE_PASSWORD=//p' | head -1)"
  CH_ADDR="$(docker compose port clickhouse 9000 2>/dev/null | head -1)"
  if [ -z "$CH_ADDR" ]; then
    echo "error: clickhouse is up but its native port 9000 is not published on the host" >&2
    exit 1
  fi
  export BN_CH_URL="clickhouse://bn:${CH_PW:-bn}@${CH_ADDR}/bn"
  log "ClickHouse: up ($CH_ADDR) — CPU-hours/years macros will be populated"
else
  log "ClickHouse: not running — numbers.tex CPU-hours/years macros will render \\todo{MISSING}"
fi

log "artifacts dir: $ART"
log "jobs=$JOBS rebuild=$REBUILD dry-run=$DRY_RUN funds-as-of=${FUNDS_AS_OF:-(none)} funds-cutoffs=${FUNDS_CUTOFFS:-(none)}"

ERIGON_ETHEREUM_URL="${BN_ERIGON_ETHEREUM_URL:-http://127.0.0.1:8545}"
CARDANO_DBSYNC_URL="${BN_CARDANO_DBSYNC_URL:-postgresql://cexplorer:dbsync@127.0.0.1:5433/cexplorer}"
FUNDS_OK=()
FUNDS_SKIP=()

snapshot_funds_sqlite() {
  local chain="$1" sqlite="$2" figs="$3"
  if cp --reflink=auto "$sqlite" "$ART/funds/funds-${chain}.sqlite"; then
    [ -d "$figs" ] && cp -a "$figs" "$ART/funds/" 2>/dev/null || true
    FUNDS_OK+=("$chain")
  else
    log "WARN funds/$chain built OK but snapshotting $sqlite -> $ART/funds FAILED; it will be" \
        "ABSENT from --funds-dir and would silently undercount \\totalfundsusd. Fix and re-run."
    FUNDS_SKIP+=("$chain")
  fi
}
build_funds() {
  local chain="$1"; shift
  local extra=("$@")
  if funds_chain_skipped "$chain"; then
    log "SKIP funds/$chain — excluded via --skip-funds-chain"
    FUNDS_SKIP+=("$chain")
    return 0
  fi
  local sqlite="$REPO_ROOT/analysis/funds-${chain}.sqlite"
  local figs="$REPO_ROOT/analysis/funds-${chain}-figures"
  local cutoff_args=()
  if [ -n "${FUNDS_CUTOFFS_MAP[$chain]:-}" ]; then
    cutoff_args=(--cutoff-block "${FUNDS_CUTOFFS_MAP[$chain]}")
  elif [ -n "$FUNDS_AS_OF" ]; then
    cutoff_args=(--as-of "$FUNDS_AS_OF")
  fi
  log "-- funds: $chain --"
  if ! run "${PIXI[@]}" report-funds "$chain" --sqlite "$sqlite" --figures-dir "$figs" \
      --jobs "$FUNDS_JOBS" "${extra[@]}" "${cutoff_args[@]}" "${REBUILD_ARGS[@]}"; then
    log "SKIP funds/$chain — report-funds exited non-zero; see the log above for the cause" \
        "(e.g. node unreachable, missing endpoint, or a build error / traceback)"
    FUNDS_SKIP+=("$chain")
    return 0
  fi
  if [ "$DRY_RUN" = 1 ]; then
    FUNDS_OK+=("$chain")
    return 0
  fi
  snapshot_funds_sqlite "$chain" "$sqlite" "$figs"
}

build_funds_solana() {
  if funds_chain_skipped "solana"; then
    log "SKIP funds/solana — excluded via --skip-funds-chain"
    FUNDS_SKIP+=("solana")
    return 0
  fi
  local sqlite="$REPO_ROOT/analysis/funds-solana.sqlite"
  local figs="$REPO_ROOT/analysis/funds-solana-figures"
  log "-- funds: solana --"
  if [ -z "${BN_SOLANA_SNAPSHOT_WORKDIR:-}" ]; then
    log "SKIP funds/solana — BN_SOLANA_SNAPSHOT_WORKDIR unset (needs a hundreds-of-GB scratch dir" \
        "for the snapshot download + unpacked accounts); set it to enable the solana leg"
    FUNDS_SKIP+=("solana")
    return 0
  fi
  local sel_args=()
  if [ -n "${FUNDS_CUTOFFS_MAP[solana]:-}" ]; then
    sel_args=(--slot "${FUNDS_CUTOFFS_MAP[solana]}")
  elif [ -n "$FUNDS_AS_OF" ]; then
    sel_args=(--no-download)
    log "WARN funds/solana can't pin to a date; using the newest LOCAL snapshot artifact (no download)"
  fi
  local artifact="$BN_SOLANA_SNAPSHOT_WORKDIR/solana-balances.sqlite"
  if ! run "${PIXI[@]}" python "$REPO_ROOT/scripts/solana-snapshot-balances.py" \
      --work-dir "$BN_SOLANA_SNAPSHOT_WORKDIR" "${sel_args[@]}"; then
    log "SKIP funds/solana — snapshot-balances select/build exited non-zero; see the log above" \
        "for the cause (e.g. pinned artifact absent, download / bank load, or a build error)"
    FUNDS_SKIP+=("solana")
    return 0
  fi
  if ! run "${PIXI[@]}" report-funds solana --solana-snapshot "$artifact" \
      --sqlite "$sqlite" --figures-dir "$figs" --rebuild; then
    log "SKIP funds/solana — report-funds failed against $artifact; see log"
    FUNDS_SKIP+=("solana")
    return 0
  fi
  if [ "$DRY_RUN" = 1 ]; then
    FUNDS_OK+=("solana")
    return 0
  fi
  snapshot_funds_sqlite "solana" "$sqlite" "$figs"
}

if [ "$SKIP_FUNDS" = 1 ]; then
  log "== [1/5] funds — SKIPPED (--skip-funds) =="
else
  log "== [1/5] funds (best-effort per chain) =="
  build_funds bitcoin
  build_funds_solana
  build_funds ethereum --erigon-url "$ERIGON_ETHEREUM_URL"
  build_funds cardano --cardano-dbsync-url "$CARDANO_DBSYNC_URL"
  for chain in gnosis polygon bsc; do
    var="BN_ERIGON_$(printf '%s' "$chain" | tr '[:lower:]' '[:upper:]')_URL"
    if [ -n "${!var:-}" ]; then build_funds "$chain" --erigon-url "${!var}"; else
      log "SKIP funds/$chain — no $var configured"; FUNDS_SKIP+=("$chain"); fi
  done
fi

if [ "$SKIP_CORRELATIONS" = 1 ]; then
  log "== [2/5] correlations — SKIPPED (--skip-correlations) =="
else
  log "== [2/5] correlate (per-signature correlation hunt) =="
  run "${PIXI[@]}" correlate --sqlite "$CORRELATIONS" --jobs "$JOBS" "${REBUILD_ARGS[@]}"
fi
CORR_ARGS=()
[ -f "$CORRELATIONS" ] && CORR_ARGS=(--correlations "$CORRELATIONS")
XSCAN_ARGS=()
[ "$SKIP_XSCAN" = 0 ] && XSCAN_ARGS=(--cross-source-scan)

shopt -s nullglob
_funds_sqlites=("$ART/funds"/funds-*.sqlite)
shopt -u nullglob
FUNDS_DIR_ARGS=()
if [ "${#_funds_sqlites[@]}" -gt 0 ]; then
  FUNDS_DIR_ARGS=(--funds-dir "$ART/funds")
else
  log "no funds sqlites built this run — numbers.tex \\totalfundsusd will render \\todo{MISSING}"
fi
log "== [3/5] paper-artifacts (analyze SQLite + sources.tex + numbers.tex + findings.tex) =="
[ -n "$OVERRIDES" ] && log "applying manual-review overrides from $OVERRIDES -> $OVERRIDDEN"
run "${PIXI[@]}" paper-artifacts \
  --sqlite "$DASHBOARD" --out-dir "$ART/tables" --jobs "$JOBS" "${REBUILD_ARGS[@]}" \
  "${FUNDS_DIR_ARGS[@]}" "${CORR_ARGS[@]}" "${XSCAN_ARGS[@]}" "${OVERRIDE_ARGS[@]}"

log "== [4/5] figures (per-key bias scatter + funds-over-time) =="
run "${PIXI[@]}" scatter --sqlite "$SCATTER_DASHBOARD" --out "$ART/figures" || \
  log "WARN scatter step failed (needs the analyze SQLite + Postgres) — continuing"
shopt -s nullglob
for figdir in "$ART/funds"/funds-*-figures; do
  chain="$(basename "$figdir")"; chain="${chain#funds-}"; chain="${chain%-figures}"
  for f in "$figdir"/*.png "$figdir"/*.pdf; do
    base="$(basename "$f")"
    cp "$f" "$ART/figures/funds-${chain}-${base#funds-}" || \
      log "WARN could not copy $f into figures/ — continuing"
  done
done
shopt -u nullglob

log "== [5/5] snapshot sqlites into artifacts dir =="
if [ "$DRY_RUN" = 1 ]; then
  log "+ cp --reflink=auto $DASHBOARD $CORRELATIONS -> $ART/"
else
  [ -f "$DASHBOARD" ] && cp --reflink=auto "$DASHBOARD" "$ART/dashboard.sqlite" && \
    log "copied dashboard.sqlite ($(du -h "$ART/dashboard.sqlite" | cut -f1))"
  if [ -n "$OVERRIDES" ] && [ -f "$OVERRIDDEN" ]; then
    cp --reflink=auto "$OVERRIDDEN" "$ART/dashboard-overridden.sqlite" && \
      log "copied dashboard-overridden.sqlite ($(du -h "$ART/dashboard-overridden.sqlite" | cut -f1))"
  fi
  if [ "$SKIP_CORRELATIONS" != 1 ] && [ -f "$CORRELATIONS" ]; then
    cp --reflink=auto "$CORRELATIONS" "$ART/correlations.sqlite" && \
      log "copied correlations.sqlite ($(du -h "$ART/correlations.sqlite" | cut -f1))"
  fi
fi

{
  echo "# build-artifacts manifest — $STAMP"
  echo "jobs=$JOBS rebuild=$REBUILD funds-as-of=${FUNDS_AS_OF:-(none)} funds-cutoffs=${FUNDS_CUTOFFS:-(none)}"
  echo
  echo "## files"
  ( cd "$ART" && find . -type f -not -name build.log -not -name MANIFEST.txt \
      -printf '%10s  %p\n' | sort -k2 )
  echo
  echo "## funds built:   ${FUNDS_OK[*]:-(none)}"
  echo "## funds skipped: ${FUNDS_SKIP[*]:-(none)}"
} > "$ART/MANIFEST.txt"

log "done. artifacts in: $ART"
log "funds built: ${FUNDS_OK[*]:-(none)} | skipped: ${FUNDS_SKIP[*]:-(none)}"
[ "$DRY_RUN" = 1 ] && log "(dry-run — nothing was executed)"
cat "$ART/MANIFEST.txt"
