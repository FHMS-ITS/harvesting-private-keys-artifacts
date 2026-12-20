#!/usr/bin/env bash
set -euo pipefail

readonly AE_TAG="ndss27-ae-v1"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
readonly ROOT
readonly OUT="${ROOT}/artifact/out"
readonly IMAGE_NAMES=(bn bn-e5 attack-worker e5-postgres e5-rabbitmq e5-clickhouse artifact)
readonly ARTIFACT_IMAGE="bn-ae/artifact:${AE_TAG}"
readonly E5_PROJECT="bn-ae-e5"
readonly E5_COMPOSE="${ROOT}/artifact/e5/compose.yaml"
readonly E5_SMOKE_CASES=(
  --case-id synth-success-secp256k1-ecdsa-zero-prefix-n4
  --case-id synth-failure-secp256k1-ecdsa
  --case-id synth-dup-r-secp256k1
)
readonly E5_TOTAL=112
readonly E5_VERIFY="${E5_PROJECT}-verify"
readonly E5_BUDGET_SECONDS=1800
readonly E5_IMAGES=(bn-e5 attack-worker e5-postgres e5-rabbitmq e5-clickhouse)
readonly E5_LONG_RUNNING="postgres rabbitmq clickhouse api ingest-worker schedule-dispatch result-handler attack-worker"
readonly E5_ONE_SHOTS="data-init migrate migrate-ch bloom broker-init source-register source-target"
readonly COMPOSE=(env "BN_AE_TAG=${AE_TAG}" docker compose -p "${E5_PROJECT}" -f "${E5_COMPOSE}")
readonly E4_PROJECT="bn-ae-e4"
readonly E4_COMPOSE=(env "BN_AE_TAG=${AE_TAG}" docker compose -p "${E4_PROJECT}" -f "${E5_COMPOSE}"
  --profile tables)

die() { echo "error: $*" >&2; echo "RESULT: FAIL"; exit 1; }

require_image() {
  docker image inspect "bn-ae/$1:${AE_TAG}" >/dev/null 2>&1 \
    || die "image bn-ae/$1:${AE_TAG} missing: run 'artifact/run.sh build' first"
}

build_images() {
  local name ref started args
  echo "building ${IMAGE_NAMES[*]} as bn-ae/*:${AE_TAG}"
  cd "${ROOT}"
  for name in "${IMAGE_NAMES[@]}"; do
    ref="bn-ae/${name}:${AE_TAG}"
    case "${name}" in
      bn) args=(-f Dockerfile.bn --build-arg "BN_BUILD_REVISION=${AE_TAG}" .) ;;
      bn-e5) args=(-f artifact/e5/Dockerfile.bn-e5 --build-arg "BN_IMAGE=bn-ae/bn:${AE_TAG}" .) ;;
      attack-worker)
        args=(-f Dockerfile.attack-worker --build-arg "BN_BUILD_REVISION=${AE_TAG}" .) ;;
      e5-postgres) args=(artifact/e5/postgres) ;;
      e5-rabbitmq) args=(artifact/e5/rabbitmq) ;;
      e5-clickhouse) args=(-f artifact/e5/clickhouse/Dockerfile .) ;;
      artifact) args=(-f Dockerfile.artifact .) ;;
    esac
    started=${SECONDS}
    echo "=== ${ref} ==="
    docker build -t "${ref}" "${args[@]}"
    echo "=== ${ref}: built in $((SECONDS - started)) s ==="
  done
  echo "built: ${IMAGE_NAMES[*]}"
}

run_img() {
  require_image artifact
  mkdir -p "${OUT}"
  docker run --rm --network none \
    --user "$(id -u):$(id -g)" \
    --volume "${OUT}:/artifact/artifact/out:z" \
    "${ARTIFACT_IMAGE}" "$1"
}

in_image_task() {
  local -r py=(pixi run --frozen -e analysis-writeback env "PYTHONPATH=${ROOT}" python -m)
  local -r common=(--bin artifact/.bin --config config/attack-params.json)
  local -r e3_inputs=(--cells artifact/e3/cells.json --claims artifact/e3/claims.json)
  case "$1" in
    E1) "${py[@]}" artifact.e1.runner --samples artifact/samples/e1 \
          --expected artifact/expected/e1.json --bin artifact/.bin --work artifact/out/E1 \
          --sources config/sources.json ;;
    E2) "${py[@]}" artifact.e2.run run "${common[@]}" \
          --reference artifact/expected/e2-reference.json --out artifact/out/E2 --procs 8 ;;
    E2-smoke) "${py[@]}" artifact.e2.run run-smoke "${common[@]}" \
          --reference artifact/expected/e2-smoke-reference.json --out artifact/out/E2-smoke \
          --procs 2 ;;
    E3) "${py[@]}" artifact.e3.run run "${common[@]}" "${e3_inputs[@]}" \
          --out artifact/out/E3 --procs 8 ;;
    E3-smoke) "${py[@]}" artifact.e3.run run-smoke "${common[@]}" "${e3_inputs[@]}" \
          --out artifact/out/E3-smoke --procs 2 ;;
    E4) "${py[@]}" artifact.e4 --pg-url postgres://bn:bn@postgres:5432/bn \
          --ch-url clickhouse://bn:bn@clickhouse:9000/bn --jobs 8 --expected artifact/expected/e4 \
          --paper-macros artifact/paper-macros --out artifact/out/E4/run ;;
  esac
}

in_image() {
  local exp="$1" t tasks failed=()
  [[ "${ROOT}" == /artifact && -d "${ROOT}/.pixi/envs/analysis-writeback" ]] \
    || die "in-image runs only inside ${ARTIFACT_IMAGE}"
  case "${exp}" in
    E1|E2|E3|E4) tasks=("${exp}") ;;
    smoke) tasks=(E1 E2-smoke E3-smoke) ;;
    *) die "in-image: unknown experiment ${exp}" ;;
  esac
  cd "${ROOT}"
  for t in "${tasks[@]}"; do
    echo "=== ${t} ==="
    in_image_task "${t}" || failed+=("${t}")
  done
  echo "=== ${exp}: ${#tasks[@]} task(s), ${#failed[@]} failed${failed[*]:+: ${failed[*]}} ==="
  if [[ ${#failed[@]} -eq 0 ]]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; exit 1; fi
}

e4_teardown() {
  "${E4_COMPOSE[@]}" down --volumes --remove-orphans --timeout 30 >/dev/null 2>&1 \
    || echo "warning: E4 teardown failed; inspect: docker ps -a --filter label=com.docker.compose.project=${E4_PROJECT}" >&2
}

run_e4() {
  local out="${OUT}/E4" name rc=0 started
  for name in artifact bn-e5 e5-postgres e5-clickhouse; do require_image "${name}"; done
  echo "E4: code from image ${ARTIFACT_IMAGE} $(docker image inspect --format '{{.Id}}' \
    "${ARTIFACT_IMAGE}")"
  rm -rf "${out}"
  mkdir -p "${out}"
  e4_teardown
  trap e4_teardown EXIT
  started=${SECONDS}
  if ! "${E4_COMPOSE[@]}" up --detach --wait --wait-timeout 300 postgres clickhouse \
      >"${out}/stack.log" 2>&1; then
    "${E4_COMPOSE[@]}" logs --no-color >>"${out}/stack.log" 2>&1 \
      || echo "warning: compose logs failed" >&2
    die "E4 stack did not become ready; see artifact/out/E4/stack.log"
  fi
  for name in migrate migrate-ch; do
    "${E4_COMPOSE[@]}" run --rm -T "${name}" >>"${out}/stack.log" 2>&1 \
      || die "${name} failed; see artifact/out/E4/stack.log"
  done
  echo "E4: stack ready after $((SECONDS - started)) s"
  "${E4_COMPOSE[@]}" run --rm -T --no-deps --user "$(id -u):$(id -g)" \
    --volume "${out}:/artifact/artifact/out/E4:z" tables | tee "${out}/result.txt" || rc=$?
  e4_teardown
  trap - EXIT
  echo "E4: wall time $((SECONDS - started)) s; outputs in artifact/out/E4/"
  if [[ ${rc} -eq 0 ]]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; fi
  return "${rc}"
}

e5_service_violations() {
  local listing
  listing="$("${COMPOSE[@]}" ps --all --format '{{.Service}} {{.State}} {{.ExitCode}}')" || return 1
  awk -v long=" ${E5_LONG_RUNNING} " -v once=" ${E5_ONE_SHOTS} " '
    index(long, " " $1 " ") && $2 != "running" { print $1 " state=" $2 " exit=" $3 }
    index(once, " " $1 " ") && ($2 != "exited" || $3 != 0) { print $1 " state=" $2 " exit=" $3 }
  ' <<<"${listing}"
}

e5_save_logs() {
  "${COMPOSE[@]}" logs --no-color > "${OUT}/E5/stack.log" 2>&1 \
    || echo "warning: could not save stack logs to artifact/out/E5/stack.log" >&2
}

e5_teardown() {
  if docker container inspect "${E5_VERIFY}" >/dev/null 2>&1; then
    docker rm -f "${E5_VERIFY}" >/dev/null
  fi
  "${COMPOSE[@]}" --profile verify down --volumes --remove-orphans --timeout 30 >/dev/null 2>&1 \
    || echo "warning: E5 teardown failed; inspect: docker ps -a --filter label=com.docker.compose.project=${E5_PROJECT}" >&2
}

run_e5() {
  local want="$1"; shift
  local name
  for name in "${E5_IMAGES[@]}"; do require_image "${name}"; done
  rm -rf "${OUT}/E5"; mkdir -p "${OUT}/E5"
  e5_teardown
  trap e5_teardown EXIT
  local started=${SECONDS}
  if ! timeout --foreground 900 "${COMPOSE[@]}" up --detach --wait --wait-timeout 600; then
    e5_save_logs
    "${COMPOSE[@]}" ps --all >&2 || echo "warning: compose ps failed" >&2
    die "E5 stack did not become ready; logs in artifact/out/E5/stack.log"
  fi
  echo "E5: stack ready after $((SECONDS - started)) s"
  local remaining=$((E5_BUDGET_SECONDS - (SECONDS - started)))
  (( remaining > 60 )) || die "bring-up used the whole ${E5_BUDGET_SECONDS} s budget"
  local rc=0
  timeout --foreground "${remaining}" "${COMPOSE[@]}" --profile verify run -T --name "${E5_VERIFY}" \
    verify verify-pipeline \
      --corpus /opt/bn-ae/corpus/synth \
      --case-manifest /opt/bn-ae/corpus/config-mode.manifest.json \
      --attack-params-config /etc/bn/attack-params.json \
      --concurrency 8 \
      --report-json /tmp/e5-report.json \
      "$@" \
    | tee "${OUT}/E5/verify.txt" || rc=$?
  local bad
  if ! bad="$(e5_service_violations)"; then echo "E5: compose ps failed" >&2; rc=1
  elif [[ -n "${bad}" ]]; then echo "E5: service check failed after verify:" >&2; echo "${bad}" >&2; rc=1
  fi
  if docker container inspect "${E5_VERIFY}" >/dev/null 2>&1; then
    docker cp "${E5_VERIFY}:/tmp/e5-report.json" "${OUT}/E5/report.json" \
      || { echo "E5: no report.json produced" >&2; rc=1; }
  else
    echo "E5: verify container was never created" >&2; rc=1
  fi
  if ! grep -qxF "summary: total=${want} pass=${want} fail=0 error=0" "${OUT}/E5/verify.txt"; then
    echo "E5: expected summary: total=${want} pass=${want} fail=0 error=0" >&2; rc=1
  fi
  e5_save_logs
  echo "E5: wall time $((SECONDS - started)) s; outputs in artifact/out/E5/"
  if [[ ${rc} -eq 0 ]]; then echo "RESULT: PASS"; else echo "RESULT: FAIL"; fi
  return "${rc}"
}

main() {
  local -r usage="usage: artifact/run.sh all|smoke|E1|E2|E3|E4|E5|E5-smoke | build"
  case "${1:-}" in
    in-image) [[ $# -eq 2 ]] || die "${usage}" ;;
    *) [[ $# -eq 1 ]] || die "${usage}" ;;
  esac
  case "$1" in
    build) build_images ;;
    in-image) in_image "$2" ;;
    E1|E2|E3) run_img "$1" ;;
    E4) run_e4 ;;
    E5) run_e5 "${E5_TOTAL}" ;;
    E5-smoke) run_e5 3 "${E5_SMOKE_CASES[@]}" ;;
    smoke)
      run_img smoke || die "E1/E2/E3 smoke failed"
      run_e4 || die "E4 failed"
      run_e5 3 "${E5_SMOKE_CASES[@]}" ;;
    all)
      local exp failed=()
      for exp in E1 E2 E3 E4 E5; do
        echo "=== ${exp} ==="
        "$0" "${exp}" || failed+=("${exp}")
      done
      if [[ ${#failed[@]} -eq 0 ]]; then echo "RESULT: PASS"; else
        echo "failed: ${failed[*]}"; echo "RESULT: FAIL"; exit 1; fi ;;
    *) die "unknown command $1" ;;
  esac
}

main "$@"
