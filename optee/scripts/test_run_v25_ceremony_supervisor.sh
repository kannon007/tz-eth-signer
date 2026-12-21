#!/usr/bin/env bash
set -euo pipefail

# Dedicated shell & dry-run test suite for optee/scripts/run_v25_ceremony_supervisor.sh.
# Uses a local fake `docker` shim to deterministically verify authoritative
# v25_status cursor resumption, batch <= 64 progression, failure->status->recovery,
# single-item fallback, single-instance PID/file locks, RPMB reset guards,
# timeouts, and finite retry bounds without mutating any real QEMU/RPMB state.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SUPERVISOR="${SCRIPT_DIR}/run_v25_ceremony_supervisor.sh"
TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/tz-v25-sup-test.XXXXXX")"
trap 'rm -rf "${TMP_ROOT}"' EXIT

PASS_COUNT=0
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; PASS_COUNT=$((PASS_COUNT + 1)); }

assert_contains() {
  [[ "$1" == *"$2"* ]] || fail "$3 (missing '$2' in: $1)"
}
assert_file_contains() {
  grep -Fq -- "$2" "$1" || { cat "$1" >&2 || true; fail "$3 (missing '$2')"; }
}
assert_file_not_contains() {
  ! grep -Fq -- "$2" "$1" || { cat "$1" >&2 || true; fail "$3 (unexpected '$2')"; }
}

FAKE_DOCKER="${TMP_ROOT}/fake-docker"
cat >"${FAKE_DOCKER}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
DIR="${FAKE_DOCKER_DIR:?FAKE_DOCKER_DIR must be set}"
LOG="${DIR}/calls.log"
STATE="${DIR}/state.env"

load_state() {
  RUNNING=true; START_FAIL=0; SLOT_ID=0; PACKED=0; FINALIZED=false; NOT_INIT=0
  FINAL_ROOT=""; XMSS_PK=""; PROMOTED=false
  STATUS_SLEEP=0; BATCH_SLEEP=0
  FAIL_BATCH_ONCE_PARTIAL=0; FAIL_BATCH_ONCE_ZERO=0; ALWAYS_FAIL_WORK=0
  # shellcheck disable=SC1090
  [[ -f "${STATE}" ]] && source "${STATE}"
}
save_state() {
  cat >"${STATE}" <<STATE_EOF
RUNNING=${RUNNING}
START_FAIL=${START_FAIL}
SLOT_ID=${SLOT_ID}
PACKED=${PACKED}
FINALIZED=${FINALIZED}
NOT_INIT=${NOT_INIT}
FINAL_ROOT=${FINAL_ROOT}
XMSS_PK=${XMSS_PK}
PROMOTED=${PROMOTED}
STATUS_SLEEP=${STATUS_SLEEP}
BATCH_SLEEP=${BATCH_SLEEP}
FAIL_BATCH_ONCE_PARTIAL=${FAIL_BATCH_ONCE_PARTIAL}
FAIL_BATCH_ONCE_ZERO=${FAIL_BATCH_ONCE_ZERO}
ALWAYS_FAIL_WORK=${ALWAYS_FAIL_WORK}
STATE_EOF
}

load_state
subcmd="${1:-}"; shift || true
case "${subcmd}" in
  inspect) printf 'inspect\n' >>"${LOG}"; printf '%s\n' "${RUNNING}" ;;
  start)
    printf 'start\n' >>"${LOG}"
    [[ "${START_FAIL}" == "1" ]] && exit 1
    RUNNING=true; save_state ;;
  exec)
    local_args=("$@"); idx=0
    while ((idx < ${#local_args[@]})); do
      [[ "${local_args[idx]}" == *"tz-qemu-harness" ]] && { idx=$((idx + 1)); break; }
      idx=$((idx + 1))
    done
    hcmd="${local_args[idx]:-}"
    case "${hcmd}" in
      v25_status)
        printf 'v25_status\n' >>"${LOG}"
        ((STATUS_SLEEP > 0)) && sleep "${STATUS_SLEEP}"
        if [[ "${NOT_INIT}" == "1" ]]; then
          echo "v25 status: NotInitialized" >&2; exit 101
        fi
        extra=""
        [[ -n "${FINAL_ROOT}" ]] && extra+=",\"final_root\":\"${FINAL_ROOT}\""
        [[ -n "${XMSS_PK}" ]] && extra+=",\"xmss_pk\":\"${XMSS_PK}\""
        [[ "${PROMOTED}" == "true" ]] && extra+=",\"promoted\":true"
        printf '{"phase":"v25_status","slot_id":%d,"next_chunk":%d,"subchunk_count":%d,"chunk_count":%d,"finalized":%s%s}\n' \
          "${SLOT_ID}" "$((PACKED / 4096))" "$((PACKED % 4096))" "$((PACKED / 4096))" "${FINALIZED}" "${extra}" ;;
      v25_production_batch)
        req_chunk="${local_args[idx+2]}"; req_sub="${local_args[idx+3]}"; req_cnt="${local_args[idx+4]}"
        req_slot_flag="${local_args[idx+5]:-}"; req_slot="${local_args[idx+6]:-}"
        printf 'v25_production_batch %s %s %s %s %s\n' "${req_chunk}" "${req_sub}" "${req_cnt}" "${req_slot_flag}" "${req_slot}" >>"${LOG}"
        ((BATCH_SLEEP > 0)) && sleep "${BATCH_SLEEP}"
        [[ "${req_slot_flag}" == "--slot-id" && "${req_slot}" == "${SLOT_ID}" ]] || { echo "SlotMismatch" >&2; exit 1; }
        ((req_cnt >= 1 && req_cnt <= 64)) || { echo "PolicyViolation" >&2; exit 1; }
        ((req_chunk * 4096 + req_sub == PACKED)) || { echo "CursorMismatch" >&2; exit 1; }
        [[ "${ALWAYS_FAIL_WORK}" == "1" ]] && { echo "persistent batch failure" >&2; exit 1; }
        if ((FAIL_BATCH_ONCE_PARTIAL > 0)); then
          PACKED=$((PACKED + FAIL_BATCH_ONCE_PARTIAL)); FAIL_BATCH_ONCE_PARTIAL=0; save_state
          echo "ssh drop after partial commit" >&2; exit 255
        fi
        if ((FAIL_BATCH_ONCE_ZERO > 0)); then
          FAIL_BATCH_ONCE_ZERO=$((FAIL_BATCH_ONCE_ZERO - 1)); save_state
          echo "batch failure with zero progress" >&2; exit 1
        fi
        PACKED=$((PACKED + req_cnt)); save_state
        printf '{"phase":"v25_production_batch","committed":%d,"next_chunk":%d,"next_subchunk":%d,"error":null}\n' \
          "${req_cnt}" "$((PACKED / 4096))" "$((PACKED % 4096))" ;;
      v25_production_subchunk)
        req_packed="${local_args[idx+2]}"
        printf 'v25_production_subchunk %s\n' "${req_packed}" >>"${LOG}"
        if [[ "${NOT_INIT}" == "1" && "${req_packed}" == "0" ]]; then
          NOT_INIT=0; PACKED=1; save_state
          printf '{"phase":"v25_production_subchunk","chunk":0,"subchunk":0}\n'; exit 0
        fi
        ((req_packed == PACKED)) || { echo "CursorMismatch" >&2; exit 1; }
        [[ "${ALWAYS_FAIL_WORK}" == "1" ]] && { echo "persistent single failure" >&2; exit 1; }
        PACKED=$((PACKED + 1)); save_state
        printf '{"phase":"v25_production_subchunk","chunk":%d,"subchunk":%d}\n' "$((req_packed / 4096))" "$((req_packed % 4096))" ;;
      *) printf 'unknown_harness %s\n' "${hcmd}" >>"${LOG}"; exit 2 ;;
    esac ;;
  *) printf 'forbidden_docker %s\n' "${subcmd}" >>"${LOG}"; exit 99 ;;
esac
EOF
chmod +x "${FAKE_DOCKER}"

new_case_dir() {
  local dir="${TMP_ROOT}/$1"
  mkdir -p "${dir}"; : >"${dir}/calls.log"
  printf '%s\n' "${dir}"
}

test_rpmb_guardrails() {
  if grep -Eq 'docker[[:space:]]+(rm|volume[[:space:]]+rm)|rm[[:space:]].*rpmb|RESET_RPMB=1' "${SUPERVISOR}"; then
    fail "supervisor contains forbidden RPMB deletion or docker rm"
  fi
  local dir out rc=0
  dir="$(new_case_dir rpmb_refuse)"
  out="$(RESET_RPMB=1 FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" \
    STATE_PATH="${dir}/state.json" LOCK_FILE="${dir}/sup.lock" "${SUPERVISOR}" 2>&1)" || rc=$?
  ((rc != 0)) || fail "RESET_RPMB=1 must fail"
  assert_contains "${out}" "strictly forbidden" "RESET_RPMB error"
  [[ ! -s "${dir}/calls.log" ]] || fail "RESET_RPMB=1 must not invoke docker"
  pass "RPMB guardrails and RESET_RPMB=1 refusal"
}

test_config_validation() {
  local dir rc bad_args
  dir="$(new_case_dir cfg_val)"
  for bad_args in "BATCH_SIZE=65" "BATCH_SIZE=0" "BATCH_SIZE=abc" "MODE=invalid" "START_SUBCHUNK=10 END_SUBCHUNK=5"; do
    rc=0
    # shellcheck disable=SC2086
    env ${bad_args} FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" \
      STATE_PATH="${dir}/state.json" LOCK_FILE="${dir}/sup.lock" \
      "${SUPERVISOR}" --dry-run >/dev/null 2>&1 || rc=$?
    ((rc != 0)) || fail "Expected validation failure for: ${bad_args}"
  done
  pass "Configuration validation (BATCH_SIZE <= 64, MODE, bounds)"
}

test_dry_run_and_finalized() {
  local dir out rc=0
  dir="$(new_case_dir dry_offline)"
  out="$(FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" START_SUBCHUNK=0 END_SUBCHUNK=4120 BATCH_SIZE=64 \
    DRY_RUN_STATUS_JSON='{"phase":"v25_status","slot_id":0,"next_chunk":1,"subchunk_count":10,"chunk_count":1,"finalized":false}' \
    "${SUPERVISOR}" --dry-run 2>&1)"
  assert_contains "${out}" "v25_production_batch ${dir}/state.json 1 10 15 --slot-id 0" "offline dry-run planned batch"
  [[ ! -s "${dir}/calls.log" ]] || fail "offline dry-run must not call docker"

  dir="$(new_case_dir dry_live)"
  printf 'PACKED=7\n' >"${dir}/state.env"
  out="$(FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" END_SUBCHUNK=20 "${SUPERVISOR}" --dry-run --mode single 2>&1)"
  assert_contains "${out}" "v25_production_subchunk ${dir}/state.json 7" "live dry-run single plan"
  assert_file_contains "${dir}/calls.log" "v25_status" "live dry-run queries v25_status"
  assert_file_not_contains "${dir}/calls.log" "v25_production_" "live dry-run must not mutate"
  [[ ! -f "${dir}/state.json.host" ]] || fail "dry-run must not write host telemetry"

  dir="$(new_case_dir dry_stopped)"
  printf 'RUNNING=false\n' >"${dir}/state.env"
  rc=0
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" "${SUPERVISOR}" --dry-run >/dev/null 2>&1 || rc=$?
  ((rc != 0)) || fail "dry-run must fail when container is stopped"
  assert_file_not_contains "${dir}/calls.log" "start" "dry-run must never run docker start"

  dir="$(new_case_dir already_finalized)"
  printf 'PACKED=0\nFINALIZED=true\n' >"${dir}/state.env"
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 "${SUPERVISOR}" >/dev/null 2>&1
  assert_file_not_contains "${dir}/calls.log" "v25_production_" "finalized ceremony must not submit work"
  pass "Dry-run mode (offline, live read-only, stopped container) and finalized no-op"
}

test_batch_chunk_boundary() {
  local dir
  dir="$(new_case_dir batch_boundary)"
  printf 'PACKED=4030\n' >"${dir}/state.env"
  printf '{"last_committed_subchunk":999999}\n' >"${dir}/state.json.host"

  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    START_SUBCHUNK=0 END_SUBCHUNK=4100 BATCH_SIZE=64 "${SUPERVISOR}" >/dev/null 2>&1

  assert_file_contains "${dir}/calls.log" "v25_production_batch 0 4030 64 --slot-id 0" "first batch capped at 64"
  assert_file_contains "${dir}/calls.log" "v25_production_batch 0 4094 7 --slot-id 0" "final batch crosses chunk boundary"
  assert_file_contains "${dir}/state.json.host" '"next_chunk":1,"subchunk_count":5,"chunk_count":1,"next_packed_subchunk":4101,"last_committed_subchunk":4100' "authoritative host telemetry"
  pass "Authoritative v25_status batch progression and chunk boundary crossing"
}

test_partial_commit_recovery() {
  local dir seq
  dir="$(new_case_dir partial_recover)"
  printf 'PACKED=0\nFAIL_BATCH_ONCE_PARTIAL=10\n' >"${dir}/state.env"

  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    START_SUBCHUNK=0 END_SUBCHUNK=73 BATCH_SIZE=64 "${SUPERVISOR}" >/dev/null 2>&1

  seq="$(grep -E '^v25_' "${dir}/calls.log" | tr '\n' '|')"
  assert_contains "${seq}" \
    "v25_status|v25_production_batch 0 0 64 --slot-id 0|v25_status|v25_production_batch 0 10 64 --slot-id 0|v25_status|" \
    "must query v25_status after failed batch and resume from committed cursor 10"
  pass "Partial commit failure -> v25_status -> resume from true cursor"
}

test_single_fallback_and_bootstrap() {
  local dir seq rc=0
  dir="$(new_case_dir single_fallback)"
  printf 'PACKED=0\nFAIL_BATCH_ONCE_ZERO=1\n' >"${dir}/state.env"

  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    START_SUBCHUNK=0 END_SUBCHUNK=4 BATCH_SIZE=64 FALLBACK_AFTER_FAILURES=1 "${SUPERVISOR}" >/dev/null 2>&1

  seq="$(grep -E '^v25_' "${dir}/calls.log" | tr '\n' '|')"
  assert_contains "${seq}" \
    "v25_status|v25_production_batch 0 0 5 --slot-id 0|v25_status|v25_production_subchunk 0|v25_status|v25_production_batch 0 1 4 --slot-id 0|v25_status|" \
    "zero-progress batch failure must check v25_status, fallback to single, re-check v25_status, and resume batch"

  dir="$(new_case_dir explicit_single)"
  printf 'PACKED=0\n' >"${dir}/state.env"
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    START_SUBCHUNK=0 END_SUBCHUNK=1 "${SUPERVISOR}" --mode single >/dev/null 2>&1
  assert_file_not_contains "${dir}/calls.log" "v25_production_batch" "single mode must not call batch"
  assert_file_contains "${dir}/calls.log" "v25_production_subchunk 0" "single mode commits 0"
  assert_file_contains "${dir}/calls.log" "v25_production_subchunk 1" "single mode commits 1"

  # NotInitialized fails closed by default; explicit ALLOW_BOOTSTRAP_SUBCHUNK0=1 initializes subchunk 0.
  dir="$(new_case_dir not_init)"
  printf 'NOT_INIT=1\n' >"${dir}/state.env"
  rc=0
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 END_SUBCHUNK=2 \
    "${SUPERVISOR}" >/dev/null 2>&1 || rc=$?
  ((rc != 0)) || fail "NotInitialized must fail closed by default"
  ALLOW_BOOTSTRAP_SUBCHUNK0=1 FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" \
    STATE_PATH="${dir}/state.json" LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 \
    START_WAIT_SECONDS=0 END_SUBCHUNK=2 "${SUPERVISOR}" >/dev/null 2>&1
  assert_file_contains "${dir}/calls.log" "v25_production_subchunk 0" "bootstrap initializes subchunk 0"
  assert_file_contains "${dir}/calls.log" "v25_production_batch 0 1 2 --slot-id 0" "post-bootstrap resumes batch via v25_status"
  pass "Single-item fallback, explicit single mode, and NotInitialized fail-closed/bootstrap"
}

test_single_instance_lock() {
  local backends=("mkdir")
  command -v flock >/dev/null 2>&1 && backends+=("flock")

  local b dir dir2 out2 rc2 pid1
  for b in "${backends[@]}"; do
    dir="$(new_case_dir "lock_${b}")"
    printf 'PACKED=0\nBATCH_SLEEP=2\n' >"${dir}/state.env"
    FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
      LOCK_FILE="${dir}/shared.lock" LOCK_BACKEND="${b}" \
      RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 END_SUBCHUNK=0 "${SUPERVISOR}" >/dev/null 2>&1 &
    pid1=$!

    sleep 1
    dir2="$(new_case_dir "lock_${b}_second")"
    rc2=0
    out2="$(FAKE_DOCKER_DIR="${dir2}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir2}/state.json" \
      LOCK_FILE="${dir}/shared.lock" LOCK_BACKEND="${b}" \
      RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 END_SUBCHUNK=0 "${SUPERVISOR}" 2>&1)" || rc2=$?
    ((rc2 != 0)) || fail "Second concurrent instance (${b}) must be rejected"
    assert_contains "${out2}" "already running" "lock contention message (${b})"
    [[ ! -s "${dir2}/calls.log" ]] || fail "Contending instance (${b}) must not invoke docker"

    wait "${pid1}" || fail "First instance (${b}) should have succeeded"
    FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
      LOCK_FILE="${dir}/shared.lock" LOCK_BACKEND="${b}" \
      RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 END_SUBCHUNK=0 "${SUPERVISOR}" >/dev/null 2>&1
  done

  local sdir
  sdir="$(new_case_dir lock_stale_mkdir)"
  printf 'PACKED=0\nFINALIZED=true\n' >"${sdir}/state.env"
  mkdir -p "${sdir}/stale.lock.d"; printf '999999\n' >"${sdir}/stale.lock.d/pid"
  FAKE_DOCKER_DIR="${sdir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${sdir}/state.json" \
    LOCK_FILE="${sdir}/stale.lock" LOCK_BACKEND="mkdir" \
    RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 END_SUBCHUNK=0 "${SUPERVISOR}" >/dev/null 2>&1
  pass "Single-instance locking (${backends[*]}) and stale PID recovery"
}

test_timeouts_and_finite_retries() {
  local dir rc count

  dir="$(new_case_dir timeout_status)"
  printf 'PACKED=0\nSTATUS_SLEEP=3\n' >"${dir}/state.env"
  rc=0
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    STATUS_TIMEOUT_SECONDS=1 MAX_STATUS_RETRIES=2 END_SUBCHUNK=0 "${SUPERVISOR}" >/dev/null 2>&1 || rc=$?
  ((rc != 0)) || fail "Hanging v25_status must timeout and fail"
  count="$(grep -c '^v25_status$' "${dir}/calls.log")"
  ((count == 2)) || fail "Expected exactly 2 status attempts, got ${count}"

  dir="$(new_case_dir docker_retries)"
  printf 'RUNNING=false\nSTART_FAIL=1\n' >"${dir}/state.env"
  rc=0
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    MAX_DOCKER_RETRIES=2 MAX_STATUS_RETRIES=1 END_SUBCHUNK=0 "${SUPERVISOR}" >/dev/null 2>&1 || rc=$?
  ((rc != 0)) || fail "Failing docker start must abort after MAX_DOCKER_RETRIES"
  count="$(grep -c '^start$' "${dir}/calls.log")"
  ((count == 2)) || fail "Expected exactly 2 docker start attempts, got ${count}"

  dir="$(new_case_dir work_retries)"
  printf 'PACKED=0\nALWAYS_FAIL_WORK=1\n' >"${dir}/state.env"
  rc=0
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    MAX_CONSECUTIVE_FAILURES=3 FALLBACK_AFTER_FAILURES=1 END_SUBCHUNK=10 "${SUPERVISOR}" >/dev/null 2>&1 || rc=$?
  ((rc != 0)) || fail "Persistent work failure must abort after MAX_CONSECUTIVE_FAILURES"
  count="$(grep -c '^v25_production_' "${dir}/calls.log")"
  ((count == 3)) || fail "Expected exactly 3 work attempts before abort, got ${count}"
  pass "Timeouts and finite retry bounds (status, docker start, work failures)"
}

test_nonzero_slot_and_optional_fields() {
  local dir out
  dir="$(new_case_dir slot_three)"
  printf 'SLOT_ID=3\nPACKED=2\nFINAL_ROOT=deadbeef\nXMSS_PK=cafebabe\nPROMOTED=true\n' >"${dir}/state.env"
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    START_SUBCHUNK=2 END_SUBCHUNK=4 BATCH_SIZE=64 "${SUPERVISOR}" >/dev/null 2>&1
  assert_file_contains "${dir}/calls.log" "v25_production_batch 0 2 3 --slot-id 3" "non-zero slot_id forwarded"
  assert_file_contains "${dir}/state.json.host" '"slot_id":3,' "telemetry records slot_id 3"
  assert_file_contains "${dir}/state.json.host" '"promoted":true' "telemetry records promoted"

  out="$(FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" START_SUBCHUNK=0 END_SUBCHUNK=10 BATCH_SIZE=8 \
    DRY_RUN_STATUS_JSON='{"phase":"v25_status","slot_id":3,"next_chunk":0,"subchunk_count":2,"chunk_count":0,"finalized":false,"final_root":null,"xmss_pk":null,"promoted":false}' \
    "${SUPERVISOR}" --dry-run 2>&1)"
  assert_contains "${out}" "v25_production_batch ${dir}/state.json 0 2 8 --slot-id 3" "dry-run forwards slot_id 3"
  pass "Non-zero slot_id forwarding and optional status fields (final_root/xmss_pk/promoted)"
}

test_final_subchunk_requires_finalized() {
  local dir out rc=0
  dir="$(new_case_dir final_not_finalized)"
  printf 'PACKED=16777216\nFINALIZED=false\n' >"${dir}/state.env"
  out="$(FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    START_SUBCHUNK=0 END_SUBCHUNK=16777215 "${SUPERVISOR}" 2>&1)" || rc=$?
  ((rc != 0)) || fail "END_SUBCHUNK=16777215 with PACKED=16777216 and finalized=false must fail closed"
  assert_contains "${out}" "finalized=false" "missing finalized error message"
  assert_file_not_contains "${dir}/calls.log" "v25_production_" "must not submit past max subchunk"

  dir="$(new_case_dir final_is_finalized)"
  printf 'PACKED=16777216\nFINALIZED=true\nFINAL_ROOT=00112233\nXMSS_PK=44556677\nPROMOTED=true\n' >"${dir}/state.env"
  FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" STATE_PATH="${dir}/state.json" \
    LOCK_FILE="${dir}/sup.lock" RETRY_DELAY_SECONDS=0 START_WAIT_SECONDS=0 \
    START_SUBCHUNK=0 END_SUBCHUNK=16777215 "${SUPERVISOR}" >/dev/null 2>&1
  assert_file_not_contains "${dir}/calls.log" "v25_production_" "finalized=true at max subchunk exits 0 cleanly"
  pass "END_SUBCHUNK=16777215 requires finalized=true (fail-closed when false, exit 0 when true)"
}

test_ssh_loopback_guard() {
  local dir out rc=0
  dir="$(new_case_dir ssh_non_loopback)"
  out="$(SSH_HOST="root@10.0.0.5" FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" \
    STATE_PATH="${dir}/state.json" LOCK_FILE="${dir}/sup.lock" "${SUPERVISOR}" --dry-run 2>&1)" || rc=$?
  ((rc != 0)) || fail "Non-loopback SSH_HOST=root@10.0.0.5 must be rejected"
  assert_contains "${out}" "non-loopback SSH_HOST" "non-loopback SSH error"
  [[ ! -s "${dir}/calls.log" ]] || fail "Rejected SSH_HOST must not invoke docker"

  for h in "root@localhost" "127.0.0.1" "localhost"; do
    SSH_HOST="${h}" FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" \
      STATE_PATH="${dir}/state.json" LOCK_FILE="${dir}/sup.lock" \
      DRY_RUN_STATUS_JSON='{"phase":"v25_status","slot_id":0,"next_chunk":0,"subchunk_count":0,"chunk_count":0,"finalized":true}' \
      "${SUPERVISOR}" --dry-run >/dev/null 2>&1
  done
  ALLOW_NON_LOOPBACK_SSH=1 SSH_HOST="root@10.0.0.5" FAKE_DOCKER_DIR="${dir}" DOCKER_BIN="${FAKE_DOCKER}" \
    STATE_PATH="${dir}/state.json" LOCK_FILE="${dir}/sup.lock" \
    DRY_RUN_STATUS_JSON='{"phase":"v25_status","slot_id":0,"next_chunk":0,"subchunk_count":0,"chunk_count":0,"finalized":true}' \
    "${SUPERVISOR}" --dry-run >/dev/null 2>&1
  pass "SSH_HOST loopback guard (rejects root@10.0.0.5, allows loopback and explicit override)"
}

test_rpmb_guardrails
test_config_validation
test_dry_run_and_finalized
test_batch_chunk_boundary
test_partial_commit_recovery
test_single_fallback_and_bootstrap
test_single_instance_lock
test_timeouts_and_finite_retries
test_nonzero_slot_and_optional_fields
test_final_subchunk_requires_finalized
test_ssh_loopback_guard

printf '\nALL %d SUPERVISOR TESTS PASSED\n' "${PASS_COUNT}"
