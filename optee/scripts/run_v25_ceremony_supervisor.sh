#!/usr/bin/env bash
set -euo pipefail

# Single-instance, crash-resumable host supervisor for the QEMU/OP-TEE v25
# production ceremony.
#   - Secure World `v25_status` is the sole authority for the next cursor.
#   - Never resets or deletes RPMB state (refuses to run if RESET_RPMB is set).
#   - Enforces single-instance execution via flock (or atomic PID lockdir fallback).
#   - Defaults to `v25_production_batch` (capped at 1..=64), always queries
#     `v25_status` after failure before recovering, and retains
#     `v25_production_subchunk` single-item fallback.
#   - Enforces timeouts and finite retries on all Docker and SSH calls.

readonly V25_CHUNKS_TOTAL=4096
readonly V25_SUBCHUNKS_PER_CHUNK=4096
readonly V25_MAX_PACKED_SUBCHUNK=$((V25_CHUNKS_TOTAL * V25_SUBCHUNKS_PER_CHUNK - 1))
readonly V25_MAX_BATCH_LIMIT=64

CONTAINER_NAME="${CONTAINER_NAME:-arm-tz-signer-qemu}"
START_SUBCHUNK="${START_SUBCHUNK:-0}"
END_SUBCHUNK="${END_SUBCHUNK:-4095}"
STATE_PATH="${STATE_PATH:-/tmp/v25-supervisor-state.json}"
SSH_KEY="${SSH_KEY:-/opt/teaclave/qemu_dev_ssh}"
SSH_CONTROL_PATH="${SSH_CONTROL_PATH:-/tmp/tz-v25-qemu-ssh-%r@%h:%p}"
SSH_HOST="${SSH_HOST:-root@127.0.0.1}"
SSH_PORT="${SSH_PORT:-2222}"
SSH_CONNECT_TIMEOUT="${SSH_CONNECT_TIMEOUT:-12}"
SSH_CONTROL_PERSIST="${SSH_CONTROL_PERSIST:-600}"
SSH_SERVER_ALIVE_INTERVAL="${SSH_SERVER_ALIVE_INTERVAL:-15}"
SSH_SERVER_ALIVE_COUNT_MAX="${SSH_SERVER_ALIVE_COUNT_MAX:-3}"
ALLOW_NON_LOOPBACK_SSH="${ALLOW_NON_LOOPBACK_SSH:-0}"

DOCKER_BIN="${DOCKER_BIN:-docker}"
HARNESS_BIN="${HARNESS_BIN:-/mnt/host/bin/tz-qemu-harness}"
MODE="${MODE:-batch}"
BATCH_SIZE="${BATCH_SIZE:-64}"
ENABLE_SINGLE_FALLBACK="${ENABLE_SINGLE_FALLBACK:-1}"
FALLBACK_AFTER_FAILURES="${FALLBACK_AFTER_FAILURES:-1}"
ALLOW_BOOTSTRAP_SUBCHUNK0="${ALLOW_BOOTSTRAP_SUBCHUNK0:-0}"

DOCKER_TIMEOUT_SECONDS="${DOCKER_TIMEOUT_SECONDS:-30}"
STATUS_TIMEOUT_SECONDS="${STATUS_TIMEOUT_SECONDS:-45}"
BATCH_TIMEOUT_SECONDS="${BATCH_TIMEOUT_SECONDS:-600}"
SINGLE_TIMEOUT_SECONDS="${SINGLE_TIMEOUT_SECONDS:-120}"

MAX_DOCKER_RETRIES="${MAX_DOCKER_RETRIES:-3}"
MAX_STATUS_RETRIES="${MAX_STATUS_RETRIES:-5}"
MAX_CONSECUTIVE_FAILURES="${MAX_CONSECUTIVE_FAILURES:-6}"
RETRY_DELAY_SECONDS="${RETRY_DELAY_SECONDS:-10}"
START_WAIT_SECONDS="${START_WAIT_SECONDS:-20}"

LOCK_FILE="${LOCK_FILE:-/tmp/tz-v25-ceremony-supervisor-${CONTAINER_NAME}.lock}"
LOCK_BACKEND="${LOCK_BACKEND:-auto}"
DRY_RUN="${DRY_RUN:-0}"
DRY_RUN_STATUS_JSON="${DRY_RUN_STATUS_JSON:-}"

LOCK_ACTIVE="" LOCK_DIR="" TMP_DIR="" LAST_ERR_TEXT=""
STATUS_SLOT_ID=0 STATUS_NEXT_CHUNK=0 STATUS_SUBCHUNK_COUNT=0 STATUS_CHUNK_COUNT=0 STATUS_PACKED=0
STATUS_FINALIZED="false" STATUS_FINAL_ROOT="" STATUS_XMSS_PK="" STATUS_PROMOTED="false"

log() { printf '[v25-supervisor][%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo now)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }
is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }
sleep_if_positive() { (($1 > 0)) && sleep "$1" || true; }

usage() {
  cat <<'EOF'
Usage: run_v25_ceremony_supervisor.sh [--dry-run] [--mode batch|single] [--batch-size 1..64] [--help]
Env: CONTAINER_NAME, START_SUBCHUNK, END_SUBCHUNK, STATE_PATH, LOCK_FILE, LOCK_BACKEND,
     SSH_HOST, ALLOW_NON_LOOPBACK_SSH, MODE, BATCH_SIZE (1..64), ENABLE_SINGLE_FALLBACK,
     FALLBACK_AFTER_FAILURES, ALLOW_BOOTSTRAP_SUBCHUNK0, DOCKER/STATUS/BATCH/SINGLE_TIMEOUT_SECONDS,
     MAX_DOCKER_RETRIES, MAX_STATUS_RETRIES, MAX_CONSECUTIVE_FAILURES,
     RETRY_DELAY_SECONDS, START_WAIT_SECONDS, DRY_RUN, DRY_RUN_STATUS_JSON.
EOF
}

parse_args() {
  while (($# > 0)); do
    case "$1" in
      --dry-run) DRY_RUN=1; shift ;;
      --mode) (($# >= 2)) || die "--mode requires an argument"; MODE="$2"; shift 2 ;;
      --batch-size) (($# >= 2)) || die "--batch-size requires an argument"; BATCH_SIZE="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "Unknown argument: $1" ;;
    esac
  done
}

validate_config() {
  # Hard guardrail: never allow RPMB reset or wipe signals into this supervisor.
  if [[ -n "${RESET_RPMB:-}" && "${RESET_RPMB}" != "0" ]]; then
    die "Refusing to run with RESET_RPMB=${RESET_RPMB}; resetting or deleting RPMB is strictly forbidden"
  fi
  unset RESET_RPMB || true

  [[ "${MODE}" == "batch" || "${MODE}" == "single" ]] || die "Invalid MODE='${MODE}' (expected batch|single)"
  is_uint "${BATCH_SIZE}" || die "Invalid BATCH_SIZE='${BATCH_SIZE}'"
  ((BATCH_SIZE >= 1 && BATCH_SIZE <= V25_MAX_BATCH_LIMIT)) || \
    die "BATCH_SIZE must be between 1 and ${V25_MAX_BATCH_LIMIT} (got ${BATCH_SIZE})"

  is_uint "${START_SUBCHUNK}" || die "Invalid START_SUBCHUNK='${START_SUBCHUNK}'"
  is_uint "${END_SUBCHUNK}" || die "Invalid END_SUBCHUNK='${END_SUBCHUNK}'"
  ((START_SUBCHUNK <= END_SUBCHUNK)) || die "START_SUBCHUNK (${START_SUBCHUNK}) > END_SUBCHUNK (${END_SUBCHUNK})"
  ((END_SUBCHUNK <= V25_MAX_PACKED_SUBCHUNK)) || \
    die "END_SUBCHUNK (${END_SUBCHUNK}) exceeds max packed subchunk (${V25_MAX_PACKED_SUBCHUNK})"

  local var_name val
  for var_name in \
    DOCKER_TIMEOUT_SECONDS STATUS_TIMEOUT_SECONDS BATCH_TIMEOUT_SECONDS SINGLE_TIMEOUT_SECONDS \
    MAX_DOCKER_RETRIES MAX_STATUS_RETRIES MAX_CONSECUTIVE_FAILURES \
    FALLBACK_AFTER_FAILURES SSH_CONNECT_TIMEOUT SSH_PORT; do
    val="${!var_name}"
    is_uint "${val}" || die "Invalid ${var_name}='${val}'"
    ((val >= 1)) || die "${var_name} must be >= 1 (got ${val})"
  done
  for var_name in RETRY_DELAY_SECONDS START_WAIT_SECONDS; do
    val="${!var_name}"
    is_uint "${val}" || die "Invalid ${var_name}='${val}'"
  done
  for var_name in ENABLE_SINGLE_FALLBACK ALLOW_BOOTSTRAP_SUBCHUNK0 ALLOW_NON_LOOPBACK_SSH DRY_RUN; do
    val="${!var_name}"
    [[ "${val}" == "0" || "${val}" == "1" ]] || die "Invalid ${var_name}='${val}' (expected 0|1)"
  done
  if [[ "${ALLOW_NON_LOOPBACK_SSH}" != "1" ]] && [[ ! "${SSH_HOST}" =~ ^([A-Za-z0-9._-]+@)?(127\.0\.0\.1|localhost)$ ]]; then
    die "Refusing non-loopback SSH_HOST='${SSH_HOST}' with StrictHostKeyChecking=no (set ALLOW_NON_LOOPBACK_SSH=1 to override)"
  fi
  [[ "${LOCK_BACKEND}" == "auto" || "${LOCK_BACKEND}" == "flock" || "${LOCK_BACKEND}" == "mkdir" ]] || \
    die "Invalid LOCK_BACKEND='${LOCK_BACKEND}' (expected auto|flock|mkdir)"
}

on_signal() {
  local sig="$1"
  log "Received signal ${sig}; exiting cleanly"
  [[ "${sig}" == "INT" ]] && exit 130
  exit 143
}

cleanup() {
  if [[ "${LOCK_ACTIVE}" == "flock" ]]; then
    exec 9>&-
    LOCK_ACTIVE=""
  elif [[ "${LOCK_ACTIVE}" == "mkdir" && -n "${LOCK_DIR}" ]]; then
    local recorded=""
    recorded="$(head -n 1 "${LOCK_DIR}/pid" 2>/dev/null || true)"
    if [[ "${recorded}" == "$$" ]]; then
      rm -f "${LOCK_DIR}/pid" 2>/dev/null || true
      rmdir "${LOCK_DIR}" 2>/dev/null || true
    fi
    LOCK_ACTIVE=""
  fi
  [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]] && rm -rf "${TMP_DIR}" 2>/dev/null || true
}

acquire_lock() {
  mkdir -p "$(dirname "${LOCK_FILE}")"
  local backend="${LOCK_BACKEND}"
  if [[ "${backend}" == "auto" ]]; then
    if command -v flock >/dev/null 2>&1; then backend="flock"; else backend="mkdir"; fi
  fi

  if [[ "${backend}" == "flock" ]]; then
    command -v flock >/dev/null 2>&1 || die "LOCK_BACKEND=flock requested but flock is not available"
    # Open append-only so a contending process never truncates the active holder's PID.
    exec 9>>"${LOCK_FILE}"
    if ! flock -n 9; then
      local holder=""
      holder="$(head -n 1 "${LOCK_FILE}" 2>/dev/null || true)"
      exec 9>&-
      die "Another supervisor instance is already running (lock=${LOCK_FILE}, pid=${holder:-unknown})"
    fi
    printf '%s\n' "$$" >"${LOCK_FILE}"
    LOCK_ACTIVE="flock"
    return 0
  fi

  LOCK_DIR="${LOCK_FILE}.d"
  if mkdir "${LOCK_DIR}" 2>/dev/null; then
    printf '%s\n' "$$" >"${LOCK_DIR}/pid"
    LOCK_ACTIVE="mkdir"
    return 0
  fi

  local holder=""
  holder="$(head -n 1 "${LOCK_DIR}/pid" 2>/dev/null || true)"
  if [[ -n "${holder}" ]] && is_uint "${holder}" && kill -0 "${holder}" 2>/dev/null; then
    die "Another supervisor instance is already running (lock=${LOCK_DIR}, pid=${holder})"
  fi
  if [[ -n "${holder}" ]] && is_uint "${holder}"; then
    log "Removing stale lock directory ${LOCK_DIR} from exited pid ${holder}"
    rm -f "${LOCK_DIR}/pid" 2>/dev/null || true
    rmdir "${LOCK_DIR}" 2>/dev/null || true
    if mkdir "${LOCK_DIR}" 2>/dev/null; then
      printf '%s\n' "$$" >"${LOCK_DIR}/pid"
      LOCK_ACTIVE="mkdir"
      return 0
    fi
  fi
  die "Another supervisor instance holds lock ${LOCK_DIR} (pid=${holder:-initializing})"
}

run_with_timeout() {
  local secs="$1"; shift
  if command -v timeout >/dev/null 2>&1; then timeout -k 5 "${secs}" "$@"; else "$@"; fi
}

container_is_running() {
  local out
  out="$(run_with_timeout "${DOCKER_TIMEOUT_SECONDS}" \
    "${DOCKER_BIN}" inspect -f '{{.State.Running}}' "${CONTAINER_NAME}" 2>/dev/null || true)"
  [[ "${out//$'\r'/}" == "true" ]]
}

ensure_container_running() {
  container_is_running && return 0
  [[ "${DRY_RUN}" == "1" ]] && die "Container '${CONTAINER_NAME}' is not running (dry-run refuses to start containers)"

  local attempt=1
  while ((attempt <= MAX_DOCKER_RETRIES)); do
    log "Container '${CONTAINER_NAME}' not running; starting existing container (attempt ${attempt}/${MAX_DOCKER_RETRIES}, preserving RPMB)"
    if run_with_timeout "${DOCKER_TIMEOUT_SECONDS}" "${DOCKER_BIN}" start "${CONTAINER_NAME}" >/dev/null; then
      sleep_if_positive "${START_WAIT_SECONDS}"
      container_is_running && return 0
    fi
    ((attempt < MAX_DOCKER_RETRIES)) && sleep_if_positive "${RETRY_DELAY_SECONDS}"
    attempt=$((attempt + 1))
  done
  return 1
}

run_guest_harness() {
  local timeout_secs="$1" out_file="$2" err_file="$3"; shift 3
  run_with_timeout "${timeout_secs}" "${DOCKER_BIN}" exec "${CONTAINER_NAME}" \
    ssh -i "${SSH_KEY}" -o BatchMode=yes -o ConnectTimeout="${SSH_CONNECT_TIMEOUT}" \
      -o ConnectionAttempts=1 -o ServerAliveInterval="${SSH_SERVER_ALIVE_INTERVAL}" \
      -o ServerAliveCountMax="${SSH_SERVER_ALIVE_COUNT_MAX}" -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o ControlMaster=auto -o ControlPersist="${SSH_CONTROL_PERSIST}" \
      -o ControlPath="${SSH_CONTROL_PATH}" -p "${SSH_PORT}" "${SSH_HOST}" \
      "${HARNESS_BIN}" "$@" >"${out_file}" 2>"${err_file}"
}

parse_v25_status_json() {
  local raw="$1" line="" candidate=""
  while IFS= read -r candidate; do
    candidate="${candidate//$'\r'/}"
    [[ "${candidate}" =~ \"phase\"[[:space:]]*:[[:space:]]*\"v25_status\" ]] && line="${candidate}"
  done <<< "${raw}"
  [[ -n "${line}" ]] || return 1

  local slot_id next_chunk subchunk_count chunk_count finalized
  [[ "${line}" =~ \"slot_id\"[[:space:]]*:[[:space:]]*([0-9]+) ]] || return 1
  slot_id="${BASH_REMATCH[1]}"
  [[ "${line}" =~ \"next_chunk\"[[:space:]]*:[[:space:]]*([0-9]+) ]] || return 1
  next_chunk="${BASH_REMATCH[1]}"
  [[ "${line}" =~ \"subchunk_count\"[[:space:]]*:[[:space:]]*([0-9]+) ]] || return 1
  subchunk_count="${BASH_REMATCH[1]}"
  [[ "${line}" =~ \"chunk_count\"[[:space:]]*:[[:space:]]*([0-9]+) ]] || return 1
  chunk_count="${BASH_REMATCH[1]}"
  [[ "${line}" =~ \"finalized\"[[:space:]]*:[[:space:]]*(true|false) ]] || return 1
  finalized="${BASH_REMATCH[1]}"

  ((next_chunk <= V25_CHUNKS_TOTAL && subchunk_count < V25_SUBCHUNKS_PER_CHUNK)) || return 1
  ((chunk_count == next_chunk)) || return 1
  ((next_chunk == V25_CHUNKS_TOTAL && subchunk_count != 0)) && return 1

  local final_root="" xmss_pk="" promoted="false"
  if [[ "${line}" =~ \"final_root\"[[:space:]]*:[[:space:]]*\"([^\"]+)\" ]] || \
     [[ "${line}" =~ \"final_root\"[[:space:]]*:[[:space:]]*(\[[0-9,[:space:]]+\]) ]]; then
    final_root="${BASH_REMATCH[1]}"
  fi
  if [[ "${line}" =~ \"xmss_pk\"[[:space:]]*:[[:space:]]*\"([^\"]+)\" ]] || \
     [[ "${line}" =~ \"xmss_pk\"[[:space:]]*:[[:space:]]*(\[[0-9,[:space:]]+\]) ]]; then
    xmss_pk="${BASH_REMATCH[1]}"
  fi
  [[ "${line}" =~ \"promoted\"[[:space:]]*:[[:space:]]*(true|false) ]] && promoted="${BASH_REMATCH[1]}"

  STATUS_SLOT_ID="${slot_id}" STATUS_NEXT_CHUNK="${next_chunk}"
  STATUS_SUBCHUNK_COUNT="${subchunk_count}" STATUS_CHUNK_COUNT="${chunk_count}"
  STATUS_FINALIZED="${finalized}" STATUS_FINAL_ROOT="${final_root}"
  STATUS_XMSS_PK="${xmss_pk}" STATUS_PROMOTED="${promoted}"
  STATUS_PACKED=$((next_chunk * V25_SUBCHUNKS_PER_CHUNK + subchunk_count))
  return 0
}

fetch_authoritative_status() {
  LAST_ERR_TEXT=""
  if [[ "${DRY_RUN}" == "1" && -n "${DRY_RUN_STATUS_JSON}" ]]; then
    parse_v25_status_json "${DRY_RUN_STATUS_JSON}" || die "Invalid DRY_RUN_STATUS_JSON payload"
    return 0
  fi

  local out_file="${TMP_DIR}/status.out" err_file="${TMP_DIR}/status.err" attempt=1
  while ((attempt <= MAX_STATUS_RETRIES)); do
    if ! ensure_container_running; then
      LAST_ERR_TEXT="container '${CONTAINER_NAME}' unavailable"
      return 1
    fi
    local rc=0 out_text=""
    run_guest_harness "${STATUS_TIMEOUT_SECONDS}" "${out_file}" "${err_file}" v25_status || rc=$?
    out_text="$(cat "${out_file}" 2>/dev/null || true)"
    LAST_ERR_TEXT="$(cat "${err_file}" 2>/dev/null || true)"

    if ((rc == 0)) && parse_v25_status_json "${out_text}"; then
      return 0
    fi
    if [[ "${LAST_ERR_TEXT}" == *"NotInitialized"* ]]; then
      log "v25_status reported NotInitialized (attempt ${attempt}/${MAX_STATUS_RETRIES})"
      return 2
    fi
    log "v25_status failed (attempt ${attempt}/${MAX_STATUS_RETRIES}, rc=${rc}): ${LAST_ERR_TEXT:-no stderr}"
    ((attempt < MAX_STATUS_RETRIES)) && sleep_if_positive "${RETRY_DELAY_SECONDS}"
    attempt=$((attempt + 1))
  done
  return 1
}

write_host_telemetry() {
  local last_committed=-1
  ((STATUS_PACKED > 0)) && last_committed=$((STATUS_PACKED - 1))
  local host_file="${STATE_PATH}.host" tmp_file="${STATE_PATH}.host.tmp.$$"
  mkdir -p "$(dirname "${host_file}")"
  printf '{"authoritative_source":"v25_status","slot_id":%d,"next_chunk":%d,"subchunk_count":%d,"chunk_count":%d,"next_packed_subchunk":%d,"last_committed_subchunk":%d,"finalized":%s,"promoted":%s}\n' \
    "${STATUS_SLOT_ID}" "${STATUS_NEXT_CHUNK}" "${STATUS_SUBCHUNK_COUNT}" \
    "${STATUS_CHUNK_COUNT}" "${STATUS_PACKED}" "${last_committed}" "${STATUS_FINALIZED}" "${STATUS_PROMOTED}" >"${tmp_file}"
  mv -f "${tmp_file}" "${host_file}"
}

compute_next_batch_count() {
  local remaining=$((END_SUBCHUNK - STATUS_PACKED + 1))
  local max_left=$((V25_MAX_PACKED_SUBCHUNK - STATUS_PACKED + 1))
  ((remaining > max_left)) && remaining="${max_left}"
  local count="${BATCH_SIZE}"
  ((count > V25_MAX_BATCH_LIMIT)) && count="${V25_MAX_BATCH_LIMIT}"
  ((count > remaining)) && count="${remaining}"
  printf '%d\n' "${count}"
}

main() {
  parse_args "$@"
  validate_config

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tz-v25-supervisor.XXXXXX")"
  trap cleanup EXIT
  trap 'on_signal INT' INT
  trap 'on_signal TERM' TERM
  acquire_lock

  local consecutive_failures=0 same_cursor_batch_failures=0 use_single_next=0 status_rc=0 legacy_batch_cli=0
  fetch_authoritative_status || status_rc=$?
  if ((status_rc == 2)); then
    [[ "${DRY_RUN}" == "1" ]] && die "Secure World v25 ceremony is NotInitialized (dry-run refuses to bootstrap)"
    if [[ "${ALLOW_BOOTSTRAP_SUBCHUNK0}" == "1" && "${START_SUBCHUNK}" == "0" ]]; then
      log "Bootstrapping uninitialized ceremony via explicit ALLOW_BOOTSTRAP_SUBCHUNK0=1 at packed subchunk 0"
      local b_rc=0
      run_guest_harness "${SINGLE_TIMEOUT_SECONDS}" "${TMP_DIR}/boot.out" "${TMP_DIR}/boot.err" \
        v25_production_subchunk "${STATE_PATH}" 0 || b_rc=$?
      ((b_rc == 0)) || die "Bootstrap subchunk 0 failed (rc=${b_rc}): $(cat "${TMP_DIR}/boot.err" 2>/dev/null || true)"
      status_rc=0
      fetch_authoritative_status || status_rc=$?
      ((status_rc == 0)) || die "Failed to obtain v25_status after bootstrap (${LAST_ERR_TEXT})"
    else
      die "Secure World v25 ceremony is NotInitialized (set ALLOW_BOOTSTRAP_SUBCHUNK0=1 to initialize chunk 0 subchunk 0)"
    fi
  elif ((status_rc != 0)); then
    die "Unable to obtain authoritative v25_status after ${MAX_STATUS_RETRIES} attempts (${LAST_ERR_TEXT})"
  fi

  [[ "${DRY_RUN}" == "0" ]] && write_host_telemetry
  if ((STATUS_PACKED < START_SUBCHUNK)) && [[ "${STATUS_FINALIZED}" != "true" ]]; then
    log "Authoritative Secure World cursor (${STATUS_PACKED}) is behind START_SUBCHUNK (${START_SUBCHUNK}); resuming sequentially without skipping"
  fi

  while true; do
    if [[ "${STATUS_FINALIZED}" == "true" ]]; then
      log "Secure World reports ceremony finalized (slot=${STATUS_SLOT_ID}, chunks=${STATUS_CHUNK_COUNT}, promoted=${STATUS_PROMOTED}); nothing to do"
      exit 0
    fi
    if ((STATUS_PACKED > END_SUBCHUNK)); then
      if ((END_SUBCHUNK == V25_MAX_PACKED_SUBCHUNK)); then
        die "Authoritative cursor ${STATUS_PACKED} exceeded final subchunk ${V25_MAX_PACKED_SUBCHUNK} but Secure World reports finalized=false"
      fi
      log "Authoritative cursor ${STATUS_PACKED} (chunk=${STATUS_NEXT_CHUNK}, subchunk=${STATUS_SUBCHUNK_COUNT}) is past END_SUBCHUNK=${END_SUBCHUNK}; completed"
      exit 0
    fi

    local step_mode="${MODE}"
    if [[ "${use_single_next}" == "1" ]]; then
      step_mode="single"
      use_single_next=0
    fi

    local prev_packed="${STATUS_PACKED}" prev_chunk="${STATUS_NEXT_CHUNK}" prev_subchunk="${STATUS_SUBCHUNK_COUNT}" step_rc=0
    if [[ "${step_mode}" == "batch" ]]; then
      local count
      count="$(compute_next_batch_count)"
      if [[ "${DRY_RUN}" == "1" ]]; then
        printf '[DRY-RUN] authoritative cursor=(slot=%d, chunk=%d, subchunk=%d, packed=%d) next=%s v25_production_batch %s %d %d %d --slot-id %d\n' \
          "${STATUS_SLOT_ID}" "${prev_chunk}" "${prev_subchunk}" "${prev_packed}" "${HARNESS_BIN}" \
          "${STATE_PATH}" "${prev_chunk}" "${prev_subchunk}" "${count}" "${STATUS_SLOT_ID}"
        exit 0
      fi
      log "Submitting batch: slot=${STATUS_SLOT_ID} chunk=${prev_chunk} start_subchunk=${prev_subchunk} count=${count} (packed=${prev_packed}..$((prev_packed + count - 1)))"
      local batch_args=(v25_production_batch "${STATE_PATH}" "${prev_chunk}" "${prev_subchunk}" "${count}")
      ((legacy_batch_cli == 0)) && batch_args+=(--slot-id "${STATUS_SLOT_ID}")
      run_guest_harness "${BATCH_TIMEOUT_SECONDS}" "${TMP_DIR}/step.out" "${TMP_DIR}/step.err" "${batch_args[@]}" || step_rc=$?
      ((step_rc != 0)) && log "v25_production_batch failed (rc=${step_rc}) at packed=${prev_packed}; querying authoritative v25_status before recovery"
    else
      if [[ "${DRY_RUN}" == "1" ]]; then
        printf '[DRY-RUN] authoritative cursor=(chunk=%d, subchunk=%d, packed=%d) next=%s v25_production_subchunk %s %d\n' \
          "${prev_chunk}" "${prev_subchunk}" "${prev_packed}" "${HARNESS_BIN}" "${STATE_PATH}" "${prev_packed}"
        exit 0
      fi
      log "Submitting single subchunk: chunk=${prev_chunk} subchunk=${prev_subchunk} (packed=${prev_packed})"
      run_guest_harness "${SINGLE_TIMEOUT_SECONDS}" "${TMP_DIR}/step.out" "${TMP_DIR}/step.err" \
        v25_production_subchunk "${STATE_PATH}" "${prev_packed}" || step_rc=$?
      ((step_rc != 0)) && log "v25_production_subchunk failed (rc=${step_rc}) at packed=${prev_packed}; querying authoritative v25_status before recovery"
    fi

    # Always reconcile against Secure World v25_status after every step (especially failures).
    local verify_rc=0
    fetch_authoritative_status || verify_rc=$?
    ((verify_rc == 0)) || die "Failed to re-query authoritative v25_status after step at packed=${prev_packed} (${LAST_ERR_TEXT})"
    write_host_telemetry

    if ((STATUS_PACKED > prev_packed)) || [[ "${STATUS_FINALIZED}" == "true" ]]; then
      log "Verified Secure World progress: +$((STATUS_PACKED - prev_packed)) subchunks -> chunk=${STATUS_NEXT_CHUNK} subchunk=${STATUS_SUBCHUNK_COUNT} (packed=${STATUS_PACKED})"
      consecutive_failures=0
      same_cursor_batch_failures=0
      continue
    fi

    if [[ "${step_mode}" == "batch" ]] && ((step_rc == 2 && legacy_batch_cli == 0 && STATUS_SLOT_ID == 0)) && grep -Fq 'Usage:' "${TMP_DIR}/step.err" 2>/dev/null; then
      log "Harness rejected --slot-id (rc=2 Usage) for slot=0; switching to 6-arg v25_production_batch"; legacy_batch_cli=1; continue
    fi
    consecutive_failures=$((consecutive_failures + 1))
    log "No Secure World cursor advance at packed=${prev_packed} (mode=${step_mode}, step_rc=${step_rc}, consecutive_failures=${consecutive_failures}/${MAX_CONSECUTIVE_FAILURES})"
    ((consecutive_failures >= MAX_CONSECUTIVE_FAILURES)) && \
      die "Aborting after ${consecutive_failures} consecutive failures without Secure World cursor progress at packed=${prev_packed}"

    if [[ "${step_mode}" == "batch" && "${ENABLE_SINGLE_FALLBACK}" == "1" ]]; then
      same_cursor_batch_failures=$((same_cursor_batch_failures + 1))
      if ((same_cursor_batch_failures >= FALLBACK_AFTER_FAILURES)); then
        log "Enabling single-item v25_production_subchunk fallback for next attempt at packed=${prev_packed}"
        use_single_next=1
      fi
    fi
    sleep_if_positive "${RETRY_DELAY_SECONDS}"
  done
}

main "$@"
