#!/usr/bin/env bash
# Live isolated QEMU ARMv8 OP-TEE (CFG_RPMB_FS=y, CFG_REE_FS=n) 3-phase V5 acceptance verifier.
#
# Strictly isolated from any production QEMU container or RPMB image:
#   - Refuses to run if RESET_RPMB is set.
#   - Refuses CONTAINER_NAME=arm-tz-signer-qemu and production RPMB paths.
#   - Requires an explicit `--isolated-rpmb <scratch-file>`.
#   - Supports `--dry-run` for zero-side-effect plan verification.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
QEMU_MGR="${SCRIPT_DIR}/run_qemu_signer.sh"

IMAGE_NAME="${IMAGE_NAME:-arm-tz-eth-signer-optee:latest}"
CONTAINER_NAME="${CONTAINER_NAME:-arm-tz-v5-accept}"
HTTP_PORT="${HTTP_PORT:-19000}"
CACHE_DIR="${ARM_TZ_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee}"
VENDOR_DIR="${ARM_TZ_VENDOR_DIR:-${CACHE_DIR}/vendor-v4}"
LEANVM_DIR="${LEANVM_DIR:-}"
WORK_ROOT="${WORK_ROOT:-${TMPDIR:-/tmp}/tz-v5-accept}"
HARNESS_GUEST="/mnt/host/bin/tz-qemu-harness"
STATE_GUEST="/mnt/host/v5-p0-accept-state.json"
LEAFCHECK_PINNED_SHA256="f26c7e63d77a3cc040c36c5eb7c4de06c74d5c6395f9027757102ebd31da3a61"

DRY_RUN=0
ISOLATED_RPMB=""
ALLOW_RESET_ISOLATED=0
ACTIVE_RPMB_DIR=""
ACTIVE_OUT_DIR=""
ACTIVE_LOG_DIR=""

log() { printf '[v5-qemu-accept] %s\n' "$*"; }
die() { printf '[v5-qemu-accept] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: verify_v5_p0_qemu.sh --isolated-rpmb <scratch-rpmb-file> [--allow-reset-isolated] [--dry-run] [--help]

Phases verified live in QEMU ARMv8 OP-TEE (CFG_RPMB_FS=y, CFG_REE_FS=n):
  Phase 1a: Default TA (TA_FEATURES="") rejects all 15 CMD_*_V25 with InvalidFrame while V4 BLS succeeds.
  Phase 2a: Experimental-locked TA (TA_FEATURES="experimental-suites") rejects all 15 CMD_*_V25 and legacy
            PQ entrypoints with InvalidScheme at front gate while V4 BLS succeeds.
  Phase 3a: V5-unlocked TA (experimental-suites,v25-dev-unlocked) rejects Phase 1a V4 RPMB disk with F4 hard stop.
  Phase 3b-pre: Pre-initialize replacement Board B (phase3-replacement-board) to capture hardware device_attest_pk_b.
  Phase 3b: Fresh V5 B0 disk -> stepwise BootSeal S1..S5 + M-of-N hybrid PQ admin, native BLS+PQ coexistence,
            >=3 validator slots (Orbit Validator, Orbit Builder + Rotate/ResetDpa/Disable, Fixed Validator,
            and live b=32 streaming ceremony + premature Promote refusal), ERC-8517, b=17..31, u32::MAX checks.
  Phase 3c: Cold reboot 1 -> ceremony resume, multi-slot steady-state signing, real S-EL0 heap/stack/RPMB telemetry,
            EIP-8559 import/export, target-board export negatives, + --freeze-for-handover targeting Board B.
  Phase 3d: Cold reboot 2 -> permanent F3/RevokedTombstone refusal across PQ, BLS, and admin commands.
  Phase 3d-c: Third Board C (isolated phase3-board-c-replay) -> 3-shot hardware TA cross-board replay rejection
            (untouched A->B bundle, forged transfer_id(pk_C,nonce), forged 48B receipt + original sig).
  Phase 3e: Resume pre-initialized Board B (phase3-replacement-board, NO wipe + cold reboot) -> verify pk_B,
            7 negative import checks (incl. 4 target_nonce/transfer_id), Board A tombstone unlock,
            EmergencySkipAheadRecoverV25 ([0, 7]), and cold-reboot persistence.
  Phase 1b/2b: Default & experimental-locked TAs refuse operational V5 RPMB disk with F4 StorageNotAvailable.
EOF
}

parse_args() {
  while (($# > 0)); do
    case "$1" in
      --isolated-rpmb) (($# >= 2)) || die "--isolated-rpmb requires a scratch file path"; ISOLATED_RPMB="$2"; shift 2 ;;
      --allow-reset-isolated) ALLOW_RESET_ISOLATED=1; shift ;;
      --dry-run) DRY_RUN=1; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "Unknown argument: $1" ;;
    esac
  done
}

check_guardrails() {
  local head_sha tree_sha
  head_sha="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo unknown)"
  tree_sha="$(git -C "${REPO_ROOT}" rev-parse 'HEAD^{tree}' 2>/dev/null || echo unknown)"
  log "Source revision: commit=${head_sha} tree=${tree_sha}"

  if [[ -n "${RESET_RPMB:-}" && "${RESET_RPMB}" != "0" ]]; then
    die "Refusing to run with RESET_RPMB=${RESET_RPMB}; use an isolated --isolated-rpmb scratch file instead"
  fi
  unset RESET_RPMB || true

  if [[ "${CONTAINER_NAME}" == "arm-tz-signer-qemu" ]]; then
    die "Refusing to use production CONTAINER_NAME='arm-tz-signer-qemu'; use an isolated container name"
  fi

  if [[ -z "${ISOLATED_RPMB}" ]]; then
    if [[ "${DRY_RUN}" == "1" ]]; then
      ISOLATED_RPMB="${WORK_ROOT}/isolated-rpmb/rpmb_state.bin"
      log "[DRY-RUN] --isolated-rpmb omitted; using display-only scratch path: ${ISOLATED_RPMB}"
    else
      die "--isolated-rpmb <scratch-rpmb-file> is required (refusing to touch default or production RPMB)"
    fi
  fi

  local norm="${ISOLATED_RPMB//\\//}"
  case "${norm}" in
    */rpmb_hw|*/rpmb_hw/*|*/rpmb_hw_v4|*/rpmb_hw_v4/*|/opt/teaclave/rpmb_hw|/opt/teaclave/rpmb_hw/*)
      die "Refusing production-like RPMB path '${ISOLATED_RPMB}'; pass an isolated scratch file under /tmp or work dir" ;;
  esac
  if [[ "${DRY_RUN}" == "0" && "${ALLOW_RESET_ISOLATED}" != "1" ]]; then
    if [[ -e "${ISOLATED_RPMB}" ]]; then
      die "Isolated RPMB path '${ISOLATED_RPMB}' already exists; pass --allow-reset-isolated to reset"
    fi
    local base_dir phase_dir
    base_dir="$(dirname "${ISOLATED_RPMB}")"
    for phase_dir in phase1-default-bls phase2-exp-locked phase3-dev-unlocked phase3-f4-v4-disk phase3-board-c-replay phase3-replacement-board phase3-ms-board-a phase3-ms-board-b phase3-ms-board-c phase3-m2-interop phase1-f4-v5-disk phase2-f4-v5-disk v5-operational-snapshot; do
      if [[ -e "${base_dir}/${phase_dir}" ]]; then
        die "Isolated RPMB phase directory '${base_dir}/${phase_dir}' already exists; pass --allow-reset-isolated to reset"
      fi
    done
  fi
  if [[ "${DRY_RUN}" == "0" ]]; then
    verify_pinned_leafcheck
  else
    log "[DRY-RUN] 3f-verify enforces LEAFCHECK_PATH (pinned leafcheck 0.6.0 sha256=${LEAFCHECK_PINNED_SHA256}) when DRY_RUN=0"
  fi
}

verify_pinned_leafcheck() {
  if [[ -z "${LEAFCHECK_PATH:-}" || ! -f "${LEAFCHECK_PATH}" ]]; then
    die "LEAFCHECK_PATH must point to pinned leafcheck 0.6.0 (sha256=${LEAFCHECK_PINNED_SHA256}) when DRY_RUN=0; refusing to silently skip 3f-verify"
  fi
  python3 -B - "${LEAFCHECK_PATH}" "${LEAFCHECK_PINNED_SHA256}" <<'PY'
import hashlib, pathlib, sys
p, want = pathlib.Path(sys.argv[1]), sys.argv[2]
got = hashlib.sha256(p.read_bytes()).hexdigest()
if got != want:
    print(f"[v5-qemu-accept] ERROR: leafcheck SHA-256 mismatch for {p}: got={got} want={want}", file=sys.stderr)
    sys.exit(1)
print(f"[v5-qemu-accept] Verified pinned leafcheck 0.6.0 sha256={got}")
PY
}

cleanup() {
  if [[ "${DRY_RUN}" == "0" && -n "${ACTIVE_OUT_DIR}" ]]; then
    CONTAINER_NAME="${CONTAINER_NAME}" ARTIFACTS_DIR="${ACTIVE_OUT_DIR}" \
      RPMB_DIR="${ACTIVE_RPMB_DIR}" LOG_DIR="${ACTIVE_LOG_DIR}" \
      bash "${QEMU_MGR}" stop >/dev/null 2>&1 || true
  fi
}

build_phase_ta() {
  local phase="$1" ta_features="$2" out_dir="$3"
  local build_dir="${WORK_ROOT}/build-${phase}"
  local cargo_dir="${CACHE_DIR}/cargo-v4"
  log "Build [${phase}]: TA_FEATURES='${ta_features}' HARNESS_FEATURES='experimental-suites' -> ${out_dir}"
  if [[ "${DRY_RUN}" == "1" ]]; then
    printf '[DRY-RUN] docker run --rm -e TA_FEATURES=%q -e HARNESS_FEATURES=experimental-suites -e BUILD_HARNESS=1 -e TA_ONLY=1 %s build_ta_and_http.sh -> %s\n' \
      "${ta_features}" "${IMAGE_NAME}" "${out_dir}"
    return 0
  fi
  mkdir -p "${build_dir}" "${out_dir}" "${cargo_dir}"
  local args=(
    --rm --entrypoint /bin/bash
    -v "${REPO_ROOT}:/src:ro" -v "${build_dir}:/work" -v "${out_dir}:/out"
    -v "${cargo_dir}:/cargo-cache"
    -e SRC_ROOT=/src -e WORK_DIR=/work -e OUT_DIR=/out -e CARGO_HOME=/cargo-cache
    -e TA_ONLY=1 -e BUILD_HARNESS=1
    -e "TA_FEATURES=${ta_features}" -e "HARNESS_FEATURES=experimental-suites"
  )
  if [[ -n "${LEANVM_DIR}" ]]; then
    [[ -d "${LEANVM_DIR}" ]] || die "Explicit LEANVM_DIR missing at ${LEANVM_DIR}"
    args+=(-v "${LEANVM_DIR}:/leanvm:ro" -e LEANVM_LOCAL=/leanvm)
  fi
  [[ -d "${VENDOR_DIR}" ]] && args+=(-v "${VENDOR_DIR}:/vendor:ro" -e VENDOR_DIR=/vendor)
  docker run "${args[@]}" "${IMAGE_NAME}" /src/optee/scripts/build_ta_and_http.sh
}

prepare_phase_rpmb() {
  local phase="$1" seed_rel="${2:-}"
  local base_dir
  base_dir="$(dirname "${ISOLATED_RPMB}")"
  ACTIVE_RPMB_DIR="${base_dir}/${phase}"
  ACTIVE_LOG_DIR="${WORK_ROOT}/logs-${phase}"
  if [[ "${DRY_RUN}" == "1" ]]; then
    printf '[DRY-RUN] isolated scratch RPMB dir: %s (seed=%s)\n' "${ACTIVE_RPMB_DIR}" "${seed_rel:-<empty>}"
    return 0
  fi
  rm -rf "${ACTIVE_RPMB_DIR}"
  rm -f "${ACTIVE_OUT_DIR}/v5-p0-accept-state.json"
  mkdir -p "${ACTIVE_RPMB_DIR}" "${ACTIVE_LOG_DIR}"
  chmod 0777 "${ACTIVE_RPMB_DIR}" 2>/dev/null || true
  if [[ -n "${seed_rel}" ]]; then
    [[ -f "${base_dir}/${seed_rel}" ]] || die "Seed RPMB file missing: ${base_dir}/${seed_rel}"
    # Preserve guest tee-supplicant uid:gid (102:103) and 0644 mode across virtio-9p.
    docker run --rm --entrypoint /bin/cp \
      -v "${base_dir}:/rpmb" "${IMAGE_NAME}" \
      -a "/rpmb/${seed_rel}" "/rpmb/${phase}/rpmb_state.bin"
  fi
}

resume_phase_rpmb() {
  local phase="$1"
  local base_dir
  base_dir="$(dirname "${ISOLATED_RPMB}")"
  ACTIVE_RPMB_DIR="${base_dir}/${phase}"
  ACTIVE_LOG_DIR="${WORK_ROOT}/logs-${phase}-resume"
  if [[ "${DRY_RUN}" == "1" ]]; then
    printf '[DRY-RUN] resume pre-initialized isolated scratch RPMB dir (NO wipe): %s\n' "${ACTIVE_RPMB_DIR}"
    return 0
  fi
  [[ -f "${ACTIVE_RPMB_DIR}/rpmb_state.bin" ]] || die "Pre-initialized RPMB file missing for resume: ${ACTIVE_RPMB_DIR}/rpmb_state.bin"
  rm -f "${ACTIVE_OUT_DIR}/v5-p0-accept-state.json"
  mkdir -p "${ACTIVE_LOG_DIR}"
}

log_rpmb_counter() {
  local label="$1" rpmb_file="$2"
  if [[ "${DRY_RUN}" == "1" ]]; then
    printf '[DRY-RUN] rpmb write_counter [%s]: %s\n' "${label}" "${rpmb_file}"
    return 0
  fi
  python3 -B - "${label}" "${rpmb_file}" <<'PY'
import struct, sys
label, path = sys.argv[1], sys.argv[2]
with open(path, "rb") as f:
    hdr = f.read(20)
magic, ver, wr_cnt, key_set, dsize = struct.unpack("<IIIII", hdr)
print(f"[v5-qemu-accept] rpmb_counter[{label}]: write_counter={wr_cnt} key_set={key_set} data_size={dsize} path={path}")
PY
}

qemu_ctl() {
  local action="$1"; shift
  if [[ "${DRY_RUN}" == "1" ]]; then
    printf '[DRY-RUN] CONTAINER_NAME=%s HTTP_PORT=%s WAIT_MODE=ssh ARTIFACTS_DIR=%s RPMB_DIR=%s LOG_DIR=%s %s %s %s\n' \
      "${CONTAINER_NAME}" "${HTTP_PORT}" "${ACTIVE_OUT_DIR}" "${ACTIVE_RPMB_DIR}" "${ACTIVE_LOG_DIR}" \
      "${QEMU_MGR}" "${action}" "$*"
    return 0
  fi
  CONTAINER_NAME="${CONTAINER_NAME}" HTTP_PORT="${HTTP_PORT}" WAIT_MODE="ssh" \
    ARTIFACTS_DIR="${ACTIVE_OUT_DIR}" RPMB_DIR="${ACTIVE_RPMB_DIR}" LOG_DIR="${ACTIVE_LOG_DIR}" \
    RESET_RPMB=0 bash "${QEMU_MGR}" "${action}" "$@"
}

run_phase1a_default_bls_only() {
  log "=== Phase 1a: Default TA (TA_FEATURES='') rejects all 15 CMD_*_V25 with InvalidFrame; V4 BLS succeeds ==="
  ACTIVE_OUT_DIR="${WORK_ROOT}/out-phase1"
  build_phase_ta "phase1-default-bls" "" "${ACTIVE_OUT_DIR}"
  prepare_phase_rpmb "phase1-default-bls"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase default-bls-only
  qemu_ctl stop
}

run_phase2a_experimental_locked() {
  log "=== Phase 2a: Experimental-locked TA (TA_FEATURES='experimental-suites') rejects all 15 CMD_*_V25 + legacy PQ with InvalidScheme ==="
  ACTIVE_OUT_DIR="${WORK_ROOT}/out-phase2"
  build_phase_ta "phase2-exp-locked" "experimental-suites" "${ACTIVE_OUT_DIR}"
  prepare_phase_rpmb "phase2-exp-locked"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase experimental-locked
  qemu_ctl stop
}

run_phase3_v5_unlocked_acceptance() {
  local base_dir v5_snap_dir
  base_dir="$(dirname "${ISOLATED_RPMB}")"
  v5_snap_dir="${base_dir}/v5-operational-snapshot"

  log "=== Phase 3: V5-unlocked TA (experimental-suites,v25-dev-unlocked) ==="
  ACTIVE_OUT_DIR="${WORK_ROOT}/out-phase3"
  build_phase_ta "phase3-dev-unlocked" "experimental-suites,v25-dev-unlocked" "${ACTIVE_OUT_DIR}"

  log "  [3a] F4 refusal: boot V5-unlocked TA on Phase 1a V4 RPMB image"
  if [[ "${DRY_RUN}" == "0" ]]; then
    rm -f "${ACTIVE_OUT_DIR}/v5-global-admin-ledger.json"
  fi
  prepare_phase_rpmb "phase3-f4-v4-disk" "phase1-default-bls/rpmb_state.bin"
  log_rpmb_counter "3a-v4-disk-before" "${base_dir}/phase3-f4-v4-disk/rpmb_state.bin"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-f4-refuse-v4-disk
  qemu_ctl stop
  log_rpmb_counter "3a-v4-disk-after" "${base_dir}/phase3-f4-v4-disk/rpmb_state.bin"

  log "  [3b-pre] Pre-initialize Replacement Board B (isolated empty RPMB) to obtain hardware device_attest_pk_b"
  if [[ "${DRY_RUN}" == "0" ]]; then
    rm -f "${ACTIVE_OUT_DIR}/v5-board-b-preinit.json" "${ACTIVE_OUT_DIR}/v5-handover-transfer.json"
  fi
  prepare_phase_rpmb "phase3-replacement-board"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-board-b-preinit
  qemu_ctl stop
  log_rpmb_counter "board-b-after-preinit" "${base_dir}/phase3-replacement-board/rpmb_state.bin"

  log "  [3b] Boot 1 on clean V5 B0 disk (Board A): BootSeal S1..S5 + M-of-N hybrid PQ admin, BLS+PQ coexistence, >=3 slots, b=32 ceremony"
  prepare_phase_rpmb "phase3-dev-unlocked"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-boot1

  log "  [3b->3c] Cold reboot 1: destroy QEMU container (wipes RAM + REE FS), preserve isolated V5 RPMB"
  qemu_ctl stop
  log_rpmb_counter "board-a-after-boot1" "${base_dir}/phase3-dev-unlocked/rpmb_state.bin"
  if [[ "${DRY_RUN}" == "0" ]]; then
    rm -rf "${v5_snap_dir}"
    mkdir -p "${v5_snap_dir}"
    docker run --rm --entrypoint /bin/cp \
      -v "${base_dir}:/rpmb" "${IMAGE_NAME}" \
      -a "/rpmb/phase3-dev-unlocked/rpmb_state.bin" "/rpmb/v5-operational-snapshot/rpmb_state.bin"
  fi
  qemu_ctl start

  log "  [3c] Boot 2 (Board A): b=32 ceremony resume, steady-state signing, S-EL0 telemetry, target-binding negatives, + --freeze-for-handover"
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-boot2

  log "  [3c->3d] Cold reboot 2 (Board A): confirm permanent F3/RevokedTombstone refusal after restart"
  qemu_ctl stop
  log_rpmb_counter "board-a-after-boot2" "${base_dir}/phase3-dev-unlocked/rpmb_state.bin"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-boot3-revoked
  qemu_ctl stop
  log_rpmb_counter "board-a-after-boot3-revoked" "${base_dir}/phase3-dev-unlocked/rpmb_state.bin"

  log "  [3d-c] Third Board C (isolated 4th empty RPMB): 3-shot hardware TA cross-board replay rejection"
  prepare_phase_rpmb "phase3-board-c-replay"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-board-c-replay
  qemu_ctl stop
  log_rpmb_counter "board-c-after-replay" "${base_dir}/phase3-board-c-replay/rpmb_state.bin"

  log "  [3e] Resume pre-initialized Board B (NO wipe + cold reboot): target-binding import checks, tombstone unlock & emergency skip-ahead"
  resume_phase_rpmb "phase3-replacement-board"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-boot4-handover
  qemu_ctl stop
  log_rpmb_counter "board-b-after-handover" "${base_dir}/phase3-replacement-board/rpmb_state.bin"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-boot4-handover-reboot
  qemu_ctl stop
  log_rpmb_counter "board-b-after-reboot" "${base_dir}/phase3-replacement-board/rpmb_state.bin"

  log "  [3f] Whole-board >=3-slot atomic freeze -> F3 cold-reboot idempotent re-export (0 RPMB growth) -> Board C2 replay + cross-board admin replay -> Board B2 unlock & reboot"
  if [[ "${DRY_RUN}" == "0" ]]; then
    rm -f "${ACTIVE_OUT_DIR}/v5-multislot-board-b-preinit.json" "${ACTIVE_OUT_DIR}/v5-multislot-bundle.json"
  fi
  prepare_phase_rpmb "phase3-ms-board-b"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-multislot-board-b-preinit
  qemu_ctl stop

  prepare_phase_rpmb "phase3-ms-board-a"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-multislot-board-a-freeze
  qemu_ctl stop
  log_rpmb_counter "ms-board-a-before-f3-reexport" "${base_dir}/phase3-ms-board-a/rpmb_state.bin"
  local f3_wr_before=""
  if [[ "${DRY_RUN}" == "0" ]]; then
    f3_wr_before="$(python3 -B -c 'import struct,sys; print(struct.unpack("<IIIII", open(sys.argv[1],"rb").read(20))[2])' "${base_dir}/phase3-ms-board-a/rpmb_state.bin")"
  fi

  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-multislot-f3-mount-check
  local f3_wr_after_mount=""
  if [[ "${DRY_RUN}" == "0" ]]; then
    f3_wr_after_mount="$(python3 -B -c 'import struct,sys; print(struct.unpack("<IIIII", open(sys.argv[1],"rb").read(20))[2])' "${base_dir}/phase3-ms-board-a/rpmb_state.bin")"
  fi
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-multislot-reexport-f3
  local f3_wr_after1=""
  if [[ "${DRY_RUN}" == "0" ]]; then
    f3_wr_after1="$(python3 -B -c 'import struct,sys; print(struct.unpack("<IIIII", open(sys.argv[1],"rb").read(20))[2])' "${base_dir}/phase3-ms-board-a/rpmb_state.bin")"
  fi
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-multislot-reexport-f3
  qemu_ctl stop
  log_rpmb_counter "ms-board-a-after-f3-reexport" "${base_dir}/phase3-ms-board-a/rpmb_state.bin"
  if [[ "${DRY_RUN}" == "0" ]]; then
    python3 -B - "${base_dir}/phase3-ms-board-a/rpmb_state.bin" "${f3_wr_before}" "${f3_wr_after_mount}" "${f3_wr_after1}" <<'PY'
import struct, sys
p, before, after_mount, after1 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
with open(p, "rb") as f:
    _, _, after2, _, _ = struct.unpack("<IIIII", f.read(20))
mount_delta = after_mount - before
assert mount_delta in (0, 1), f"F3 cold-boot mount delta must be 0 or 1 (no decrease, no >1 write): {before} -> {after_mount}"
assert after1 == after_mount, f"1st F3 CMD_GET_FROZEN_BUNDLE_V25 incremented RPMB write_counter: {after_mount} -> {after1}"
assert after2 == after1, f"2nd F3 CMD_GET_FROZEN_BUNDLE_V25 incremented RPMB write_counter: {after1} -> {after2}"
print(f"[v5-qemu-accept] verified F3 mount delta={mount_delta} ({before} -> {after_mount}) AND 0 RPMB write_counter delta on 1st ({after_mount} -> {after1}) and 2nd ({after1} -> {after2}) CMD_GET_FROZEN_BUNDLE_V25")
PY
  fi

  prepare_phase_rpmb "phase3-ms-board-c"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-multislot-board-c-replay
  qemu_ctl stop

  resume_phase_rpmb "phase3-ms-board-b"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-multislot-board-b-unlock
  qemu_ctl stop
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-multislot-board-b-reboot
  qemu_ctl stop

  if [[ "${DRY_RUN}" == "0" ]]; then
    log "  [3f-verify] Dual-verifying live QEMU exported #13059 bundle (strict 3-pin verify_eip8559_ext.py + leafcheck 0.6.0)"
    local exported_copy="${WORK_ROOT}/v5-multislot-13059.json"
    docker run --rm --entrypoint /bin/cat -v "${ACTIVE_OUT_DIR}:/out:ro" "${IMAGE_NAME}" /out/v5-multislot-13059.json > "${exported_copy}"
    python3 -B - "${REPO_ROOT}" "${exported_copy}" <<'PY'
import json, pathlib, subprocess, sys
repo, path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
doc = json.loads(path.read_text(encoding="utf-8"))
gvr = doc["metadata"]["genesis_validators_root"]
att = doc["data"][0]["handover_attestation"]
src = att["source_device_id"]
tgt = att["target_binding"]["target_device_pk"]
cmd = [
    sys.executable, str(repo / "scripts" / "verify_eip8559_ext.py"),
    "--file", str(path),
    "--expected-gvr", gvr,
    "--pinned-source-device-id", src,
    "--local-target-device-pk", tgt,
]
subprocess.run(cmd, check=True)
PY
    verify_pinned_leafcheck
    python3 -B - "${LEAFCHECK_PATH}" "${exported_copy}" <<'PY'
import json, subprocess, sys
r = subprocess.run([sys.executable, sys.argv[1], "--json", sys.argv[2]], capture_output=True, text=True, check=False)
assert r.returncode == 0, f"leafcheck failed: {r.stdout} {r.stderr}"
j = json.loads(r.stdout)
assert j["findings"] == [] and j["not_read"] == [], f"leafcheck findings: {j}"
print(f"[v5-qemu-accept] leafcheck 0.6.0 PASS on live QEMU #13059 export: keys={j['counts'].get('leanxmss_keys_in_histories')} findings=0 not_read=0")
PY
  fi

  log "  [3g] M2 Live QEMU Interop: 12/29 EIP-8483 PoP + LIP-46 + 6 Izar duties + CMD_REVEAL_VRF_V25 + b=32 VRF L10 parity"
  prepare_phase_rpmb "phase3-m2-interop"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase v5-m2-interop
  qemu_ctl stop
  log_rpmb_counter "m2-interop-after" "${base_dir}/phase3-m2-interop/rpmb_state.bin"
}

run_reverse_f4_checks() {
  log "=== Phase 1b: Default TA (TA_FEATURES='') refuses operational V5CleanSlate RPMB disk (F4 hard stop) ==="
  ACTIVE_OUT_DIR="${WORK_ROOT}/out-phase1"
  prepare_phase_rpmb "phase1-f4-v5-disk" "v5-operational-snapshot/rpmb_state.bin"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase f4-refuse-v5-disk-default
  qemu_ctl stop

  log "=== Phase 2b: Experimental-locked TA refuses operational V5CleanSlate RPMB disk (F4 hard stop) ==="
  ACTIVE_OUT_DIR="${WORK_ROOT}/out-phase2"
  prepare_phase_rpmb "phase2-f4-v5-disk" "v5-operational-snapshot/rpmb_state.bin"
  qemu_ctl start
  qemu_ctl exec-guest "${HARNESS_GUEST}" v25_p0_accept "${STATE_GUEST}" --phase f4-refuse-v5-disk-exp
  qemu_ctl stop
}

main() {
  parse_args "$@"
  check_guardrails
  trap cleanup EXIT

  run_phase1a_default_bls_only
  run_phase2a_experimental_locked
  run_phase3_v5_unlocked_acceptance
  run_reverse_f4_checks

  if [[ "${DRY_RUN}" == "1" ]]; then
    log "DRY-RUN COMPLETE: all 3 QEMU V5 acceptance phases + bidirectional F4 checks validated"
  else
    log "ALL 3 QEMU V5 ACCEPTANCE PHASES + BIDIRECTIONAL F4 CHECKS PASSED LIVE IN OP-TEE RPMB"
  fi
}

main "$@"
