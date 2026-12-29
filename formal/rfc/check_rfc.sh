#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TLA_VERSION="1.7.4"
TLA_URL="https://github.com/tlaplus/tlaplus/releases/download/v${TLA_VERSION}/tla2tools.jar"
EXPECTED_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"

CACHE_DIR="${TLA2TOOLS_CACHE_DIR:-${HOME}/.cache/tz-v5-formal}"
JAR_PATH="${CACHE_DIR}/tla2tools.jar"
JAVA_BIN="${JAVA_BIN:-java}"

sha256_file() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | awk '{print tolower($1)}'
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$f"
  else
    python -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$f"
  fi
}

mkdir -p "${CACHE_DIR}"
if [[ ! -f "${JAR_PATH}" ]]; then
  echo "[formal/rfc] Downloading tla2tools.jar v${TLA_VERSION} to ${JAR_PATH}..."
  tmp_jar="${JAR_PATH}.tmp.$$"
  curl -fsSL --retry 3 --retry-delay 2 -o "${tmp_jar}" "${TLA_URL}"
  mv "${tmp_jar}" "${JAR_PATH}"
fi

ACTUAL_SHA256="$(sha256_file "${JAR_PATH}")"
if [[ "${ACTUAL_SHA256}" != "${EXPECTED_SHA256}" ]]; then
  echo "[formal/rfc] ERROR: tla2tools.jar SHA-256 mismatch!" >&2
  echo "  expected: ${EXPECTED_SHA256}" >&2
  echo "  actual:   ${ACTUAL_SHA256}" >&2
  rm -f "${JAR_PATH}"
  exit 1
fi
echo "[formal/rfc] Verified tla2tools.jar v${TLA_VERSION} SHA-256=${ACTUAL_SHA256}"

# Exclusive per-run temporary directory; trap cleans ONLY this directory and
# never touches any pre-existing states/ directory under ${SCRIPT_DIR}.
RUN_STATES_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tz-v5-rfc-tlc.XXXXXX")"
trap 'rm -rf "${RUN_STATES_DIR}"' EXIT

to_java_path() {
  local p="$1"
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -w "$p"
  else
    printf '%s' "$p"
  fi
}

JAR_JAVA_PATH="$(to_java_path "${JAR_PATH}")"
SCRIPT_JAVA_DIR="$(to_java_path "${SCRIPT_DIR}")"

NORMAL_ACTIONS=(
  "ChainAdvanceEpoch"
  "ChainAdvanceJustified"
  "PrimaryPropose"
  "PrimaryAttest"
  "PrimaryRequestLeaseRenewal"
  "StandbyAdvanceLease"
  "StandbyResendCachedReceipt"
  "NetworkDropReceipt"
  "PrimaryCommitLeaseRenewal"
  "StandbyActivateByTimeout"
  "StandbyPropose"
  "StandbyAttest"
  "StandbyRefuseNonFinalityAttest"
  "PrimaryFreezeTombstone"
  "StandbyApplyTombstone"
  "CrashOrRebootA"
  "CrashOrRebootB"
)

run_positive() {
  local name="$1"
  local tla="$2"
  local cfg="$3"
  local meta="${RUN_STATES_DIR}/meta_${name}"
  local out_file="${RUN_STATES_DIR}/out_${name}.txt"
  mkdir -p "${meta}"
  local meta_java tla_java cfg_java
  meta_java="$(to_java_path "${meta}")"
  tla_java="$(to_java_path "${SCRIPT_DIR}/${tla}")"
  cfg_java="$(to_java_path "${SCRIPT_DIR}/${cfg}")"

  echo "=== [POSITIVE + COVERAGE] ${name} (${cfg}) ==="
  set +e
  (
    cd "${RUN_STATES_DIR}"
    "${JAVA_BIN}" -XX:+UseParallelGC -Dtlc2.tool.fp.FPSet.impl=tlc2.tool.fp.LSBDiskFPSet -DTLA-Library="${SCRIPT_JAVA_DIR}" -cp "${JAR_JAVA_PATH}" tlc2.TLC \
      -fp 0 -workers 1 -coverage 1 -metadir "${meta_java}" -config "${cfg_java}" "${tla_java}"
  ) >"${out_file}" 2>&1
  local rc=$?
  set -e

  if [[ "${rc}" -ne 0 ]]; then
    cat "${out_file}"
    echo "[formal/rfc] FAIL: positive model ${name} exited with ${rc} (expected 0)" >&2
    exit 1
  fi
  if ! grep -Fq "Model checking completed. No error has been found." "${out_file}"; then
    cat "${out_file}"
    echo "[formal/rfc] FAIL: positive model ${name} missing completion banner" >&2
    exit 1
  fi
  local generated distinct depth
  generated="$(grep -Eo '[0-9]+ states generated' "${out_file}" | tail -n 1 | awk '{print $1}')"
  distinct="$(grep -Eo '[0-9]+ distinct states found' "${out_file}" | tail -n 1 | awk '{print $1}')"
  depth="$(grep -Eo 'depth of the complete state graph search is [0-9]+' "${out_file}" | tail -n 1 | awk '{print $NF}')"
  if [[ -z "${distinct}" ]] || [[ "${distinct}" -lt 500 ]]; then
    cat "${out_file}"
    echo "[formal/rfc] FAIL: positive model ${name} distinct states '${distinct:-0}' < 500" >&2
    exit 1
  fi

  local num_normal="${#NORMAL_ACTIONS[@]}"
  echo "[formal/rfc] Action coverage summary (${num_normal} normal actions + 1 fault-only action):"
  local act line counts distinct_hits total_hits
  for act in "${NORMAL_ACTIONS[@]}"; do
    line="$(grep -E "^<${act} line [0-9]+," "${out_file}" | tail -n 1 || true)"
    if [[ -z "${line}" ]]; then
      echo "[formal/rfc] FAIL: missing coverage line for normal action ${act}" >&2
      exit 1
    fi
    counts="$(echo "${line}" | sed -E 's/^.*>: ([0-9]+):([0-9]+).*/\1:\2/')"
    distinct_hits="${counts%%:*}"
    total_hits="${counts##*:}"
    if [[ -z "${total_hits}" ]] || [[ "${total_hits}" -le 0 ]]; then
      echo "[formal/rfc] FAIL: normal action ${act} had 0 hits (${line})" >&2
      exit 1
    fi
    echo "  - ${act}: distinct=${distinct_hits}, total=${total_hits}"
  done

  local fault_line
  fault_line="$(grep -E "^<ReplayStaleLeaseReceipt line [0-9]+," "${out_file}" | tail -n 1 || true)"
  echo "  - ReplayStaleLeaseReceipt (fault-only): ${fault_line##*>: }"
  echo "[formal/rfc] PASS: ${name} (exit=0, generated=${generated}, distinct_states=${distinct}, depth=${depth}, ${num_normal}/${num_normal} normal actions > 0)"
}

run_expected_violation() {
  local kind="$1"
  local name="$2"
  local tla="$3"
  local cfg="$4"
  local expected_inv="$5"
  local meta="${RUN_STATES_DIR}/meta_${name}"
  local out_file="${RUN_STATES_DIR}/out_${name}.txt"
  mkdir -p "${meta}"
  local meta_java tla_java cfg_java
  meta_java="$(to_java_path "${meta}")"
  tla_java="$(to_java_path "${SCRIPT_DIR}/${tla}")"
  cfg_java="$(to_java_path "${SCRIPT_DIR}/${cfg}")"

  echo "=== [${kind}] ${name} (${cfg}) ==="
  set +e
  (
    cd "${RUN_STATES_DIR}"
    "${JAVA_BIN}" -XX:+UseParallelGC -Dtlc2.tool.fp.FPSet.impl=tlc2.tool.fp.LSBDiskFPSet -DTLA-Library="${SCRIPT_JAVA_DIR}" -cp "${JAR_JAVA_PATH}" tlc2.TLC \
      -fp 0 -workers 1 -metadir "${meta_java}" -config "${cfg_java}" "${tla_java}"
  ) >"${out_file}" 2>&1
  local rc=$?
  set -e

  local needle="Error: Invariant ${expected_inv} is violated."
  if [[ "${rc}" -ne 12 ]]; then
    cat "${out_file}"
    echo "[formal/rfc] FAIL: ${name} exited with ${rc} (expected 12)" >&2
    exit 1
  fi
  if ! grep -Fq "${needle}" "${out_file}"; then
    cat "${out_file}"
    echo "[formal/rfc] FAIL: ${name} missing exact line: ${needle}" >&2
    exit 1
  fi

  local states_line trace_summary
  states_line="$(grep -E '[0-9]+ states generated, [0-9]+ distinct states found' "${out_file}" | tail -n 1 || true)"
  trace_summary="$(grep -E '^State [0-9]+: <' "${out_file}" | sed -E 's/^State ([0-9]+): <([^ >]+).*/S\1:\2/' | awk '{printf "%s%s", (NR>1?" -> ":""), $0}')"
  echo "  Matched: ${needle}"
  echo "  Trace:   ${trace_summary}"
  echo "  Stats:   ${states_line}"
  echo "[formal/rfc] PASS: ${name} (exit=12, caught '${needle}')"
}

run_positive "FencedHA" "FencedHA.tla" "FencedHA.cfg"

run_expected_violation "REACHABILITY" "Reach1_LeaseRenewal" "FencedHA.tla" \
  "reachability/Reach1_LeaseRenewal.cfg" "NeverReachedLeaseRenewal"
run_expected_violation "REACHABILITY" "Reach2_FailoverAttest" "FencedHA.tla" \
  "reachability/Reach2_FailoverAttest.cfg" "NeverReachedFailoverAttest"
run_expected_violation "REACHABILITY" "Reach3_NonFinalityRefusal" "FencedHA.tla" \
  "reachability/Reach3_NonFinalityRefusal.cfg" "NeverReachedNonFinalityRefusal"
run_expected_violation "REACHABILITY" "Reach4_NonFinalityBlock" "FencedHA.tla" \
  "reachability/Reach4_NonFinalityBlock.cfg" "NeverReachedNonFinalityBlock"
run_expected_violation "REACHABILITY" "Reach5_TombstoneRecover" "FencedHA.tla" \
  "reachability/Reach5_TombstoneRecover.cfg" "NeverReachedTombstoneFreezeCrashApply"
run_expected_violation "REACHABILITY" "Reach6_Crash" "FencedHA.tla" \
  "reachability/Reach6_Crash.cfg" "NeverReachedCrashAndResend"

run_expected_violation "PLANTED FAULT" "Fault1_NoSourceFloor" "FencedHA.tla" \
  "faults/Fault1_NoSourceFloor.cfg" "NoSurroundVote"
run_expected_violation "PLANTED FAULT" "Fault2_RenewPrimaryBeforeStandbyAdvance" "FencedHA.tla" \
  "faults/Fault2_RenewPrimaryBeforeStandbyAdvance.cfg" "DisjointActiveEpochLeases"
run_expected_violation "PLANTED FAULT" "Fault3_OverlappingLeafPartitions" "FencedHA.tla" \
  "faults/Fault3_OverlappingLeafPartitions.cfg" "NoLeafReuse"
run_expected_violation "PLANTED FAULT" "Fault4_ReplayStaleLeaseReceipt" "FencedHA.tla" \
  "faults/Fault4_ReplayStaleLeaseReceipt.cfg" "MonotonicLeaseHandshake"
run_expected_violation "PLANTED FAULT" "Fault5_SlotBoundaryOffByOne" "FencedHA.tla" \
  "faults/Fault5_SlotBoundaryOffByOne.cfg" "NoDoubleProposal"

echo "[formal/rfc] ALL 12 TLC CHECKS PASSED (1 positive + 6 reachability probes + 5 planted-fault negative controls)."
