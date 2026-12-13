#!/usr/bin/env bash
# Host-side wrapper to cross-compile tz-signer-ta (AArch64 OP-TEE TA), tz-signer-http, and
# tz-admin-cli inside `arm-tz-eth-signer-optee:latest`, keeping heavy build artifacts in fast
# native ext4 cache.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${ARM_TZ_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee}"
BUILD_DIR="${CACHE_DIR}/build"
OUT_DIR="${CACHE_DIR}/out"
VENDOR_DIR="${CACHE_DIR}/vendor"
TA_VERSION="${TA_VERSION:-1}"

mkdir -p "${BUILD_DIR}" "${OUT_DIR}"

DOCKER_ARGS=(
    --rm
    --entrypoint /bin/bash
    -v "${REPO_ROOT}:/src:ro"
    -v "${BUILD_DIR}:/work"
    -v "${OUT_DIR}:/out"
    -e SRC_ROOT=/src
    -e WORK_DIR=/work
    -e OUT_DIR=/out
    -e "TA_VERSION=${TA_VERSION}"
)

if [ -d "${VENDOR_DIR}" ]; then
    DOCKER_ARGS+=(-v "${VENDOR_DIR}:/vendor:ro" -e VENDOR_DIR=/vendor)
fi

if [ -n "${TA_SIGN_KEY:-}" ]; then
    DOCKER_ARGS+=(-v "${TA_SIGN_KEY}:/ta_sign_key.pem:ro" -e TA_SIGN_KEY=/ta_sign_key.pem)
fi

docker run "${DOCKER_ARGS[@]}" arm-tz-eth-signer-optee:latest -c 'tr -d "\r" < /src/optee/scripts/build_ta_and_http.sh | bash'
