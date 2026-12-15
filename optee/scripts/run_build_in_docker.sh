#!/usr/bin/env bash
# Host-side wrapper to cross-compile V4 tz-signer-ta (AArch64 OP-TEE TA), optional
# Stage-3 QEMU verifier (`BUILD_HARNESS=1`), tz-signer-http, and tz-admin-cli inside
# `arm-tz-eth-signer-optee:latest`, keeping heavy build artifacts in fast native ext4 cache.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${ARM_TZ_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee}"
BUILD_DIR="${CACHE_DIR}/build-v4"
OUT_DIR="${CACHE_DIR}/out-v4"
CARGO_CACHE_DIR="${CACHE_DIR}/cargo-v4"
VENDOR_DIR="${ARM_TZ_VENDOR_DIR:-${CACHE_DIR}/vendor-v4}"
TA_VERSION="${TA_VERSION:-1}"
TA_ONLY="${TA_ONLY:-0}"
BUILD_HARNESS="${BUILD_HARNESS:-0}"

mkdir -p "${BUILD_DIR}" "${OUT_DIR}" "${CARGO_CACHE_DIR}"

DOCKER_ARGS=(
    --rm
    --entrypoint /bin/bash
    -v "${REPO_ROOT}:/src:ro"
    -v "${BUILD_DIR}:/work"
    -v "${OUT_DIR}:/out"
    -v "${CARGO_CACHE_DIR}:/cargo-cache"
    -e SRC_ROOT=/src
    -e WORK_DIR=/work
    -e OUT_DIR=/out
    -e CARGO_HOME=/cargo-cache
    -e "TA_VERSION=${TA_VERSION}"
    -e "TA_ONLY=${TA_ONLY}"
    -e "BUILD_HARNESS=${BUILD_HARNESS}"
)

if [ -d "${VENDOR_DIR}" ]; then
    DOCKER_ARGS+=(-v "${VENDOR_DIR}:/vendor:ro" -e VENDOR_DIR=/vendor)
fi

if [ -n "${TA_SIGN_KEY:-}" ]; then
    DOCKER_ARGS+=(-v "${TA_SIGN_KEY}:/ta_sign_key.pem:ro" -e TA_SIGN_KEY=/ta_sign_key.pem)
fi

for proxy_var in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
    if [ -n "${!proxy_var:-}" ]; then
        DOCKER_ARGS+=(-e "${proxy_var}=${!proxy_var}")
    fi
done

docker run "${DOCKER_ARGS[@]}" arm-tz-eth-signer-optee:latest -c 'tr -d "\r" < /src/optee/scripts/build_ta_and_http.sh | bash'
