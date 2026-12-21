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

# A source snapshot is used for leanVM when Git transport is unavailable or
# slow through the host proxy.  The snapshot is mounted read-only and the
# build script rewrites the two harness dependencies to local paths.
if [ -d "${CACHE_DIR}/leanVM" ]; then
    DOCKER_ARGS+=(-v "${CACHE_DIR}/leanVM:/leanvm:ro" -e LEANVM_LOCAL=/leanvm)
    echo "Using local leanVM snapshot: ${CACHE_DIR}/leanVM"
else
    echo "ERROR: local leanVM snapshot missing at ${CACHE_DIR}/leanVM" >&2
    exit 2
fi

if [ -n "${TA_SIGN_KEY:-}" ]; then
    DOCKER_ARGS+=(-v "${TA_SIGN_KEY}:/ta_sign_key.pem:ro" -e TA_SIGN_KEY=/ta_sign_key.pem)
fi

for proxy_var in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
    if [ -n "${!proxy_var:-}" ]; then
        DOCKER_ARGS+=(-e "${proxy_var}=${!proxy_var}")
    fi
done

# libgit2 can stall on some WSL proxy/TLS combinations.  Allow the caller to
# select Cargo's system-Git transport, which honors the same HTTP(S) proxy.
if [ -n "${CARGO_NET_GIT_FETCH_WITH_CLI:-}" ]; then
    DOCKER_ARGS+=(-e "CARGO_NET_GIT_FETCH_WITH_CLI=${CARGO_NET_GIT_FETCH_WITH_CLI}")
fi
if [ -n "${GIT_CONFIG_PARAMETERS:-}" ]; then
    DOCKER_ARGS+=(-e "GIT_CONFIG_PARAMETERS=${GIT_CONFIG_PARAMETERS}")
fi

docker run "${DOCKER_ARGS[@]}" arm-tz-eth-signer-optee:latest -c 'set -e; test -f /leanvm/crates/lean_xmss/Cargo.toml; test -f /leanvm/crates/keccak256/Cargo.toml; echo "LEANVM_LOCAL=$LEANVM_LOCAL"; tr -d "\r" < /src/optee/scripts/build_ta_and_http.sh | bash'
