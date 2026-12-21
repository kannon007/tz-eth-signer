#!/usr/bin/env bash
# Host-side wrapper to cross-compile `tz-signer-ta` (AArch64 OP-TEE TA), optional
# Stage-3 QEMU verifier (`BUILD_HARNESS=1`), `tz-signer-http`, and `tz-admin-cli` inside
# `arm-tz-eth-signer-optee:latest`, keeping heavy build artifacts in fast native ext4 storage.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE_NAME="${IMAGE_NAME:-arm-tz-eth-signer-optee:latest}"
CACHE_DIR="${ARM_TZ_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee}"
OUT_DIR="${OUT_DIR:-${TMPDIR:-/tmp}/tz-v5-prod-build/out}"
BUILD_DIR="${BUILD_DIR:-${TMPDIR:-/tmp}/tz-v5-prod-build/work}"
CARGO_CACHE_DIR="${CARGO_CACHE_DIR:-${CACHE_DIR}/cargo-v4}"
VENDOR_DIR="${ARM_TZ_VENDOR_DIR:-${VENDOR_DIR:-${CACHE_DIR}/vendor-v4}}"
LEANVM_DIR="${LEANVM_DIR:-}"
TA_VERSION="${TA_VERSION:-1}"
TA_ONLY="${TA_ONLY:-0}"
BUILD_HARNESS="${BUILD_HARNESS:-0}"
TA_FEATURES="${TA_FEATURES:-}"
REQUIRE_PROD_TA_SIGN_KEY="${REQUIRE_PROD_TA_SIGN_KEY:-0}"

if [ "${REQUIRE_PROD_TA_SIGN_KEY}" = "1" ]; then
    if [ -z "${TA_SIGN_KEY:-}" ]; then
        echo "ERROR: REQUIRE_PROD_TA_SIGN_KEY=1 requires an explicit offline TA_SIGN_KEY (refusing OP-TEE default_ta.pem)" >&2
        exit 2
    fi
    if [ ! -f "${TA_SIGN_KEY}" ]; then
        echo "ERROR: REQUIRE_PROD_TA_SIGN_KEY=1: TA_SIGN_KEY file not found: ${TA_SIGN_KEY}" >&2
        exit 2
    fi
    TA_SIGN_KEY_RESOLVED="$(readlink -f "${TA_SIGN_KEY}" 2>/dev/null || printf '%s' "${TA_SIGN_KEY}")"
    case "${TA_SIGN_KEY}" in
        default_ta.pem|*/default_ta.pem)
            echo "ERROR: REQUIRE_PROD_TA_SIGN_KEY=1 refuses OP-TEE development key default_ta.pem (${TA_SIGN_KEY})" >&2
            exit 2
            ;;
    esac
    case "${TA_SIGN_KEY_RESOLVED}" in
        default_ta.pem|*/default_ta.pem)
            echo "ERROR: REQUIRE_PROD_TA_SIGN_KEY=1 refuses OP-TEE development key default_ta.pem (${TA_SIGN_KEY})" >&2
            exit 2
            ;;
    esac
fi

OUT_NORM="${OUT_DIR//\\//}"
OUT_NORM="${OUT_NORM%/}"
case "${OUT_NORM}" in
    out-v4|*/out-v4|*/out-v4/*)
        echo "ERROR: refusing to write into production out-v4 directory (${OUT_DIR}); pass an isolated OUT_DIR (e.g. OUT_DIR=/tmp/tz-v5-prod-build/out)" >&2
        exit 2
        ;;
esac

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
    -e "TA_FEATURES=${TA_FEATURES}"
    -e "REQUIRE_PROD_TA_SIGN_KEY=${REQUIRE_PROD_TA_SIGN_KEY}"
)

if [ "${HARNESS_FEATURES+x}" = "x" ]; then
    DOCKER_ARGS+=(-e "HARNESS_FEATURES=${HARNESS_FEATURES}")
fi

if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
    DOCKER_ARGS+=(-e "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}")
fi

if [ -d "${VENDOR_DIR}" ]; then
    DOCKER_ARGS+=(-v "${VENDOR_DIR}:/vendor:ro" -e VENDOR_DIR=/vendor)
fi

# Optional offline/proxy override for legacy V4 leanVM Git crates (`keccak256`/`lean_xmss`).
# Never required: default builds use Cargo lockfiles / in-repo V5 crates directly.
if [ -n "${LEANVM_DIR}" ]; then
    if [ ! -f "${LEANVM_DIR}/crates/lean_xmss/Cargo.toml" ] || [ ! -f "${LEANVM_DIR}/crates/keccak256/Cargo.toml" ]; then
        echo "ERROR: explicit LEANVM_DIR is invalid: ${LEANVM_DIR}" >&2
        exit 2
    fi
    DOCKER_ARGS+=(-v "${LEANVM_DIR}:/leanvm:ro" -e LEANVM_LOCAL=/leanvm)
    echo "Using explicit local leanVM override: ${LEANVM_DIR}"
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

docker run "${DOCKER_ARGS[@]}" "${IMAGE_NAME}" /src/optee/scripts/build_ta_and_http.sh
