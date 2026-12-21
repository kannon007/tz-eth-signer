#!/usr/bin/env bash
# Build V4 `tz-signer-ta` (AArch64 OP-TEE S-EL0 no_std TA, stripped & signed),
# optional `optee/qemu-harness` (Stage-3 direct `/dev/tee0` verification runner),
# `tz-signer-http` (AArch64 Normal World daemon with real libteec + rustls mTLS), and
# `tz-admin-cli` (AArch64 standalone admin CLI with real libteec + rustls mTLS)
# inside the `arm-tz-eth-signer-optee:latest` container on fast ext4 storage.
set -euo pipefail

SRC_ROOT="${SRC_ROOT:-/src}"
WORK_DIR="${WORK_DIR:-/tmp/tz-build}"
OUT_DIR="${OUT_DIR:-/out}"
VENDOR_DIR="${VENDOR_DIR:-/vendor}"
TA_UUID="7a519e32-1220-49f0-a831-012209abcdef"
TA_VERSION="${TA_VERSION:-1}"
TA_ONLY="${TA_ONLY:-0}"
BUILD_HARNESS="${BUILD_HARNESS:-0}"
# Production BLS-only TA builds MUST NOT include `experimental-suites` by default.
# `TA_FEATURES=experimental-suites` (or `experimental-suites,v25-dev-unlocked`
# for isolated dev QEMU acceptance) is strictly opt-in.
TA_FEATURES="${TA_FEATURES:-}"
HARNESS_FEATURES="${HARNESS_FEATURES:-experimental-suites}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
REPRO_RUSTFLAGS="--remap-path-prefix=${WORK_DIR}=/src --remap-path-prefix=${VENDOR_DIR}=/vendor --remap-path-prefix=${CARGO_HOME:-/opt/teaclave/cargo}=/cargo"

export RUSTUP_HOME="${RUSTUP_HOME:-/opt/teaclave/rustup}"
export CARGO_HOME="${CARGO_HOME:-/opt/teaclave/cargo}"
export PATH="/opt/teaclave/cargo/bin:${CARGO_HOME}/bin:/opt/teaclave/bin:${PATH}"
export TA_DEV_KIT_DIR="${TA_DEV_KIT_DIR:-/opt/teaclave/optee/optee_os/out/arm-plat-vexpress/export-ta_arm64}"
export OPTEE_CLIENT_EXPORT="${OPTEE_CLIENT_EXPORT:-/opt/teaclave/optee/optee_client/export_arm64}"
export CARGO_INCREMENTAL=0

echo "=== Syncing clean Rust sources (excluding target/) into fast ext4 workspace ${WORK_DIR} ==="
mkdir -p "${WORK_DIR}" "${OUT_DIR}/ta" "${OUT_DIR}/bin"
rm -rf "${WORK_DIR}/crates" "${WORK_DIR}/optee/qemu-harness" "${WORK_DIR}/Cargo.toml" "${WORK_DIR}/Cargo.lock"

TAR_ITEMS=(Cargo.toml crates)
if [ -f "${SRC_ROOT}/Cargo.lock" ]; then
    TAR_ITEMS+=(Cargo.lock)
fi
if [ "${BUILD_HARNESS}" = "1" ] && [ -d "${SRC_ROOT}/optee/qemu-harness" ]; then
    TAR_ITEMS+=(optee/qemu-harness)
fi

tar -C "${SRC_ROOT}" \
    --exclude='target' \
    --exclude='*/target' \
    --exclude='*/*/target' \
    --exclude='__pycache__' \
    -cf - "${TAR_ITEMS[@]}" | tar -C "${WORK_DIR}" -xf -

if [ "${BUILD_HARNESS}" = "1" ] && [ -n "${LEANVM_LOCAL:-}" ] && [ -f "${WORK_DIR}/optee/qemu-harness/Cargo.toml" ]; then
    python3 - "${WORK_DIR}/optee/qemu-harness/Cargo.toml" "${LEANVM_LOCAL}" <<'PY'
import pathlib, sys, re
p = pathlib.Path(sys.argv[1])
root = sys.argv[2]
s = p.read_text()
s = re.sub(r'^keccak256\s*=.*$', f'keccak256 = {{ path = "{root}/crates/keccak256" }}', s, flags=re.M)
s = re.sub(r'^lean_xmss\s*=.*$', f'lean_xmss = {{ path = "{root}/crates/lean_xmss" }}', s, flags=re.M)
p.write_text(s)
PY
    # The HTTP daemon and admin CLI build from the workspace root as well.  Rewrite
    # the shared reference dependencies there so later stages do not reopen the
    # pinned Git transport after the harness has already been made reproducible
    # from the mounted snapshot.
    python3 - "${WORK_DIR}/Cargo.toml" "${LEANVM_LOCAL}" <<'PY'
import pathlib, sys, re
p = pathlib.Path(sys.argv[1])
root = sys.argv[2]
s = p.read_text()
s = re.sub(r'^keccak256\s*=.*$', f'keccak256 = {{ path = "{root}/crates/keccak256" }}', s, flags=re.M)
s = re.sub(r'^lean_xmss\s*=.*$', f'lean_xmss = {{ path = "{root}/crates/lean_xmss" }}', s, flags=re.M)
p.write_text(s)
PY
    # Existing lockfiles retain the Git source identity.  They must be
    # regenerated after the manifest rewrite so Cargo resolves the mounted
    # snapshot instead of contacting Git again.
    rm -f "${WORK_DIR}/optee/qemu-harness/Cargo.lock" "${WORK_DIR}/Cargo.lock"
    if grep -RIl 'leanEthereum/leanVM.git' "${WORK_DIR}/optee/qemu-harness/Cargo.toml" "${WORK_DIR}/Cargo.toml"; then
        echo 'ERROR: leanVM Git dependency remained after local snapshot rewrite' >&2
        exit 42
    fi
fi

# Strip any Windows CRLF on Cargo manifests/locks just in case
find "${WORK_DIR}" -maxdepth 4 -name 'Cargo.*' -exec sed -i 's/\r$//' {} +

CARGO_EXTRA_ARGS=()
if [ -d "${VENDOR_DIR}" ]; then
    mkdir -p "${WORK_DIR}/.cargo"
    if [ -f "${VENDOR_DIR}/config.toml" ]; then
        tr -d '\r' < "${VENDOR_DIR}/config.toml" > "${WORK_DIR}/.cargo/config.toml"
        if ! grep -q '^\[target\.aarch64-unknown-linux-gnu\]' "${WORK_DIR}/.cargo/config.toml"; then
            cat >> "${WORK_DIR}/.cargo/config.toml" <<EOF

[target.aarch64-unknown-linux-gnu]
linker = "aarch64-linux-gnu-gcc"
EOF
        fi
    else
        cat > "${WORK_DIR}/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "${VENDOR_DIR}"

[target.aarch64-unknown-linux-gnu]
linker = "aarch64-linux-gnu-gcc"
EOF
    fi
    CARGO_EXTRA_ARGS+=(--offline --config "${WORK_DIR}/.cargo/config.toml")
else
    CARGO_EXTRA_ARGS+=(--config 'target.aarch64-unknown-linux-gnu.linker="aarch64-linux-gnu-gcc"')
fi
BUILT_ARTIFACTS=()

echo "=== [1/4] Building tz-signer-ta (AArch64 OP-TEE S-EL0 no_std V4 BLS+leanXMSS+VRF + PrivateRpmb) ==="
# Note on BLST_TEST_NO_STD=1:
# Upstream `blst 0.3.17` (`build.rs:46-57,226-228`) unconditionally injects
# `cargo:rustc-cfg=feature="std"` on `aarch64-unknown-linux-gnu` unless
# `BLST_TEST_NO_STD=1` is set. Setting it keeps pure `#![no_std]` + AArch64
# assembly intact while capping stack scratch space to `SCRATCH_LIMIT = 45 KiB`
# (providing wide margin inside OP-TEE S-EL0 256 KiB TA stacks).
TA_LOCK_ARGS=()
TA_FEATURE_ARGS=()
  if [ -f "${WORK_DIR}/crates/tz-signer-ta/Cargo.lock" ] && [ -z "${LEANVM_LOCAL:-}" ]; then
    TA_LOCK_ARGS+=(--locked)
fi
if [ -n "${TA_FEATURES}" ]; then
    TA_FEATURE_ARGS+=(--features "${TA_FEATURES}")
fi
(
    cd "${WORK_DIR}/crates/tz-signer-ta"
    CROSS_COMPILE="aarch64-linux-gnu-" \
    CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc" \
    AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar" \
    CFLAGS_aarch64_unknown_linux_gnu="-fno-stack-protector -ffile-prefix-map=${WORK_DIR}=/src -ffile-prefix-map=${CARGO_HOME}=/cargo" \
    BLST_TEST_NO_STD=1 \
    RUSTFLAGS="-C panic=abort -C link-arg=-Wl,--build-id=none ${REPRO_RUSTFLAGS}" \
    CARGO_TARGET_DIR="${WORK_DIR}/target-ta" \
    cargo build --release "${TA_LOCK_ARGS[@]}" \
        --target aarch64-unknown-linux-gnu \
        "${CARGO_EXTRA_ARGS[@]}" "${TA_FEATURE_ARGS[@]}"
)

TA_ELF="${WORK_DIR}/target-ta/aarch64-unknown-linux-gnu/release/tz-signer-ta"
TA_STRIPPED="${WORK_DIR}/target-ta/tz-signer-ta.stripped"
TA_SIGNED="${OUT_DIR}/ta/${TA_UUID}.ta"

if [ -n "${TA_SIGN_KEY:-}" ]; then
    SIGN_KEY_PATH="${TA_SIGN_KEY}"
else
    SIGN_KEY_PATH="${TA_DEV_KIT_DIR}/keys/default_ta.pem"
    echo "[DEV-ONLY WARNING] TA_SIGN_KEY not set; signing TA with OP-TEE public default_ta.pem (NEVER use in Phase-1 production!)" >&2
fi

aarch64-linux-gnu-objcopy --strip-unneeded "${TA_ELF}" "${TA_STRIPPED}"
python3 "${TA_DEV_KIT_DIR}/scripts/sign_encrypt.py" \
    --uuid "${TA_UUID}" \
    --ta-version "${TA_VERSION}" \
    --key "${SIGN_KEY_PATH}" \
    --in "${TA_STRIPPED}" \
    --out "${TA_SIGNED}"
chmod 0444 "${TA_SIGNED}"
ls -lh "${TA_ELF}" "${TA_STRIPPED}" "${TA_SIGNED}"
BUILT_ARTIFACTS+=("${TA_SIGNED}")

ROOT_EXTRA_ARGS=()
HARNESS_BIN=""
if [ "${BUILD_HARNESS}" = "1" ] && [ -f "${WORK_DIR}/optee/qemu-harness/Cargo.toml" ]; then
    echo "=== [2/4] Building optee/qemu-harness (AArch64 direct /dev/tee0 Stage-3 QEMU verifier) ==="
    HARNESS_LOCK_ARGS=()
    HARNESS_EXTRA_ARGS=()
    # The harness exposes the v25 commands only when its wire/core
    # dependencies are built with HARNESS_FEATURES (default: experimental-suites).
    if [ -n "${HARNESS_FEATURES}" ]; then
        HARNESS_EXTRA_ARGS+=(--features "${HARNESS_FEATURES}")
    fi
    if [ -f "${WORK_DIR}/optee/qemu-harness/Cargo.lock" ] && [ -z "${LEANVM_LOCAL:-}" ]; then
        HARNESS_LOCK_ARGS+=(--locked)
    fi
    (
        cd "${WORK_DIR}/optee/qemu-harness"
        CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc" \
        AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar" \
        RUSTFLAGS="${REPRO_RUSTFLAGS}" \
        CARGO_TARGET_DIR="${WORK_DIR}/target-harness" \
        cargo build --release "${HARNESS_LOCK_ARGS[@]}" \
            --target aarch64-unknown-linux-gnu \
            "${CARGO_EXTRA_ARGS[@]}" "${HARNESS_EXTRA_ARGS[@]}"
    )
    HARNESS_ELF="${WORK_DIR}/target-harness/aarch64-unknown-linux-gnu/release/tz-qemu-harness"
    HARNESS_BIN="${OUT_DIR}/bin/tz-qemu-harness"
    cp -f "${HARNESS_ELF}" "${HARNESS_BIN}"
    aarch64-linux-gnu-objcopy --strip-unneeded "${HARNESS_BIN}"
    chmod 0755 "${HARNESS_BIN}"
    ls -lh "${HARNESS_BIN}"
    BUILT_ARTIFACTS+=("${HARNESS_BIN}")
fi

ROOT_LOCK_ARGS=()
if [ -f "${WORK_DIR}/Cargo.lock" ]; then
    ROOT_LOCK_ARGS+=(--locked)
fi

HTTP_BIN=""
if [ "${TA_ONLY}" != "1" ] && [ -f "${WORK_DIR}/crates/tz-signer-http/Cargo.toml" ]; then
    echo "=== [3/4] Building tz-signer-http (AArch64 Normal World daemon with real optee-teec + rustls mTLS) ==="
    (
        cd "${WORK_DIR}"
        CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc" \
        AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar" \
        RUSTFLAGS="${REPRO_RUSTFLAGS}" \
        CARGO_TARGET_DIR="${WORK_DIR}/target-http" \
        cargo build --release "${ROOT_LOCK_ARGS[@]}" \
            --manifest-path "${WORK_DIR}/Cargo.toml" \
            -p tz-signer-http \
            --target aarch64-unknown-linux-gnu \
            --features optee \
            "${CARGO_EXTRA_ARGS[@]}" "${ROOT_EXTRA_ARGS[@]}"
    )
    HTTP_ELF="${WORK_DIR}/target-http/aarch64-unknown-linux-gnu/release/tz-signer-http"
    HTTP_BIN="${OUT_DIR}/bin/tz-signer-http"
    cp -f "${HTTP_ELF}" "${HTTP_BIN}"
    aarch64-linux-gnu-objcopy --strip-unneeded "${HTTP_BIN}"
    chmod 0755 "${HTTP_BIN}"
    ls -lh "${HTTP_BIN}"
    BUILT_ARTIFACTS+=("${HTTP_BIN}")
fi

ADMIN_BIN=""
if [ "${TA_ONLY}" != "1" ] && [ -f "${WORK_DIR}/crates/tz-admin-cli/Cargo.toml" ]; then
    echo "=== [4/4] Building tz-admin-cli (AArch64 Normal World standalone admin CLI with real optee-teec + rustls mTLS) ==="
    (
        cd "${WORK_DIR}"
        CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc" \
        AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar" \
        RUSTFLAGS="${REPRO_RUSTFLAGS}" \
        CARGO_TARGET_DIR="${WORK_DIR}/target-http" \
        cargo build --release "${ROOT_LOCK_ARGS[@]}" \
            --manifest-path "${WORK_DIR}/Cargo.toml" \
            -p tz-admin-cli \
            --target aarch64-unknown-linux-gnu \
            --features optee \
            "${CARGO_EXTRA_ARGS[@]}" "${ROOT_EXTRA_ARGS[@]}"
    )
    ADMIN_ELF="${WORK_DIR}/target-http/aarch64-unknown-linux-gnu/release/tz-admin-cli"
    ADMIN_BIN="${OUT_DIR}/bin/tz-admin-cli"
    cp -f "${ADMIN_ELF}" "${ADMIN_BIN}"
    aarch64-linux-gnu-objcopy --strip-unneeded "${ADMIN_BIN}"
    chmod 0755 "${ADMIN_BIN}"
    ls -lh "${ADMIN_BIN}"
    BUILT_ARTIFACTS+=("${ADMIN_BIN}")
fi

echo "=== BUILD COMPLETE ==="
echo "  Signed TA:   ${TA_SIGNED} (ta_version=${TA_VERSION}, ta_features=${TA_FEATURES:-<none>}, SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"
if [ -n "${HARNESS_BIN}" ]; then
    echo "  QEMU Harness:${HARNESS_BIN}"
fi
if [ -n "${HTTP_BIN}" ]; then
    echo "  HTTP Daemon: ${HTTP_BIN}"
fi
if [ -n "${ADMIN_BIN}" ]; then
    echo "  Admin CLI:   ${ADMIN_BIN}"
fi
echo "=== SHA-256 ARTIFACT CHECKSUMS ==="
sha256sum "${BUILT_ARTIFACTS[@]}"
