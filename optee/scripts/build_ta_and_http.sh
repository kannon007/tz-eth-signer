#!/usr/bin/env bash
# Build `tz-signer-ta` (AArch64 OP-TEE S-EL0 no_std TA, stripped & signed),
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
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
REPRO_RUSTFLAGS="--remap-path-prefix=${WORK_DIR}=/src --remap-path-prefix=${VENDOR_DIR}=/vendor --remap-path-prefix=${CARGO_HOME:-/opt/teaclave/cargo}=/cargo"

export RUSTUP_HOME="${RUSTUP_HOME:-/opt/teaclave/rustup}"
export CARGO_HOME="${CARGO_HOME:-/opt/teaclave/cargo}"
export PATH="${CARGO_HOME}/bin:/opt/teaclave/bin:${PATH}"
export TA_DEV_KIT_DIR="${TA_DEV_KIT_DIR:-/opt/teaclave/optee/optee_os/out/arm-plat-vexpress/export-ta_arm64}"
export OPTEE_CLIENT_EXPORT="${OPTEE_CLIENT_EXPORT:-/opt/teaclave/optee/optee_client/export_arm64}"
export CARGO_INCREMENTAL=0

echo "=== Syncing clean Rust sources (excluding target/) into fast ext4 workspace ${WORK_DIR} ==="
mkdir -p "${WORK_DIR}" "${OUT_DIR}/ta" "${OUT_DIR}/bin"
rm -rf "${WORK_DIR}/crates" "${WORK_DIR}/Cargo.toml" "${WORK_DIR}/Cargo.lock"
tar -C "${SRC_ROOT}" \
    --exclude='target' \
    --exclude='*/target' \
    --exclude='*/*/target' \
    --exclude='__pycache__' \
    -cf - Cargo.toml Cargo.lock crates | tar -C "${WORK_DIR}" -xf -

# Strip any Windows CRLF on Cargo manifests/locks just in case
find "${WORK_DIR}" -maxdepth 3 -name 'Cargo.*' -exec sed -i 's/\r$//' {} +

CARGO_OFFLINE_ARGS=()
if [ -d "${VENDOR_DIR}" ]; then
    mkdir -p "${WORK_DIR}/.cargo"
    cat > "${WORK_DIR}/.cargo/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "${VENDOR_DIR}"

[target.aarch64-unknown-linux-gnu]
linker = "aarch64-linux-gnu-gcc"
EOF
    CARGO_OFFLINE_ARGS+=(--offline --config "${WORK_DIR}/.cargo/config.toml")
else
    CARGO_OFFLINE_ARGS+=(--config 'target.aarch64-unknown-linux-gnu.linker="aarch64-linux-gnu-gcc"')
fi

echo "=== [1/3] Building tz-signer-ta (AArch64 OP-TEE S-EL0 no_std + blst + PrivateRpmb) ==="
# Note on BLST_TEST_NO_STD=1:
# Upstream `blst 0.3.17` (`build.rs:46-57,226-228`) unconditionally injects
# `cargo:rustc-cfg=feature="std"` on `aarch64-unknown-linux-gnu` unless
# `BLST_TEST_NO_STD=1` is set. Setting it keeps pure `#![no_std]` + AArch64
# assembly intact while capping stack scratch space to `SCRATCH_LIMIT = 45 KiB`
# (providing wide margin inside OP-TEE S-EL0 256 KiB TA stacks).
(
    cd "${WORK_DIR}/crates/tz-signer-ta"
    CROSS_COMPILE="aarch64-linux-gnu-" \
    CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc" \
    AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar" \
    CFLAGS_aarch64_unknown_linux_gnu="-fno-stack-protector" \
    BLST_TEST_NO_STD=1 \
    RUSTFLAGS="-C panic=abort ${REPRO_RUSTFLAGS}" \
    CARGO_TARGET_DIR="${WORK_DIR}/target-ta" \
    cargo build --release --locked \
        --target aarch64-unknown-linux-gnu \
        "${CARGO_OFFLINE_ARGS[@]}"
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

echo "=== [2/3] Building tz-signer-http (AArch64 Normal World daemon with real optee-teec + rustls mTLS) ==="
(
    cd "${WORK_DIR}"
    CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc" \
    AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar" \
    RUSTFLAGS="${REPRO_RUSTFLAGS}" \
    CARGO_TARGET_DIR="${WORK_DIR}/target-http" \
    cargo build --release --locked \
        --manifest-path "${WORK_DIR}/Cargo.toml" \
        -p tz-signer-http \
        --target aarch64-unknown-linux-gnu \
        --features optee \
        "${CARGO_OFFLINE_ARGS[@]}"
)

HTTP_ELF="${WORK_DIR}/target-http/aarch64-unknown-linux-gnu/release/tz-signer-http"
cp -f "${HTTP_ELF}" "${OUT_DIR}/bin/tz-signer-http"
aarch64-linux-gnu-objcopy --strip-unneeded "${OUT_DIR}/bin/tz-signer-http"
chmod 0755 "${OUT_DIR}/bin/tz-signer-http"
ls -lh "${OUT_DIR}/bin/tz-signer-http"

ADMIN_BIN=""
if [ -f "${WORK_DIR}/crates/tz-admin-cli/Cargo.toml" ]; then
    echo "=== [3/3] Building tz-admin-cli (AArch64 Normal World standalone admin CLI with real optee-teec + rustls mTLS) ==="
    (
        cd "${WORK_DIR}"
        CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc" \
        AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar" \
        RUSTFLAGS="${REPRO_RUSTFLAGS}" \
        CARGO_TARGET_DIR="${WORK_DIR}/target-http" \
        cargo build --release --locked \
            --manifest-path "${WORK_DIR}/Cargo.toml" \
            -p tz-admin-cli \
            --target aarch64-unknown-linux-gnu \
            --features optee \
            "${CARGO_OFFLINE_ARGS[@]}"
    )
    ADMIN_ELF="${WORK_DIR}/target-http/aarch64-unknown-linux-gnu/release/tz-admin-cli"
    ADMIN_BIN="${OUT_DIR}/bin/tz-admin-cli"
    cp -f "${ADMIN_ELF}" "${ADMIN_BIN}"
    aarch64-linux-gnu-objcopy --strip-unneeded "${ADMIN_BIN}"
    chmod 0755 "${ADMIN_BIN}"
    ls -lh "${ADMIN_BIN}"
fi

echo "=== BUILD COMPLETE ==="
echo "  Signed TA:   ${TA_SIGNED} (ta_version=${TA_VERSION}, SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH})"
echo "  HTTP Daemon: ${OUT_DIR}/bin/tz-signer-http"
if [ -n "${ADMIN_BIN}" ]; then
    echo "  Admin CLI:   ${ADMIN_BIN}"
fi
echo "=== SHA-256 ARTIFACT CHECKSUMS ==="
if [ -n "${ADMIN_BIN}" ]; then
    sha256sum "${TA_SIGNED}" "${OUT_DIR}/bin/tz-signer-http" "${ADMIN_BIN}"
else
    sha256sum "${TA_SIGNED}" "${OUT_DIR}/bin/tz-signer-http"
fi
