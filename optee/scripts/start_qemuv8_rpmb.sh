#!/usr/bin/env bash
# Launch QEMU ARMv8 + OP-TEE OS (CFG_RPMB_FS=y, CFG_TA_VERSION_DB_RPMB=y) with:
#   - Isolated persistent host-backed virtual RPMB volume (mount_tag=rpmb_hw -> /mnt/rpmb_hw)
#   - Separate host artifact share (mount_tag=host -> /mnt/host)
#   - Normal World HTTP/mTLS port forwarding (host :9000 -> guest :9000)
#   - Container-local loopback SSH (127.0.0.1:2222 -> guest :22) for `exec-guest` / local `/dev/tee0`
#   - Separate Secure World OP-TEE serial log capture
set -euo pipefail

IMG_DIRECTORY="${IMG_DIRECTORY:-/opt/teaclave/images}"
IMG_NAME="${IMG_NAME:-x86_64-optee-4.11.0-qemuv8-ubuntu-24.04-expand-ta-memory}"
IMG="${IMG_DIRECTORY}/${IMG_NAME}"
QEMU_HOST_SHARE_DIR="${QEMU_HOST_SHARE_DIR:-/opt/teaclave/shared}"
QEMU_RPMB_DIR="${QEMU_RPMB_DIR:-/opt/teaclave/rpmb_hw}"
SIGNER_HTTP_PORT="${SIGNER_HTTP_PORT:-9000}"
SECURE_WORLD_LOG="${SECURE_WORLD_LOG:-/tmp/secure_world.log}"

mkdir -p "${QEMU_HOST_SHARE_DIR}" "${QEMU_RPMB_DIR}"
chmod 0777 "${QEMU_RPMB_DIR}" 2>/dev/null || true

if [ "${LISTEN_MODE:-0}" = "1" ] || [ "${LISTEN_MODE:-0}" = "ON" ]; then
    SERIAL_ARGS=(-serial tcp:localhost:54320 -serial tcp:localhost:54321)
else
    SERIAL_ARGS=(-serial stdio -serial "file:${SECURE_WORLD_LOG}")
fi

cd "${IMG}"
exec ./qemu-system-aarch64 \
    -nodefaults \
    -nographic \
    "${SERIAL_ARGS[@]}" \
    -smp 2 \
    -machine virt,secure=on,acpi=off,gic-version=3 \
    -cpu cortex-a57 \
    -d unimp -semihosting-config enable=on,target=native \
    -m 1057 \
    -bios bl1.bin \
    -initrd rootfs.cpio.gz \
    -append 'console=ttyAMA0,115200 keep_bootcon root=/dev/vda2' \
    -kernel Image \
    -fsdev local,id=fsdev0,path="${QEMU_HOST_SHARE_DIR}",security_model=none \
    -device virtio-9p-device,fsdev=fsdev0,mount_tag=host \
    -fsdev local,id=rpmbdev,path="${QEMU_RPMB_DIR}",security_model=none \
    -device virtio-9p-device,fsdev=rpmbdev,mount_tag=rpmb_hw \
    -netdev "user,id=vmnic,hostfwd=tcp:0.0.0.0:${SIGNER_HTTP_PORT}-:9000,hostfwd=tcp:127.0.0.1:2222-:22,hostfwd=tcp:127.0.0.1:54433-:4433" \
    -device virtio-net-device,netdev=vmnic
