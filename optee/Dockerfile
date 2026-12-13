# Reproducible QEMU ARMv8 + OP-TEE OS 4.11.0 + Persistent Virtual RPMB Environment
# for Lido LEGO RFP #12209 Arm TrustZone Ethereum Validator Signer (`arm-tz-eth-signer`).
#
# SECURITY NOTE (Phase-0 QEMU Dev/Sim vs Phase-1 Production Silicon):
#   - `CFG_RPMB_FS=y` and `CFG_TA_VERSION_DB_RPMB=y` are MANDATORY in BOTH Phase-0 and Phase-1.
#   - `CFG_RPMB_WRITE_KEY=y` and `CFG_RPMB_TESTKEY=y` are DEV-ONLY flags strictly for Phase-0
#     QEMU emulation (QEMU lacks fused SoC HUK and factory-provisioned eMMC silicon).
#   - Phase-1 production silicon (NXP i.MX8M / STM32MP) MUST compile OP-TEE OS with:
#       CFG_RPMB_FS=y CFG_TA_VERSION_DB_RPMB=y CFG_RPMB_WRITE_KEY=n CFG_RPMB_TESTKEY=n
#     bound to fused HABv4/OTP PKH Secure Boot, SoC HUK, and factory-provisioned eMMC RPMB.

# Pinned immutable base image digest (reproducible Phase-0 QEMU ARMv8 + OP-TEE 4.11.0 build)
FROM teaclave/teaclave-trustzone-emulator-nostd-expand-memory@sha256:0844f76695ad92bec47940556b29a4b15483742d08b7630ff4b680a0099e1f70

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

ENV IMG_DIRECTORY=/opt/teaclave/images \
    IMG_NAME=x86_64-optee-4.11.0-qemuv8-ubuntu-24.04-expand-ta-memory \
    OPTEE_DIR=/opt/teaclave/optee \
    OPTEE_OS_DIR=/opt/teaclave/optee/optee_os \
    OPTEE_CLIENT_DIR=/opt/teaclave/optee/optee_client \
    TA_DEV_KIT_DIR=/opt/teaclave/optee/optee_os/out/arm-plat-vexpress/export-ta_arm64 \
    OPTEE_CLIENT_EXPORT=/opt/teaclave/optee/optee_client/export_arm64 \
    RUSTUP_HOME=/opt/teaclave/rustup \
    CARGO_HOME=/opt/teaclave/cargo \
    PATH="/opt/teaclave/cargo/bin:/opt/teaclave/bin:${PATH}"

# 1. Rebuild OP-TEE OS 4.11.0 for qemu_armv8a with expanded TZDRAM (47 MiB matching TF-A)
#    and CFG_RPMB_FS=y + CFG_TA_VERSION_DB_RPMB=y (+ dev-only QEMU RPMB key flags).
RUN cd /opt/teaclave/optee/optee_os && \
    make clean PLATFORM=vexpress-qemu_armv8a && \
    make -j"$(nproc)" \
        PLATFORM=vexpress-qemu_armv8a \
        CROSS_COMPILE64=aarch64-linux-gnu- \
        CROSS_COMPILE32=arm-linux-gnueabihf- \
        CFG_ARM64_core=y \
        CFG_ARM_GICV3=y \
        CFG_TA_FLOAT_SUPPORT=y \
        CFG_TZDRAM_START=0x0e100000 \
        CFG_TZDRAM_SIZE=0x02f00000 \
        CFG_RPMB_FS=y \
        CFG_TA_VERSION_DB_RPMB=y \
        CFG_RPMB_WRITE_KEY=y \
        CFG_RPMB_TESTKEY=y \
        CFG_REE_FS=n \
        CFG_TEE_CORE_LOG_LEVEL=2 && \
    grep -q '^CFG_RPMB_FS=y$' out/arm-plat-vexpress/conf.mk && \
    grep -q '^CFG_TA_VERSION_DB_RPMB=y$' out/arm-plat-vexpress/conf.mk && \
    grep -q '^CFG_RPMB_WRITE_KEY=y$' out/arm-plat-vexpress/conf.mk && \
    grep -q '^CFG_RPMB_TESTKEY=y$' out/arm-plat-vexpress/conf.mk && \
    grep -q '^CFG_REE_FS=n$' out/arm-plat-vexpress/conf.mk && \
    IMG="${IMG_DIRECTORY}/${IMG_NAME}" && \
    cp -f out/arm-plat-vexpress/core/tee-header_v2.bin   "${IMG}/bl32.bin" && \
    cp -f out/arm-plat-vexpress/core/tee-pager_v2.bin    "${IMG}/bl32_extra1.bin" && \
    cp -f out/arm-plat-vexpress/core/tee-pageable_v2.bin "${IMG}/bl32_extra2.bin"

COPY patches/rpmb_persistent_emu.patch /tmp/rpmb_persistent_emu.patch
COPY scripts/start_qemuv8_rpmb.sh /opt/teaclave/bin/start_qemuv8_rpmb
COPY scripts/S29rpmb_mount /tmp/S29rpmb_mount
COPY scripts/S99tz_signer /tmp/S99tz_signer

# 2. Patch optee_client tee-supplicant/src/rpmb.c for atomic host-backed persistent virtual RPMB
#    with JEDEC write_counter verification + fsync durability, and rebuild arm64 client + supplicant.
RUN cd /opt/teaclave/optee/optee_client && \
    sed -i 's/\r$//' /tmp/rpmb_persistent_emu.patch && \
    patch -p1 < /tmp/rpmb_persistent_emu.patch && \
    rm -f /tmp/rpmb_persistent_emu.patch && \
    make clean && \
    make -j"$(nproc)" \
        WITH_TEEACL=0 \
        RPMB_EMU=1 \
        CFG_TEE_SUPP_LOG_LEVEL=2 \
        CROSS_COMPILE=aarch64-linux-gnu- \
        DESTDIR=/opt/teaclave/optee/optee_client/export_arm64 && \
    test -x /opt/teaclave/optee/optee_client/export_arm64/usr/sbin/tee-supplicant

# 3. Repack guest rootfs.cpio.gz AND wrap it into U-Boot legacy image rootfs.cpio.uboot
#    (TF-A boots bl33.bin U-Boot, which loads rootfs.cpio.uboot via semihosting!) with
#    patched tee-supplicant, updated libteec, fail-closed S29rpmb_mount, and S99tz_signer.
COPY scripts/mk_uboot_ramdisk.py /tmp/mk_uboot_ramdisk.py

RUN IMG="${IMG_DIRECTORY}/${IMG_NAME}" && \
    WORKDIR="$(mktemp -d)" && \
    chmod 0755 "${WORKDIR}" && \
    cd "${WORKDIR}" && \
    zcat "${IMG}/rootfs.cpio.gz" | cpio -idm --quiet && \
    chmod 0755 . usr usr/sbin usr/lib etc etc/init.d && \
    cp -f /opt/teaclave/optee/optee_client/export_arm64/usr/sbin/tee-supplicant usr/sbin/tee-supplicant && \
    chmod 0755 usr/sbin/tee-supplicant && \
    cp -af /opt/teaclave/optee/optee_client/export_arm64/usr/lib/libteec.so* usr/lib/ && \
    mkdir -p mnt/rpmb_hw mnt/host data/tee && \
    chmod 0755 mnt mnt/host data && \
    chmod 0777 mnt/rpmb_hw && \
    cp -f /tmp/S29rpmb_mount etc/init.d/S29rpmb_mount && \
    sed -i 's/\r$//' etc/init.d/S29rpmb_mount && \
    chmod 0755 etc/init.d/S29rpmb_mount && \
    rm -f /tmp/S29rpmb_mount && \
    cp -f /tmp/S99tz_signer etc/init.d/S99tz_signer && \
    sed -i 's/\r$//' etc/init.d/S99tz_signer && \
    chmod 0755 etc/init.d/S99tz_signer && \
    rm -f /tmp/S99tz_signer && \
    mkdir -p root/.ssh && chmod 0700 root/.ssh && \
    if [ -f etc/ssh/sshd_config ]; then \
        printf '\nPermitRootLogin prohibit-password\nPubkeyAuthentication yes\nPasswordAuthentication no\nAuthorizedKeysFile /root/.ssh/authorized_keys\nAcceptEnv TZ_*\n' >> etc/ssh/sshd_config; \
    fi && \
    sed -i 's|^DAEMON_ARGS=.*|export RPMB_PERSIST_PATH="/mnt/rpmb_hw/rpmb_state.bin"\nDAEMON_ARGS="-d /dev/teepriv0"|' etc/init.d/S30optee && \
    sed -i '/^start() {/a \	if ! mountpoint -q /mnt/rpmb_hw 2>/dev/null; then echo "FATAL: /mnt/rpmb_hw is not mounted; refusing volatile RPMB fallback" >&2; return 1; fi' etc/init.d/S30optee && \
    find . | cpio -o -H newc --quiet | gzip -9 > "${IMG}/rootfs.cpio.gz" && \
    python3 /tmp/mk_uboot_ramdisk.py "${IMG}/rootfs.cpio.gz" "${IMG}/rootfs.cpio.uboot" && \
    rm -f /tmp/mk_uboot_ramdisk.py && \
    rm -rf "${WORKDIR}" && \
    sed -i 's/\r$//' /opt/teaclave/bin/start_qemuv8_rpmb && \
    chmod +x /opt/teaclave/bin/start_qemuv8_rpmb
