# OP-TEE TrustZone + QEMU ARMv8 + Persistent Virtual RPMB Environment

Reproducible QEMU ARMv8 (`vexpress-qemu_armv8a`, GICv3, expanded 47 MiB TZDRAM) + OP-TEE OS 4.11.0 + Normal World Buildroot Linux + persistent host-backed virtual RPMB stack for **Lido LEGO RFP #12209 (`arm-tz-eth-signer`)**.

## Security Architecture & Build Flags

`optee/Dockerfile` rebuilds OP-TEE OS 4.11.0 from source atop the verified Apache Teaclave TrustZone emulator base image (`teaclave/teaclave-trustzone-emulator-nostd-expand-memory`, verified image config SHA-256 `0844f76695ad92bec47940556b29a4b15483742d08b7630ff4b680a0099e1f70`, overridable via `--build-arg BASE_IMAGE=...`) with:

| Flag | Phase-0 QEMU Dev/Sim | Phase-1 Production Silicon (STM32MP257F-DK / i.MX8MP w/ eMMC) | Purpose |
| --- | --- | --- | --- |
| `CFG_RPMB_FS` | **`y`** (mandatory) | **`y`** (mandatory) | Hardware-backed authenticated RPMB storage (`TEE_STORAGE_PRIVATE_RPMB`) |
| `CFG_REE_FS` | **`n`** (mandatory) | **`n`** (mandatory) | Eliminates Normal World REE FS secure storage fallback completely |
| `CFG_TA_VERSION_DB_RPMB` | **`y`** (mandatory) | **`y`** (mandatory) | Anchors TA anti-rollback version floor (`ta_ver.db`) in RPMB |
| `CFG_TA_FLOAT_SUPPORT` | **`y`** | **`y`** | Saves/restores AArch64 NEON/FP state across world switches for Rust `aarch64-unknown-linux-gnu` TAs |
| `CFG_ARM_GICV3` | **`y`** | Board-specific | Matches QEMU `-machine virt,secure=on,gic-version=3` |
| `CFG_TZDRAM_SIZE` | `0x02f00000` (47 MiB) | Board-specific | Accommodates `tz-signer-ta` 12 MiB TA heap + `blst` |
| `CFG_RPMB_WRITE_KEY` | **`y` (DEV-ONLY)** | **`n` (MUST DISABLE)** | Allows one-time RPMB key programming on emulated QEMU RPMB |
| `CFG_RPMB_TESTKEY` | **`y` (DEV-ONLY)** | **`n` (MUST DISABLE)** | Uses deterministic test HUK on QEMU (lacks fused SoC HUK) |

> **WARNING**: `CFG_RPMB_WRITE_KEY=y` and `CFG_RPMB_TESTKEY=y` are **strictly Phase-0 QEMU dev/sim flags**. Production Phase-1 deployments on physical 64-bit TrustZone silicon with onboard eMMC RPMB (e.g., `STM32MP257F-DK` [512 KiB RPMB, <=1,024 keys / <=2,048 slashing records] or `PHYTEC phyBOARD-Pollux` / `Toradex Verdin iMX8MP + Mallow` [4 MiB RPMB, full 4,096 records]; note `STM32MP135F-DK` / `STM32MP157C-DK2` lack onboard eMMC RPMB and are 32-bit ARMv7-A) MUST compile with `CFG_RPMB_WRITE_KEY=n CFG_RPMB_TESTKEY=n` bound to fused HABv4/OTP PKH Secure Boot (closed before RPMB key programming!), SoC HUK, an offline/HSM TA signing key (`TA_SIGN_KEY`), and factory-provisioned eMMC RPMB (`RPMB_EMU=0`).

## Persistent Virtual RPMB Isolation (`rpmb_persistent_emu.patch`)

Upstream `optee_client` `RPMB_EMU=1` stores RPMB state in volatile process RAM (`static struct rpmb_emu`), which loses all slashing protection state on reboot. `optee/patches/rpmb_persistent_emu.patch` upgrades `tee-supplicant/src/rpmb.c` to:

1. Allocate a 1 MiB virtual RPMB partition (`EMU_RPMB_SIZE_MULT=8`) backed by a dedicated host-mapped virtio-9p volume (`mount_tag=rpmb_hw` -> `/mnt/rpmb_hw/rpmb_state.bin`), completely isolated from guest Linux REE FS (`/var/lib/tee`, `/data/tee`, initramfs).
2. Enforce strict JEDEC eMMC RPMB semantics on every authenticated write:
   - HMAC-SHA256 verification under the programmed 32-byte RPMB key.
   - Strict `write_counter` equality check (`RPMB_RESULT_COUNTER_FAILURE = 0x03`, `RPMB_RESULT_WR_CNT_EXPIRED = 0x80`).
   - Overflow-safe transfer bounds check (`nfrm > mem->size / 256 || start > mem->size || size > mem->size - start`).
   - Durable host persistence via sector-level `pwrite` + `fdatasync` of data blocks followed by header `write_counter` `pwrite` + `fdatasync` (atomic full-file `tmp` + `fsync` + `rename` on initial key provisioning), rolling back RAM state on write failure (`RPMB_RESULT_WRITE_FAILURE = 0x05`).
3. Fail closed at guest boot: `S29rpmb_mount` refuses to continue if `/mnt/rpmb_hw` is not mounted, and `S30optee` checks `mountpoint -q /mnt/rpmb_hw` before launching `tee-supplicant` so volatile initramfs fallback is impossible.
4. Repack `rootfs.cpio.gz` AND wrap it in a CRC32-verified U-Boot legacy ramdisk header (`rootfs.cpio.uboot` via `optee/scripts/mk_uboot_ramdisk.py`) so TF-A + U-Boot (`bl33.bin`) loads the updated rootfs via semihosting.
5. **Phase-0 Virtio-9p Permission Note**: `rpmb_state.bin` itself is created with mode `0644` (owner `tee` read/write, host read-only for `write_counter` audit verification — never world-writable). The mount directory `/mnt/rpmb_hw` uses `0777` strictly in Phase-0 QEMU because virtio-9p (`security_model=none`) maps the host-owned directory UID against Buildroot's non-root `tee` user running `tee-supplicant`; Phase-1 physical silicon uses hardware `/dev/mmcblk0rpmb` directly with `RPMB_EMU=0` and zero 9p mounts.

### 3-Object Crash-Atomic RPMB Split (`tz-signer-ta`)

Inside `TEE_STORAGE_PRIVATE_RPMB` (`ObjectStorageConstants::PrivateRpmb` exclusively — zero REE fallback), `tz-signer-ta` persists 3 crash-consistent objects using single-sector atomic in-place overwrites (`open + seek(0) + write()` + best-effort `truncate()`, avoiding OP-TEE `DataFlag::OVERWRITE`'s two-write delete-then-rename window) and bounded 16 KiB chunked RPMB reads:

- `tz_signer_vault_v2` (cold, self-delimiting `payload_len` + SHA-256): genesis metadata, locked policy, `admin_nonce`, X25519 import transport private key, and active BLS12-381 validator keys. Written ONLY on `CMD_INIT` / `CMD_ADMIN` — **0 secret key bytes serialized or written during `CMD_SIGN_BATCH`**.
- `tz_signer_sdir_v2` (append-only): 48-byte validator pubkey directory, written only when registering a previously unseen validator pubkey.
- `tz_signer_swm_v2` (hot): compact 25-byte/validator EIP-3076 watermarks & tombstones — **the ONLY object written during `CMD_SIGN_BATCH`** (`3,273 bytes` @ 128 validators, fitting inside a single 4 KiB OP-TEE RPMB FS block, `14` RPMB frames/commit with in-place write).

### Binary Format of `rpmb_state.bin` Header (52 bytes, little-endian)

```c
struct rpmb_persist_hdr {
    uint32_t magic;         // 0x424D5052 ("RPMB")
    uint32_t version;       // 1
    uint32_t write_counter; // monotonic JEDEC RPMB write counter
    uint32_t key_set;       // 1 after RPMB auth key programmed
    uint32_t data_size;     // 1048576 (1 MiB)
    uint8_t  key[32];       // 32-byte RPMB HMAC-SHA256 auth key
};
// Followed immediately by `data_size` (1,048,576) bytes of RPMB partition blocks.
```

## Build & Run Commands (Linux / WSL2 Ubuntu with Docker)

All scripts default heavy build/cache storage to `${ARM_TZ_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee}` (native `ext4`, never polluting the repository tree).

### 1. Build the OP-TEE + QEMU ARMv8 Docker Image

```bash
docker build -t arm-tz-eth-signer-optee:latest optee/
```

### 2. Cross-Compile `tz-signer-ta`, `tz-signer-http`, and `tz-admin-cli` (AArch64 Offline `--locked`)

```bash
# Phase-0 QEMU dev build (defaults to TA_VERSION=1 and OP-TEE default_ta.pem with warning):
bash optee/scripts/run_build_in_docker.sh

# Custom offline/HSM TA signing key & anti-rollback version:
TA_SIGN_KEY=/path/to/offline_ta_key.pem TA_VERSION=1 bash optee/scripts/run_build_in_docker.sh
```

Note: `build_ta_and_http.sh` passes `--locked`, `--remap-path-prefix`, and `SOURCE_DATE_EPOCH` (printing SHA-256 artifact checksums for reproducible builds), and sets `BLST_TEST_NO_STD=1` because upstream `blst 0.3.17` (`build.rs:46-57,226-228`) otherwise forces `feature="std"` on `aarch64-unknown-linux-gnu`; setting it preserves `#![no_std]` + full AArch64 assembly while capping stack scratch space to `45 KiB` (with wide headroom inside `tz-signer-ta`'s `256 KiB` S-EL0 stack).

Outputs under `${ARM_TZ_CACHE_DIR}/out` (reproducible offline build: `--locked --offline --remap-path-prefix`, `SOURCE_DATE_EPOCH=1700000000`):
- Signed TA: `${ARM_TZ_CACHE_DIR}/out/ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (`413 KiB`, `ta_version=1`, `TA_FLAG_SINGLE_INSTANCE`, `256 KiB` stack, `12 MiB` heap, M-of-N `TZ-SIGNER-ADMIN-V3`, `SignPreSignedExit`, Secure World UART1 out-of-band key attestation, `sha256: 2f14c89d7769279666d4ac95249389639df6c8e671a7411af07e117095f89255`)
- Normal World HTTP/mTLS daemon: `${ARM_TZ_CACHE_DIR}/out/bin/tz-signer-http` (`2.0 MiB`, real `optee-teec` transport + native `rustls`/`ring` mTLS via `--tls-cert`/`--tls-key`/`--tls-client-ca`; `#![forbid(unsafe_code)]` library; refuses non-loopback bind without mTLS unless explicit `--allow-insecure-remote-http` dev flag is passed; read-only `/metrics` & `/api/v1/tz/stats` opt-in via `--enable-metrics`; `/api/v1/tz/{init,admin,status}` disabled by default unless `--enable-admin-http`, `sha256: 5909f40feed9ae509e08c567a71f7fbabfb22391ec66ada7c1fce7fbb89f0f80`)
- Standalone Admin CLI: `${ARM_TZ_CACHE_DIR}/out/bin/tz-admin-cli` (`2.3 MiB`, real `optee-teec` direct `/dev/tee0` `--tee` transport + native `rustls` mTLS + EIP-2335 decryption + offline M-of-N ceremonies, `sha256: 67b61990707fd2c4ac102eba5f3907eb529a1413781eb20afeae4c76c67da362`)

### 3. Run Full-Stack Smoke Falsification (Native `rustls` mTLS + `/dev/tee0` 2-of-3 `tz-admin-cli` + Cold Reboot + HTTP 412)

```bash
python3 -B optee/scripts/phase0_smoke_test.py
```

### 4. Start / Cold-Reboot / Exec-Guest / Stop QEMU Signer

Note: Inside QEMU, `S99tz_signer` passes `--listen 0.0.0.0:9000` for QEMU user-mode SLIRP forwarding bound on the Docker host to `127.0.0.1:${HTTP_PORT}`. When `TLS_DIR` is supplied, `S99tz_signer` launches `tz-signer-http` in strict native `rustls` mTLS mode (`ALLOW_INSECURE_REMOTE_HTTP=0`); when `ENABLE_ADMIN_HTTP=0`, all `/api/v1/tz/*` routes return `404` and admin operations run locally over `/dev/tee0` via `exec-guest`.

```bash
# Plain loopback-forwarded Group Commit (max_batch_size=64) on http://127.0.0.1:9000
RESET_RPMB=1 HTTP_PORT=9000 MAX_BATCH_SIZE=64 bash optee/scripts/run_qemu_signer.sh start

# Strict native rustls mTLS + disabled HTTP admin routes (admin exclusively via local /dev/tee0):
RESET_RPMB=1 HTTP_PORT=9000 ENABLE_ADMIN_HTTP=0 TLS_DIR=/path/to/pki bash optee/scripts/run_qemu_signer.sh start

# Execute standalone AArch64 `tz-admin-cli --tee` directly against /dev/tee0 inside QEMU guest:
TZ_ADMIN_SEED_0=... bash optee/scripts/run_qemu_signer.sh exec-guest /mnt/host/bin/tz-admin-cli status --tee

# Cold-reboot QEMU (destroys container -> wipes guest RAM + /var/lib/tee & /data/tee)
# while preserving isolated host RPMB state:
HTTP_PORT=9000 MAX_BATCH_SIZE=64 bash optee/scripts/run_qemu_signer.sh reboot

# Switch to single-commit baseline (max_batch_size=1) on same or fresh RPMB:
HTTP_PORT=9000 MAX_BATCH_SIZE=1 bash optee/scripts/run_qemu_signer.sh reboot

# Stop container:
bash optee/scripts/run_qemu_signer.sh stop
```
