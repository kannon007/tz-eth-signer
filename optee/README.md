# OP-TEE TrustZone + QEMU ARMv8 + Persistent Virtual RPMB Environment

Reproducible QEMU ARMv8 (`vexpress-qemu_armv8a`, GICv3, expanded 47 MiB TZDRAM) + OP-TEE OS `4.11.0` + Normal World Buildroot Linux + persistent host-backed virtual RPMB stack for **`tz-eth-signer` `v0.6.0`** (Production BLS12-381 V4.1 default + opt-in Clean-Slate PQ V5).

## Security Architecture & Build Flags

`optee/Dockerfile` builds OP-TEE OS `4.11.0` from source atop the pinned Apache Teaclave TrustZone emulator base image (`teaclave/teaclave-trustzone-emulator-nostd-expand-memory@sha256:0844f76695ad92bec47940556b29a4b15483742d08b7630ff4b680a0099e1f70`):

| Flag | QEMU Dev/Sim | Production Silicon (`STM32MP257F-DK` / `i.MX 8M Plus` eMMC) | Purpose |
| --- | --- | --- | --- |
| `CFG_RPMB_FS` | **`y`** (mandatory) | **`y`** (mandatory) | Hardware-backed authenticated RPMB storage (`TEE_STORAGE_PRIVATE_RPMB`) |
| `CFG_REE_FS` | **`n`** (mandatory) | **`n`** (mandatory) | Eliminates Normal World REE FS secure storage fallback completely |
| `CFG_TA_VERSION_DB_RPMB` | **`y`** (mandatory) | **`y`** (mandatory) | Anchors TA anti-rollback version floor (`ta_ver.db`) in RPMB |
| `CFG_TA_FLOAT_SUPPORT` | **`y`** (`CFG_WITH_VFP=y`) | **`y`** (`CFG_WITH_VFP=y`) | Saves/restores AArch64 NEON/FP state across world switches (`vfp_a64.o`) |
| `CFG_ARM_GICV3` | **`y`** | Board-specific | Matches QEMU `-machine virt,secure=on,gic-version=3` |
| `CFG_TZDRAM_SIZE` | `0x02f00000` (47 MiB) | Board-specific | Accommodates `tz-signer-ta` (`256 KiB` stack, `12 MiB` heap) |
| `CFG_RPMB_WRITE_KEY` | **`y` (DEV-ONLY)** | **`n` (MUST DISABLE)** | Allows one-time RPMB key programming on emulated QEMU RPMB |
| `CFG_RPMB_TESTKEY` | **`y` (DEV-ONLY)** | **`n` (MUST DISABLE)** | Uses deterministic test HUK on QEMU (lacks fused SoC HUK) |

> **WARNING**: `CFG_RPMB_WRITE_KEY=y` and `CFG_RPMB_TESTKEY=y` are **strictly QEMU dev/sim flags** (`RPMB_EMU=1`). Production silicon (`STM32MP257F-DK` or `i.MX 8M Plus`) MUST compile with `CFG_RPMB_WRITE_KEY=n CFG_RPMB_TESTKEY=n` (`RPMB_EMU=0`), fused Secure Boot (closed before RPMB key programming), SoC HUK, and `REQUIRE_PROD_TA_SIGN_KEY=1 TA_SIGN_KEY=<offline-key.pem>`.

## Persistent Virtual RPMB Isolation (`rpmb_persistent_emu.patch`)

`optee/patches/rpmb_persistent_emu.patch` upgrades `tee-supplicant/src/rpmb.c` to:
1. Allocate a 1 MiB virtual RPMB partition (`EMU_RPMB_SIZE_MULT=8`) backed by a dedicated host-mapped virtio-9p volume (`mount_tag=rpmb_hw` -> `/mnt/rpmb_hw/rpmb_state.bin`), isolated from guest Linux REE FS (`/var/lib/tee`, `/data/tee`, initramfs).
2. Enforce strict JEDEC eMMC RPMB semantics (HMAC-SHA256 verification, strict `write_counter` equality, overflow-safe transfer bounds, durable `pwrite` + `fdatasync` persistence with rollback on failure).
3. Fail closed at guest boot: `S29rpmb_mount` and `S30optee` refuse volatile initramfs fallback if `/mnt/rpmb_hw` is unmounted.

### RPMB Storage Layouts (`LegacyV4` BLS vs `V5CleanSlate` PQ — Bidirectional F4 Exclusion)
- **Production BLS V4.1 (`TA_FEATURES=""`)**: 3 logical slots across 6 A/B ping-pong RPMB objects (`tz_signer_{vault,sdir,swm}_v4_{a,b}`, `48 B` `TZAB` SHA-256 envelope, `SWM_V4_RECORD_SIZE = 84 B` per validator with `[24..80)` `reserved_v4_compat` layout compatibility).
- **Clean-Slate V5 PQ (`TA_FEATURES="experimental-suites,v25-dev-unlocked"`, dev-only)**: Multi-object `BootSeal` (`88 B`), `Vault_v5`, `SDir_v5`, `SwmTableV5` (`4,105 B` = `73 B` + `48×84 B`), `Cold_v5`, `FreezeBundleRecordV5` (`TZF2`), `ManifestV5` (`208 B`), and single crash-atomic `AnchorV5` (`48 B`, `19` RPMB frames per hot signing commit). V4 and V5 disks are bidirectionally mutually exclusive (`MixedLegacyV4` hard stop).

## Build & Run Commands (Linux / WSL2 Ubuntu with Docker)

All scripts default cache artifacts to `${ARM_TZ_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee}` and default isolated outputs to `/tmp/tz-v5-prod-build` (refusing `out-v4`).

### 1. Build the OP-TEE + QEMU ARMv8 Docker Image
```bash
docker build -t arm-tz-eth-signer-optee:latest optee/
```

### 2. Cross-Compile Production BLS-Only `tz-signer-ta` (+ Optional Harness / HTTP / CLI)
```bash
# Default BLS-only AArch64 reference build (TA + tz-qemu-harness + tz-signer-http + tz-admin-cli, --locked):
OUT_DIR=/tmp/tz-build/out BUILD_DIR=/tmp/tz-build/work TA_FEATURES="" HARNESS_FEATURES="" \
  TA_VERSION=1 SOURCE_DATE_EPOCH=1700000000 BUILD_HARNESS=1 TA_ONLY=0 \
  bash optee/scripts/run_build_in_docker.sh

# Production-signed build (refuses unset TA_SIGN_KEY or OP-TEE default_ta.pem with exit 2):
REQUIRE_PROD_TA_SIGN_KEY=1 TA_SIGN_KEY=/path/to/offline_ta_key.pem TA_VERSION=1 \
  OUT_DIR=/tmp/tz-prod/out BUILD_DIR=/tmp/tz-prod/work \
  bash optee/scripts/run_build_in_docker.sh
```

### 3. Run Isolated Live QEMU ARMv8 OP-TEE Acceptance (Phases `1a..3g` + Bidirectional F4)
```bash
CONTAINER_NAME=arm-tz-accept WORK_ROOT=/tmp/tz-accept \
  bash optee/scripts/verify_v5_p0_qemu.sh \
  --isolated-rpmb /tmp/tz-accept/rpmb/rpmb_state.bin --allow-reset-isolated
```

Proves end-to-end inside real QEMU ARMv8 + OP-TEE `4.11.0` (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `RPMB_EMU=1`):
1. **Phase `1a` & `2a`**: Production default (`TA_FEATURES=""`) and locked experimental (`TA_FEATURES="experimental-suites"`) TAs fail closed on all 15 `CMD_*_V25` commands, reject removed legacy V4 PQ commands (`0x0005`/`0x0006`/`0x0008` -> `InvalidFrame`, `GenerateKey(0x0201)` -> `InvalidScheme`), and execute BLS signing cleanly.
2. **Phase `3a`, `1b`, `2b`**: Bidirectional F4 mutual exclusion between V4 BLS and V5 Clean-Slate RPMB disks.
3. **Phase `3b..3e`**: Stepwise `BootSeal S1..S5`, `TZ-SIGNER-ADMIN-V6` 3-board disjoint hybrid PQ admin ledgers, `ERC-8517`, `EIP-8483`, Builder isolation, live 3-strike DPA lockout & reset, `b=32` streaming ceremony resume across cold reboot, Board C 3-shot hardware replay rejection, and Board A -> Board B target-bound tombstone & emergency skip-ahead handover surviving cold reboot.
4. **Phase `3f` & `3g`**: Unified multi-slot freeze + F3 `0`-write `CMD_GET_FROZEN_BUNDLE_V25` re-export (`delta == 0`, verified by `verify_eip8559_ext.py` + `leafcheck 0.6.0`), 12/29 `EIP-8483` + `LIP-46`, `leanVRF` reveal/replay, and Izar 6 consensus duties.

### 4. Start / Cold-Reboot / Exec-Guest / Stop QEMU Signer
```bash
# Start guest (use isolated RPMB path; never pass RESET_RPMB=1 against production state):
WAIT_MODE=ssh bash optee/scripts/run_qemu_signer.sh start

# Execute local /dev/tee0 command inside live QEMU ARMv8 guest:
bash optee/scripts/run_qemu_signer.sh exec-guest /mnt/host/bin/tz-admin-cli status --tee

# Cold-reboot QEMU (destroys container -> wipes guest RAM + REE FS while preserving host RPMB):
bash optee/scripts/run_qemu_signer.sh reboot

# Stop container:
bash optee/scripts/run_qemu_signer.sh stop
```
