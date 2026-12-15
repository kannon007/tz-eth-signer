# OP-TEE TrustZone + QEMU ARMv8 + Persistent Virtual RPMB Environment (V4 PQ Architecture)

Reproducible QEMU ARMv8 (`vexpress-qemu_armv8a`, GICv3, expanded 47 MiB TZDRAM) + OP-TEE OS 4.11.0 + Normal World Buildroot Linux + persistent host-backed virtual RPMB stack for **Lido LEGO RFP #12209 + Amendment 1 (`tz-eth-signer` V4: Dual BLS12-381 + `leanXMSS` + Merkle-RANDAO VRF)**.

## Security Architecture & Build Flags

`optee/Dockerfile` builds OP-TEE OS 4.11.0 from source atop the pinned Apache Teaclave TrustZone emulator base image (`teaclave/teaclave-trustzone-emulator-nostd-expand-memory@sha256:0844f76695ad92bec47940556b29a4b15483742d08b7630ff4b680a0099e1f70`, containing `rustc 1.99.0-nightly` with `edition = "2024"`, `cfg_select!`, and `aarch64-unknown-linux-gnu` NEON support):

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

> **WARNING**: `CFG_RPMB_WRITE_KEY=y` and `CFG_RPMB_TESTKEY=y` are **strictly QEMU dev/sim flags**. Production silicon (`STM32MP257F-DK` [512 KiB RPMB] or `i.MX 8M Plus` SBC [`4 MiB` RPMB]) MUST compile with `CFG_RPMB_WRITE_KEY=n CFG_RPMB_TESTKEY=n` bound to fused Secure Boot (closed before RPMB key programming), SoC HUK, offline/HSM `TA_SIGN_KEY`, and factory-provisioned eMMC RPMB (`RPMB_EMU=0`).

## Persistent Virtual RPMB Isolation (`rpmb_persistent_emu.patch`)

`optee/patches/rpmb_persistent_emu.patch` upgrades `tee-supplicant/src/rpmb.c` to:
1. Allocate a 1 MiB virtual RPMB partition (`EMU_RPMB_SIZE_MULT=8`) backed by a dedicated host-mapped virtio-9p volume (`mount_tag=rpmb_hw` -> `/mnt/rpmb_hw/rpmb_state.bin`), isolated from guest Linux REE FS (`/var/lib/tee`, `/data/tee`, initramfs).
2. Enforce strict JEDEC eMMC RPMB semantics (HMAC-SHA256 verification, strict `write_counter` equality, overflow-safe transfer bounds, durable `pwrite` + `fdatasync` persistence with rollback on failure).
3. Fail closed at guest boot: `S29rpmb_mount` and `S30optee` refuse volatile initramfs fallback if `/mnt/rpmb_hw` is unmounted.

### V4 3-Slot Crash-Atomic A/B Ping-Pong RPMB Split (`tz-signer-ta`)

Inside `TEE_STORAGE_PRIVATE_RPMB` (`ObjectStorageConstants::PrivateRpmb` exclusively — zero REE fallback), `tz-signer-ta` persists 3 logical slots across 6 A/B ping-pong RPMB objects (`*_a` / `*_b`), wrapping every write in an authenticated envelope (`[MAGIC("TZAB") | gen: u64 LE | payload_len: u32 LE | payload | SHA-256(header || payload)]`, `48 B` overhead) with bounded 16 KiB chunked I/O and `MAX_RPMB_OBJECT_BYTES = 1.5 MiB`. Every `commit_slot` writes `gen + 1` exclusively to the **inactive** side, propagates `truncate()` errors strictly, and flips the active side only after write + truncate succeed — leaving the previous generation 100% intact across any mid-write or pre-truncate power cut:

- `tz_signer_vault_v4_{a,b}` (cold, self-delimiting + SHA-256): immutable `(genesis_validators_root, chain_id, NetworkClass)`, M-of-N Hybrid Ed25519+`leanXMSS` admin policy, `import_x25519_sk`, `pq_psk`, `EpochLease`, 4 disjoint `LeafRegionBounds`, 2-slot sealed VRF roots, and validator secrets (`bls_sk`, `xmss_seed`, `vrf_seed`). Written ONLY on `CMD_INIT` / `CMD_ADMIN` / `CMD_FINALIZE_TREE(Top | Vrf)` — **0 vault writes during `CMD_SIGN_BATCH`**.
- `tz_signer_sdir_v4_{a,b}` (append-only): dual-key public directory (`ValidatorSlotId` -> BLS / `leanXMSS` / VRF).
- `tz_signer_swm_v4_{a,b}` (hot): fixed **`84 B` per validator slot** (24 B BLS/PQ FFG watermarks + 4 disjoint `leanXMSS` `LeafRegion` states + 16 B VRF window + flags & 3-strike DPA lockout counter) — **the ONLY object written during `CMD_SIGN_BATCH`**. Exact encoded size for 48 validators: `4,105 B` inner (`HotLedger`) + `48 B` A/B envelope = `4,153 B` (measured in live QEMU ARMv8 OP-TEE 4.11.0: **`18` RPMB frames/commit** for both the 48-val BLS Group Commit and the 4-val `leanXMSS` Group Commit across 48 Dual `swm_v4` slots).

Secure World monotonic timing uses `TEE_GetSystemTime` (`tee_time_arm_cntpct.o` reading hardware `CNTPCT_EL0`, protection level 1000, isolated from Linux REE wall-clock tampering) to enforce the intra-boot slot-advancement burst guard.

## Build & Run Commands (Linux / WSL2 Ubuntu with Docker)

All scripts default build/cache artifacts to `${ARM_TZ_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee}` (native `ext4`, never polluting the repository tree).

### 1. Build the OP-TEE + QEMU ARMv8 Docker Image

```bash
docker build -t arm-tz-eth-signer-optee:latest optee/
```

### 2. Cross-Compile V4 `tz-signer-ta` (+ Optional Harness / `tz-signer-http` / `tz-admin-cli`)

```bash
# Full V4 AArch64 build (TA + tz-signer-http + tz-admin-cli, --locked):
bash optee/scripts/run_build_in_docker.sh

# Stage-3 TA-only + direct /dev/tee0 QEMU verifier harness:
TA_ONLY=1 BUILD_HARNESS=1 bash optee/scripts/run_build_in_docker.sh

# Custom offline/HSM TA signing key & anti-rollback version:
TA_SIGN_KEY=/path/to/offline_ta_key.pem TA_VERSION=1 bash optee/scripts/run_build_in_docker.sh
```

Notes:
- `build_ta_and_http.sh` sets `BLST_TEST_NO_STD=1` (keeps `blst 0.3.17` strictly `#![no_std]` with `45 KiB` stack cap on `aarch64-unknown-linux-gnu`), `--remap-path-prefix`, and `SOURCE_DATE_EPOCH=1700000000` for deterministic stripped TA ELF builds.
- Secure World `tz-signer-ta` (`621 KiB` signed `.ta` / `635,128 B` stripped deterministic ELF, `sha256: 57ccb4c0c200e928ea5bdbbab2f49553c5885959c1a4d67bc58517de27403040`, `TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION | TA_FLAG_INSTANCE_KEEP_ALIVE`, `256 KiB` stack, `12 MiB` heap) links pure `#![no_std]` `keccak` + `blst` (zero `std`/`tokio`/`axum`/`serde_json`).
- Normal World AArch64 binaries (`tz-signer-http`, `tz-admin-cli`, `tz-qemu-harness`) link upstream `leanEthereum/leanVM` `keccak256` (2-lane baseline ARMv8.0 NEON SIMD) + `lean_xmss`.

### 3. Run Live QEMU ARMv8 OP-TEE Verification (BLS + `leanXMSS` + VRF + Cold Reboot)

```bash
# Stage-3 direct /dev/tee0 verification (48-val Group Commit 18 RPMB frames + sticky 3-strike DPA + cold reboot):
python3 -B optee/scripts/v4_qemu_verify.py

# Full-stack mTLS HTTP + /dev/tee0 tz-admin-cli + cold-reboot HTTP 412 rollback (BLS + leanXMSS + PQ FFG + VRF):
python3 -B optee/scripts/v4_mtls_qemu_smoke.py
```

Proves end-to-end inside real QEMU ARMv8 + OP-TEE 4.11.0 (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`):
1. `CMD_INIT` (2-of-3 Mainnet + local `/dev/tee0` `pq_psk`), 48 Dual validators, 64-chunk `CMD_EXPORT_PUBLIC_LEAVES`, and `CMD_FINALIZE_TREE(Top | Bottom | Vrf)`.
2. EIP-8483 PoP (General leaf 0) & mixed BLS+`leanXMSS`+VRF Group Commit verified by real upstream `lean_xmss::verify()` + `blst` + `vrf::verify_vrf_branch()`.
3. Both a 48-validator BLS Group Commit (`group48_bls_on_dual_swm_v4`, 1 BlockV2 + 47 attestations, `18` RPMB frames, `3.57 s` TCG) AND a real 4-validator `leanXMSS` Group Commit (`group4_xmss_on_dual_swm_v4`, `18` RPMB frames, `343.0 ms` TA TCG, 4/4 upstream verified) across 48 Dual `swm_v4` slots (`0` vault writes).
4. `TA_FLAG_INSTANCE_KEEP_ALIVE` intra-boot burst-guard persistence across separate `/dev/tee0` sessions, sticky 3-strike anti-DPA `bottom_path` lockout surviving cold reboot & unlocking via 2-of-3 `ResetDpaLockout`, A/B `vault_v4` shrinking-object `truncate()` durability, `CursorMismatch` 0-strike check, and M11 undersized `p1_out` (`512 B`) `ShortBuffer` pre-check with 0 leaf burn.
5. Full QEMU container destruction (wiping guest RAM + `/var/lib/tee` & `/data/tee`) preserving ONLY isolated host `rpmb_state.bin`: post-reboot BLS double-vote & surround-vote, PQ Gasper FFG surround-vote, `leanXMSS` leaf reuse, and VRF re-reveal are ALL rejected, while advancing `leanXMSS` + VRF succeed and monotonically increment RPMB `write_counter`.

### 4. Start / Cold-Reboot / Exec-Guest / Stop QEMU Signer

```bash
# TA-only guest bring-up (SSH + /dev/tee0, no HTTP daemon required):
RESET_RPMB=1 WAIT_MODE=ssh bash optee/scripts/run_qemu_signer.sh start

# Full-stack mTLS Normal World daemon + /dev/tee0 TA:
RESET_RPMB=1 HTTP_PORT=9000 ENABLE_ADMIN_HTTP=0 TLS_DIR=/path/to/pki bash optee/scripts/run_qemu_signer.sh start

# Execute local /dev/tee0 command inside live QEMU ARMv8 guest:
bash optee/scripts/run_qemu_signer.sh exec-guest /mnt/host/bin/tz-admin-cli status --tee

# Cold-reboot QEMU (destroys container -> wipes guest RAM + REE FS while preserving host RPMB):
bash optee/scripts/run_qemu_signer.sh reboot

# Stop container:
bash optee/scripts/run_qemu_signer.sh stop
```
