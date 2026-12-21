# V5 Clean-Slate Post-Remediation Build, Host Gate & Live QEMU OP-TEE Validation Report

- **Repository**: `arm-tz-eth-signer-v5` (branch `feat/v5-clean-slate`, baseline `4d4047d`, Commits 1–7 `79f0fc5..b8f37c3`, Commit 8 CI/audit/docs)
- **Validation Date**: `2026-12-21`
- **Upstream Pin**: `leanEthereum/leanVM` tag `bindings-v0.26.0` (`5693a0f899bf77f02e59c567e88c8ac22302555a`) / `ethereum/lean-xmss` (`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`, PR `#68` `pruning-160`)
- **Host Toolchain**: `rustc 1.96.0` on Windows PowerShell `5.1` (`RUSTFLAGS="-D warnings"`)
- **WSL / Docker Environment**: WSL Ubuntu + Docker image `arm-tz-eth-signer-optee:latest` (OP-TEE `4.11.0`, `CFG_RPMB_FS=y`, `CFG_REE_FS=n`)
- **Isolation Guarantee**: All QEMU acceptance runs (`CONTAINER_NAME=arm-tz-v5-accept`, `WORK_ROOT=/tmp/tz-v5-accept`) and 4-artifact Docker builds (`/tmp/tz-v5-prod-build`) used isolated scratch directories cleaned up after checksum capture. Production container `arm-tz-signer-qemu`, `$HOME/.cache/arm-tz-optee/out-v4`, and `$HOME/.cache/arm-tz-optee/rpmb_hw_v4/rpmb_state.bin` (`1,048,628` B, SHA-256 `9ebab3fa5630f6c4d8d44a141027594f7929701eeba42002a619176a5231105d`) were verified 100% unchanged BEFORE vs AFTER.

---

## 1. Verified Commit Stack (`4d4047d..b8f37c3` + Commit 8)

| # | Commit | Summary |
|---|---|---|
| 1 | `79f0fc5` | `chore(v5): sync lean_xmss_v25 & keccak256_v25 to leanVM bindings-v0.26.0 and relocate test vectors` |
| 2 | `c339820` | `feat(v5): add tz-v5 multi-slot boot-seal/journal core and panic-free v25 wire protocol` |
| 3 | `a295b19` | `feat(core): integrate tz-v5 48-slot engine, ERC-8517, EIP-8483/8559, and close remaining security gaps` |
| 4 | `d6f508a` | `feat(ta): add V5 multi-object RPMB storage, F4 mutual exclusion, S-EL0 telemetry, and remove offline-v5` |
| 5 | `e96c479` | `feat(http): enforce P2-3 dual-tier admin mTLS and add v25 2^32 witness cache & JSON signing routes` |
| 6 | `8c21bcb` | `feat(cli): enable hybrid PQ v25 admin signing, live v25_admin_nonce, and full v25/EIP-8559 subcommands` |
| 7 | `b8f37c3` | `test(optee): gate qemu-harness keccak256_v25 and expand isolated 3-phase ARMv8 OP-TEE V5 acceptance` |
| 8 | `HEAD` | `ci(v5): add GitHub Actions workflow, expand audit/gate scripts, and align all V5 docs & validation reports` |

---

## 2. Executive Summary Matrix

| # | Validation Suite | Environment | Command | Exit | Verdict | Key Results |
|---|---|---|---|---:|---|---|
| 1 | **Expanded V5 Audit Script** | Windows PS 5.1 (`RUSTFLAGS=-D warnings`) | `powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_audit.ps1` | `0` | **PASS** | Verifies all 8 `cargo tree` isolation profiles (`core`, `wire`, `http`, `cli`, `ta-default`, `ta-exp`, `ta-dev`, `qemu-default`), `production_pq_enabled() == false`, `TA_FEATURES="${TA_FEATURES:-}"`, `0` banned/prototype/panic/fallback hits, and `5/5` `test-vectors/MANIFEST.json` SHA-256 checksums (writes scratch logs only to `$env:TEMP`). |
| 2 | **Expanded V5 Host Gate** | Windows PS 5.1 (`RUSTFLAGS=-D warnings`) | `powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_gate.ps1` | `0` | **PASS** | `0` warnings; all non-vendored `.rs` files `<= 450` lines (max `448` lines); `0` `allow(dead_code)` in `src/`; `0` `#[ignore]`; `0` personal paths; `#![no_std]` checks + full tests across all 3 feature profiles (`default`, `experimental-suites`, `experimental-suites,v25-dev-unlocked`). |
| 3 | **Supervisor Shell Suite** | WSL Ubuntu (`fake-docker` shim) | `bash ./optee/scripts/test_run_v25_ceremony_supervisor.sh` | `0` | **PASS** | `11 / 11` supervisor tests passed. |
| 4 | **Live 3-Phase Isolated QEMU ARMv8 OP-TEE V5 Acceptance** | WSL Ubuntu + Docker + QEMU ARMv8 OP-TEE `4.11.0` (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`) | `CONTAINER_NAME=arm-tz-v5-accept WORK_ROOT=/tmp/tz-v5-accept bash ./optee/scripts/verify_v5_p0_qemu.sh --isolated-rpmb /tmp/tz-v5-accept/isolated-rpmb/rpmb_state.bin --allow-reset-isolated` | `0` | **PASS** | All phases (`1a`, `2a`, `3a`, `3b`, `3c`, `3d`, `1b`, `2b`) passed end-to-end (`11m1s`), zero TA/core backdoors, two cold reboots verified (`write_counter=56 -> 484 -> 571`). |
| 5 | **Isolated 4-Artifact Default Production Cross-Build** | WSL Ubuntu + Docker (`TA_FEATURES=""`) | `build_ta_and_http.sh` (`TA_FEATURES=""`, `BUILD_HARNESS=1`, `TA_ONLY=0`) | `0` | **PASS** | All 4 AArch64 release artifacts compiled cleanly (`0` warnings); default TA excludes V5/v25 PQ completely. |
| 6 | **Security & Secret Audit** | Windows PS 5.1 | `secret_audit.py` + `git diff --check 4d4047d..HEAD` | `0` (`diff`) / `1` (`audit`, 7 benign V4 regex FPs) | **PASS (0 real secrets)** | `git diff --check 4d4047d..HEAD` exit `0`; `secret_audit.py` reports `0` hits in all Commits 1–8 files and `0` personal paths/real secrets repo-wide (7 pre-existing V4 `68eb497` regex false positives on ERC-2335 keystore field declarations in `tz-admin-cli` and official `test-vectors/eip2335/erc-2335.md`). |

---

## 3. Live Measured AArch64 OP-TEE S-EL0 Telemetry (Phase 3c)

Measured on live QEMU ARMv8 OP-TEE `4.11.0` (`12 MiB` S-EL0 TA heap, `256 KiB` S-EL0 TA stack) using `crates/tz-signer-ta/src/metrics_v5.rs` (`v25-dev-unlocked` `--wrap=memalign`/`--wrap=free` + AArch64 `sp` high-water sampling) and `crates/tz-signer-ta/src/rpmb_v5.rs` (exact 256-byte RPMB frame counter):

| Metric | Measured Value | Budget / Reference | Utilization |
|---|---:|---|---:|
| `resident_heap_bytes` | **`10,224` B** (`9.98 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.09%` |
| `peak_heap_bytes` | **`100,209` B** (`97.86 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.80%` |
| `peak_stack_bytes` | **`44,192` B** (`43.16 KiB`) | `256 KiB` S-EL0 TA stack | `16.9%` |
| `last_batch_rpmb_write_delta` (PQ `CMD_SIGN_V25`) | **`19` frames** | `SWM_v5` (`4,105 B` = `17`) + `ManifestV5` (`208 B` = `1`) + `AnchorV5` (`48 B` = `1`) | Exact |
| `last_batch_rpmb_write_delta` (BLS `CMD_SIGN_BATCH`) | **`19` frames** | `SWM_v5` (`4,105 B` = `17`) + `ManifestV5` (`208 B` = `1`) + `AnchorV5` (`48 B` = `1`) | Exact |

---

## 4. Live 3-Phase Isolated QEMU ARMv8 OP-TEE Verification (`verify_v5_p0_qemu.sh`, `11m1s`)

### Phase 1a — Default Production TA (`TA_FEATURES=""`)
- **Signed TA**: `582 KiB`, SHA-256 `328d691abc0b2348c4ecfc738542a2b688f65f1b7ebcb8ef26d2b42a965df46b`
- **Result**: All `11 / 11` `CMD_*_V25` (`0x0009..=0x0013`) returned `InvalidFrame`; V4 BLS signing healthy (`write_counter=56`).

### Phase 2a — Experimental Locked TA (`TA_FEATURES="experimental-suites"`, `production_pq_enabled() == false`)
- **Signed TA**: `594 KiB`, SHA-256 `4ce75537c498c440daa8e0aa432f26cbcc7cd717a63bdc3f040379466ba9ed4b`
- **Result**: All `11 / 11` `CMD_*_V25` + `4` legacy PQ entrypoints returned `InvalidScheme`; V4 BLS healthy.

### Phase 3a — Forward F4 Mutual Exclusion (`dev-unlocked` TA vs Phase 1a V4 RPMB)
- **Signed TA**: `666 KiB` (`TA_FEATURES="experimental-suites,v25-dev-unlocked"`), SHA-256 `c3c5b8096412f1a8af7cf7b9c87292e4044a1eb597ca91eb2c23a2f524fde51c`
- **Result**: Against Phase 1a V4 RPMB (`write_counter=56`), V5 triggered F4 hard stop (`MixedLegacyV4`); all init, admin, pubkeys, and sign commands refused with `StorageError`.

### Phase 3b — Clean V5 `B0` Boot 1
- Rejected V4 `CMD_INIT` (`InvalidScheme`).
- Completed stepwise `BootSeal S1..S5` (`P1 -> P2 -> P3SwmPending -> P4BootSealBPending -> P5Sealed`) with 2-of-3 hybrid PQ admin governance (`v25_admin_nonce=13`, `admin_xmss_last_leaves=[13, 13, null]`).
- Verified `b=17..31` -> `CapacityExceeded` and `ERC-8517` path collision -> `PolicyViolation`.
- Exercised 4 concurrent slots:
  - **Slot 0**: pruned Validator `b=6` (`Mode::Orbit`), `80 B` EIP-8483 PoP (`pop_leaf=3`), native BLS + PQ coexistence, and `u32::MAX` leaf rejection.
  - **Slot 1**: pruned Builder `b=4`, `40 B` EIP-8483 PoP, `RotatePolicyV25`, `ResetDpaLockout`, and `DisableValidator` tombstone.
  - **Slot 2**: pruned Validator `b=4` (`Mode::Fixed`), `VoluntaryExit`.
  - **Slot 3**: live `b=32` streaming ceremony subchunks `0..2` + premature `PromoteProductionCeremony` refused.

### Phase 3c — Cold Reboot 1 -> Boot 2 (`write_counter=484`)
- Container destroyed (RAM and REE FS wiped); isolated RPMB preserved (`write_counter=484`).
- Slot 3 `b=32` ceremony resumed cleanly from RPMB (`subchunks 3..=4 -> next_subchunk=5`).
- Slot 1 tombstone and slashing replay protections persisted across reboot.
- Steady-state S-EL0 telemetry captured (`resident_heap=10,224 B`, `peak_heap=100,209 B`, `peak_stack=44,192 B`, `rpmb_delta=19`).
- Verified live `CMD_EIP8559_IMPORT_V25`, non-freezing export, and `--freeze-for-handover` (`AnchorV5.gen==0`, `ANCHOR_FLAG_REVOKED`, receipt `0x545a414e00000000000000008327ebe46b85849617a971799c6d4a4ac054d417b81a1d0e82bc638f8147e9db01000000`), with post-freeze signing immediately refused.

### Phase 3d — Cold Reboot 2 -> Boot 3 Revoked (`write_counter=571`)
- Confirmed permanent revocation across cold reboot: `boot_state="F3"`, `storage_fault="Some(RevokedTombstone)"`, all PQ, BLS, and admin commands permanently refused.

### Phase 1b & 2b — Reverse F4 Refusal Against V5 Operational RPMB (`write_counter=484`)
- Both default production TA (`TA_FEATURES=""`) and experimental-locked TA (`TA_FEATURES="experimental-suites"`) refused session open with `TEE_ERROR_STORAGE_NOT_AVAILABLE` (`0xF0100003`).

### Honest Physical Boundary (`b = 32` Full Ceremony in QEMU TCG)
Completing all `16,777,216` subchunks (`2^32` WOTS+C leaves) inside QEMU TCG takes days, and TA/core intentionally contain **zero dev/test backdoors** (no seed export, no ceremony fast-forward). Live QEMU proves `b = 32` streaming subchunks `0..=4`, cold-reboot persistence/resumption, and premature promotion refusal; the chunk-4095 tail -> `PromoteProductionCeremony` seed zeroing & power-loss idempotency -> 22-node `upper_path` signing -> 3-strike DPA lockout + 4th valid witness `ValidatorLockedDpa` + `ResetDpaLockout` recovery -> signing at leaf `u32::MAX` path is verified zero-mock against identical `SignerEngine` / HTTP / CLI code in `tz-signer-core` (`v25_ceremony_signing`, `v25_p0_security`), `tz-signer-http` (`v25_witness_e2e`), and `tz-admin-cli` (`v25_hybrid_and_dpa`).

---

## 5. Isolated 4-Artifact Default Production Cross-Build (`TA_FEATURES=""`)

Built inside `arm-tz-eth-signer-optee:latest` with `TA_FEATURES=""`, `BUILD_HARNESS=1`, `TA_ONLY=0` (`/tmp/tz-v5-prod-build`, cleaned up after capture):

| Artifact | Size (Bytes) | SHA-256 | Notes |
|---|---:|---|---|
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` | `595,352` | `9bf4d303d3bbda0013f41883ef6a36590919eb27f6f98268b828a923970947f3` | Default BLS-only TA (`ta_features=<none>`, G1 zero V5/v25 deps) |
| `bin/tz-qemu-harness` | `1,250,128` | `b402354bc9b2c015e157c6336ec25fb33901ff52f9ee015f06fa334573d8c4fb` | AArch64 direct `/dev/tee0` verifier |
| `bin/tz-signer-http` | `5,190,032` | `2b63e883b965184ff6367cb11dad07997d98564a758914fa179e2285578b9bf5` | AArch64 Normal World HTTP/mTLS daemon (`--features optee`) |
| `bin/tz-admin-cli` | `3,610,528` | `e094bdf4d56fcf20626b82895f2222442e1246ae35b34295b49704d337ed885c` | AArch64 standalone admin CLI (`--features optee`) |

---

## 6. Production Release Guardrail (G6)

Per [`docs/ARCHITECTURE_V5.md`](../docs/ARCHITECTURE_V5.md) §1 & §7 (G6), `tz_v5::production_pq_enabled()` remains **`false`** and default TA builds ship with `TA_FEATURES=""` (BLS-only) until the target Ethereum consensus network freezes its fork table, EIP-8483 registration contract bytecode, and `leanXMSS` suite/leaf mapping, and physical hardware endurance/audit qualification is completed.
