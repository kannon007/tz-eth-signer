# `tz-eth-signer` (`v0.5.0-rc.4` Release Candidate — V5 Clean-Slate Architecture & Default BLS-Only Configuration)

**Open-source Rust Ethereum validator remote signer isolating `BLS12-381` (V5 default BLS-only production configuration) and feature-gated Post-Quantum `leanXMSS` v0.25 (`bindings-v0.26.0`) secrets inside Arm TrustZone / OP-TEE 4.11+ Secure World (`S-EL0`, `#![no_std]`) backed exclusively by hardware eMMC 5.1 RPMB anti-rollback.**

![v0.5.0-rc.4 Source-Only RC](https://img.shields.io/badge/release-v0.5.0--rc.4%20Source--Only%20RC-orange?style=flat-square)
![Default Build: BLS-Only](https://img.shields.io/badge/default_build-BLS--only%20%28TA__FEATURES%3D%22%22%29-2EA043?style=flat-square)
![PQ Gate Closed](https://img.shields.io/badge/production__pq__enabled-false%20%28G6%20Closed%29-informational?style=flat-square)
![OP-TEE 4.11 RPMB](https://img.shields.io/badge/OP--TEE%204.11-PrivateRpmb%20Multi--Object-00A3FF?style=flat-square)
![Rust 1.96+](https://img.shields.io/badge/Rust-1.96%2B%20%7C%20%3C%3D450%20LOC%2Ffile-DEA584?style=flat-square)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue?style=flat-square)

> **V5 Core Docs**: [`docs/ARCHITECTURE_V5.md`](docs/ARCHITECTURE_V5.md) | [`docs/V5_P0_REMEDIATION_SPEC.md`](docs/V5_P0_REMEDIATION_SPEC.md) | [`docs/V5_AUDIT_REPORT.md`](docs/V5_AUDIT_REPORT.md) | [`docs/V5_V25_MIGRATION.md`](docs/V5_V25_MIGRATION.md) | [`formal/README.md`](formal/README.md) | [`audit/v5_gap_report.md`](audit/v5_gap_report.md) | [`audit/v5_validation_report.md`](audit/v5_validation_report.md)
>
> **Operations & Legacy Reference Docs**: [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md) | [`optee/README.md`](optee/README.md) | [`docs/ARCHITECTURE_V4.md`](docs/ARCHITECTURE_V4.md)

---

## 1. Release-Candidate Positioning & Production Safety Gate

The `v0.5.0-rc.4` release line follows a **source-only Pre-Release policy** (`assets = []`; no pre-signed `.ta` or binary attachments are distributed) delivering the audited **V5 Clean-Slate (`v0.5.0-rc.4`)** codebase under strict compile-time isolation (**G1**):

- **V5 default BLS-only production configuration (`TA_FEATURES=""`, `HARNESS_FEATURES=""`)**: Compiles the AArch64 OP-TEE TA (`ta_version=1`), `tz-qemu-harness`, `tz-signer-http`, and `tz-admin-cli` with **zero dependency reachability, zero compilation, and zero build-log / `strings` / `readelf -aW` hits** for the V5 experimental symbol/string pattern `tz-v5|tz_v5|lean_xmss_v25|keccak256_v25|DeviceAttest|device_attest|TZ-EIP8559-TARGET-V5`. All 11 `CMD_*_V25` (`0x0009..=0x0013`) entrypoints return `InvalidFrame`.
- **Experimental feature profile (`--features experimental-suites`) remains fail-closed (`G6`)**: `tz_v5::production_pq_enabled()` is hardcoded to **`false`**, so all 11 `CMD_*_V25` and 4 legacy PQ entrypoints return `InvalidScheme`.
- **Isolated development verification (`--features experimental-suites,v25-dev-unlocked`)**: Strictly opt-in for isolated QEMU / host verification of the V5 Clean-Slate PQ engine.

---

## 2. V5 Clean-Slate Architecture

- **Compile-Time Engine Isolation & Bidirectional F4 Mutual Exclusion**: `EngineStore` separates the default BLS storage layout and `V5CleanSlate`. Legacy and V5 RPMB objects are bidirectionally mutually exclusive (`MixedLegacyV4` / `TEE_ERROR_STORAGE_NOT_AVAILABLE` hard stop; no in-place upgrade).
- **48-Slot Atomic Multi-Object RPMB State (`V5_DATA_VERSION = 6`)**:
  - `BootSeal` (`88 B`, stepwise M-of-N self-signed `S1..S5` over `TZ-INIT-ID-V5`), `ManifestV5` (`208 B`), `AnchorV5` (`48 B`, single atomic commit root), `SwmTableV5` (`4,105 B` = `73 B` header + `48 x 84 B` `TZSW\x05B` hot slot table), and `VaultV5` (`V5_DATA_VERSION = 6`, fail-closed rejection of `v0.5.0-rc.1` `v5` disks; stores per-board `DeviceAttestKey` Ed25519 identity generated in `S2`, `import_x25519_sk`, and optional `import_pq_psk`).
  - Deterministic startup disk classifier (`B0 / P1..P5 / T1..T5 / F1..F4`) with zero rollback to stale generations.
  - Every signing commit writes `SWM_v5` (`17` frames) + `ManifestV5` (`1` frame) + `AnchorV5` (`1` frame) = **`19` 256-byte RPMB frames** atomically **before** WOTS+C chain computation.
- **Standards Alignment (`ERC-8517`, `EIP-8483`, `EIP-8559` Draft v6 & Device-Attested Handover)**:
  - **`ERC-8517`**: Hardened HKDF-SHA256 derivation `m/5326'/3600'/chain_id'/role'/account'` with directory collision rejection.
  - **`EIP-8483`**: Domain/chain/GVR/slot/BLS-bound PoP (`80 B` Validator / `40 B` Builder `pq_data`), write-ahead burn of arbitrary unused `pop_leaf`, and atomic `v25_admin_nonce` + `admin_xmss_last_leaves` + DPA strike commit on invalid `upper_path`.
  - **`EIP-8559` Draft v6 & Target-Board-Bound Device-Attested Handover**: Canonical EIP-8559 Draft v6 JSON `{metadata, data[]}` (`interchange_format_version: "6"`, `attest_schema_version = 2` with strict rejection of `v1`/non-`v2`, zero `closed_intervals` key, explicit rejection of legacy `rc.1` flat layout; Hoodi vectors in [`test-vectors/eip8559/README.md`](test-vectors/eip8559/README.md) verified by standalone Python 3 verifier and cross-verified with `leafcheck.py`). `--freeze-for-handover --target-device-pk <pk_B>` (with optional `--target-status-file <path>` pre-SMC guard validating a regular non-symlink `<= 256 KiB` target `v25-status` JSON with `boot_state == "P5Sealed"`, required `storage_fault == null`, optional `init_id` [omitted or `null` allowed; if non-`null`, valid non-all-zero 32-byte hex], canonical `device_attest_pk`, and dual-channel match with `0` SMC calls / `0` admin XMSS leaves on local preflight failure, plus self-binding refusal after `1` read-only `CMD_STATUS_V25` query with `0` export SMC / `0` admin XMSS leaves / `0` RPMB writes) derives `transfer_id = SHA-256(b"TZ-EIP8559-TARGET-V5" || target_device_pk(32) || target_nonce(32))` authoritatively inside Secure World (rejecting zero nonce, non-canonical/small-order Ed25519 keys, and self-binding `target_device_pk == source_device_pk` with `0` RPMB writes), atomically persists permanent `gen == 0` `ANCHOR_FLAG_REVOKED` `AnchorV5` and locks the source board to `F3(RevokedTombstone)` **before** issuing a 64-byte `DeviceAttest` Ed25519 `handover_attestation_sig` over `TZ-EIP8559-HANDOVER-V5` (`32 B` SHA-256 digest (`TZ-EIP8559-HANDOVER-V5`, `attest_schema_version = 2`) + `64 B` Ed25519 signature + `48 B` `AnchorV5` tombstone). Encrypted validator import (`ImportValidatorV25`) unconditionally starts `HandoverLocked` (refusing all 5 signing/export entrypoints with `TaError::ValidatorHandoverLocked` / HTTP `403`) until either a target-board-bound tombstone unlock (`CMD_EIP8559_IMPORT_V25` verifying `compute_target_bound_transfer_id(local_device_pk, target_nonce) == transfer_id` against the replacement board's own hardware S-EL0 `local_device_pk`, cryptographically blocking third-board replay -> `UnlockedByTombstone`) or an independent M-of-N dead-board recovery (`EmergencySkipAheadRecoverV25` / `v25-emergency-recover --confirm-dead-board-no-tombstone` -> `UnlockedByEmergencySkip`); neither path ever auto-unlocks tombstoned or DPA-locked slots.
- **TLA+ / TLC Formal Verification (`formal/check.sh`, 5/5 CI)**: SHA-256-pinned `tla2tools.jar v1.7.4` exhaustively checks 2 positive state-machine models (`V5SingleBoard`: `81` distinct states; `V5Handover`: `402` distinct states) and 4 planted-fault negative controls (`Fault1_SignBeforeAnchor`, `Fault2_ReadbackFailStillSigns`, `Fault3_SkipTargetOrV1Downgrade`, `Fault4_UnlockLockedWithoutTombstone`, each verified `exit 12`) in the dedicated `linux-formal-tlc` CI job alongside all 4 Windows/Linux build, audit, hygiene, and test jobs (`5/5` CI).
- **`b = 32` Streaming Ceremony & `.tzw5` Host Witness Cache**:
  - Constant-size `O(log N)` streaming Merkle frontiers (`<= 580 B`, `<= 3` RPMB data frames per commit; `< 2.6M` frames across `2^32` leaves at `batch=64`, `< 0.06%` of `u32::MAX`) with auto-finalization and power-loss idempotent `PromoteProductionCeremony` seed wipe.
  - Authenticated `544 B` `.tzw5` witness cache in `tz-signer-http` verifies SHA-256 + upward Merkle paths locally before every SMC call and auto-evicts on corruption (`0` SMC / `0` DPA strikes).
- **Normal World Hardening & Zero Plaintext Secret CLI**:
  - **P2-3 Dual-Tier Admin mTLS**: Strict `--bind` vs `--admin-bind` listener separation (`/api/v1/tz/*` returns `404` on `--bind`; `--admin-bind` requires distinct-CA mTLS and refuses plaintext even on loopback or `--allow-insecure-remote-http`).
  - **Zero Plaintext Secret CLI Flags & Panic-Free Error Diagnostics**: `tz-admin-cli` rejects plaintext secret arguments and accepts only `Zeroizing` mode-`0600` `--*-file` / `--*-stdin` inputs, with OS-locked (`.xmss-journal.lock`) crash-atomic `.xmss-journal.json`, live `CMD_STATUS_V25` `v25_admin_nonce` / `admin_xmss_last_leaves` (`0` `unwrap_or(1)` fallbacks), fail-closed RFC 3986 3-channel URL credential/query/matrix/fragment redaction (`sanitize_url_arg` + whitespace-token `redact_urls_in_text` stripping `userinfo@`, `?query`, `;matrix`, `#fragment` without `;`/`,` stop chars and falling back to the single canonical mathematically idempotent `<redacted-url>` placeholder on malformed, apostrophe-bearing `'`, schemeless, or digit-leading-scheme `1http://`/`99://` URLs with zero duplicate redaction across `stderr`, `stdout` fallback, and `TZ_ADMIN_CLI_DIAG_LOG`), checked `skip-ahead-recover` `stderr` warning (`write_stderr_line_checked`) aborting before `CMD_ADMIN` on broken `stderr`, and panic-free broken-`stderr` fallback emitting a fixed low-sensitivity structured diagnostic line (`tz-admin-cli diag: error_code=... category=... detail=...`, where **`256` UTF-8 bytes** caps the sanitized `detail` body only, excluding prefix and field labels) to `stdout` / `TZ_ADMIN_CLI_DIAG_LOG` (**`0600` owner-only private files are ALLOWED**, while group/other-accessible modes such as **`0644`** (`(mode & 0o077) != 0`) and **symlinks** are rejected with `0` bytes appended: Unix `#[cfg(unix)]` enforces `O_NOFOLLOW`, regular file `is_file()`, and `(mode & 0o077) == 0`; Linux `#[cfg(target_os = "linux")]` additionally verifies file owner UID matches `/proc/self` UID; non-Unix Windows rejects symlinks and non-regular files via `!is_symlink() && is_file()`). Deterministic exit code **`3`** applies specifically during **command execution (`run()`/`execute()` returning `Err`) when `stderr` `write_all`/`flush` fails**; `clap` CLI argument parse errors always emit dedicated `error_code=cli_usage_error category=cli_usage` (never misclassified as `handover_freeze_persist_failed`/`recovery_required`) and return standard exit code **`2`** without panicking.

---

## 3. Pinned Upstream `leanXMSS` Cryptography

- **Upstream Pin**: `crates/lean_xmss_v25` and `crates/keccak256_v25` are pinned to [`leanEthereum/leanVM`](https://github.com/leanEthereum/leanVM) tag **`bindings-v0.26.0`** (`5693a0f899bf77f02e59c567e88c8ac22302555a`) / [`ethereum/lean-xmss`](https://github.com/ethereum/lean-xmss) (`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`, PR `#68` `pruning-160`).
- **Vector Integrity**: All 5 upstream vectors (`spec.hex`, `known_answer.hex`, `known_answer_rejects.hex`, `reference.hex`, `v25_pruned_registration.txt`) live under `test-vectors/lean_xmss/` with pure LF endings enforced by `.gitattributes` and byte-length + SHA-256 integrity verified in [`test-vectors/MANIFEST.json`](test-vectors/MANIFEST.json).

---

## 4. Live QEMU ARMv8 OP-TEE Verification, S-EL0 Telemetry & Security Boundaries

### Isolated QEMU ARMv8 OP-TEE `4.11.0` Acceptance (Phase 1a..3e + Board B Pre-Init + Board C 3-Shot Replay + Bidirectional F4, `CFG_RPMB_FS=y`, `CFG_REE_FS=n`, File-Backed Emulated RPMB `RPMB_EMU=1`)
Executed end-to-end on QEMU ARMv8 running real OP-TEE OS `4.11.0` S-EL0 TA calls (`/dev/tee0`) over **file-backed emulated RPMB (`RPMB_EMU=1`, see `optee/Dockerfile:71, 106`)** — explicitly distinct from physical silicon / physical hardware eMMC RPMB (`optee/scripts/verify_v5_p0_qemu.sh`, `550s` / `9m10s`, `exit 0`, zero TA/core backdoors; physical silicon eMMC RPMB remains out-of-scope for host/QEMU CI):
- **Phase 1a & 2a**: Default BLS-only TA (`TA_FEATURES=""`, `627,536 B` ELF) rejects all 11 `CMD_*_V25` (`InvalidFrame`); experimental-locked TA (`experimental-suites`) rejects all 11 `CMD_*_V25` + 4 legacy PQ entrypoints (`InvalidScheme`); default BLS-only signing healthy (independent Phase 3a legacy V4 RPMB disk `write_counter = 56`).
- **Phase 3a, 1b & 2b**: Bidirectional F4 mutual exclusion verified both ways (`MixedLegacyV4` and `TEE_ERROR_STORAGE_NOT_AVAILABLE` / `0xF0100003`; Phase 3a legacy V4 disk `write_counter = 56 -> 57` on F4 probe; fatal phase ledger assertion `v5-f4-refuse-v4-disk`: `4/4`).
- **Phase 3b-pre (`v5-board-b-preinit`)**: Pre-initializes replacement Board B on its own isolated empty RPMB disk (`write_counter = 0 -> 84`, disjoint Board B admin set, ledger `2/2`) and records hardware `device_attest_pk_b` (`0x7729149e...3159`) prior to freezing Board A.
- **Phase 3b, 3c & 3d (Board A)**: Clean `B0` stepwise `BootSeal S1..S5` on independent Board A V5 RPMB disk, 2-of-3 hybrid PQ governance with unique per-message admin XMSS leaves (`v25_admin_nonce=13`, `admin_xmss_last_leaves=[17, 18, null]`; fatal phase ledger assertions `v5-boot1`: `39/39`, `v5-boot2`: `71/71`, `v5-boot3-revoked`: `73/73`), 4 concurrent slots (`Mode::Orbit`, Builder duty isolation rejecting `BlockProposal`/`Attestation` + `VoluntaryExit` + `RotatePolicyV25`, `Mode::Fixed`, `b = 32` streaming subchunks `0..=4`), **live 3-strike DPA lockout (`ValidatorLockedDpa`) -> M-of-N `ResetDpaLockout` -> verified XMSS signing**, two cold reboots (REE wiped, RPMB preserved; Board A V5 disk `write_counter = 0 -> 517 -> 738 -> 739`), `CMD_EIP8559_IMPORT_V25`, active-slot non-frozen export refusal, target-binding export negative checks (`0` RPMB writes), multi-active-slot freeze refusal, and sole-active-slot Board A `--freeze-for-handover --target-device-pk <pk_B>` permanent `F3(RevokedTombstone)` with 64-byte `DeviceAttest` Ed25519 proof (`device_attest_pk_a` `0x89212074...63a9`, `transfer_id` `0xeccfef96...2b81`).
- **Phase 3d-c (`v5-board-c-replay` Third-Board Hardware Replay Rejection & Schema v2-Only Verification)**: Fourth isolated empty RPMB disk (`write_counter = 0 -> 145`) with disjoint Board C admin key set (`device_attest_pk_c` `0xebc54f85...9e8e`, ledger `83/83`) verifies Board A's real S-EL0 `handover_attestation_sig` passes on `v2` (`[2, 6, 1]`) and fails on `v1` (`[1, 6, 1]`) (`"schema_v2_attestation_verified_and_v1_rejected": true`), then holding the same validator seed and `expected_source_device_pk = pk_A` executes a 3-shot hardware replay against the real OP-TEE TA: Shot A (untouched Board B bundle -> `PolicyViolation`), Shot B (forged `transfer_id(pk_C, nonce)` + original `receipt` -> `PolicyViolation`), and Shot C (forged `transfer_id` + recomputed `receipt` + original `sig` -> `InvalidSignature`); `manifest_gen` stays `2 -> 2` (`0` RPMB writes), Slot 0 remains `HandoverLocked`, and leaf `3` signing is refused with `ValidatorHandoverLocked`.
- **Phase 3e (`v5-boot4-handover` Resumed Board B + Cold Reboot)**: Resumes pre-initialized Board B **without wiping** (`resume_phase_rpmb`, preserving `device_attest_pk_b` `0x7729149e...3159`; Board B RPMB `write_counter = 84 -> 275 -> 316` across cold reboot) with fatal 3-board cross-board admin XMSS leaf uniqueness ledger assertions (`"cross_board_admin_leaf_uniqueness_verified": true`, `v5-boot4-handover`: `107/107`, `v5-boot4-handover-reboot`: `107/107`); `ImportValidatorV25` starts `HandoverLocked` and refuses signing (`ValidatorHandoverLocked`); 7 negative handover/target-binding tests are rejected (`0` RPMB writes); valid Board A target-bound tombstone unlocks Slot 0 (`UnlockedByTombstone`), rejects old leaves `[1, 2]`, and signs leaf `3`; Slot 1 rejects empty skip, unlocks via `[0, 7]` `EmergencySkipAheadRecoverV25` (`UnlockedByEmergencySkip`), rejects leaf `7`, and signs leaf `8`; Board B cold reboot persists `P5Sealed`, `UnlockedByTombstone` (rejects `[2, 3]`, signs `4`), and `UnlockedByEmergencySkip` (rejects `[7, 8]`, signs `9`).
- **4 Independent Isolated Emulated-RPMB Disk `write_counter` Traces**: (1) Phase 3a legacy V4 disk: `56 -> 57`; (2) Board A V5 disk (Phase 3b -> 3c -> 3d): `0 -> 517 -> 738 -> 739`; (3) Board C V5 disk (Phase 3d-c): `0 -> 145`; (4) Board B replacement V5 disk (Phase 3b-pre -> 3e -> cold reboot): `0 -> 84 -> 275 -> 316`.

### Measured AArch64 OP-TEE S-EL0 Telemetry (`12 MiB` Heap / `256 KiB` Stack)

| Metric | Measured Value | Budget / Composition | Utilization |
| :--- | ---: | :--- | ---: |
| `resident_heap_bytes` | **`11,160` B** (`10.90 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.09%` |
| `peak_heap_bytes` | **`101,017` B** (`98.65 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.81%` |
| `peak_stack_bytes` | **`45,024` B** (`43.97 KiB`) | `256 KiB` S-EL0 TA stack (`< 64 KiB` target, `20,512 B` headroom) | `17.2%` |
| `last_batch_rpmb_write_delta` | **`19` frames** | `SWM_v5` (`17`) + `ManifestV5` (`1`) + `AnchorV5` (`1`) | Exact (PQ & BLS) |

### Honest Physical Boundary & Production Signing Blocker

> [!WARNING]
> **Source-Only Release Policy & Production Signing Gate**:
> 1. **Source-only release policy (`assets = []`)**: The `v0.5.0-rc.4` release line publishes **source code only** and NEVER distributes `default_ta.pem`-signed `.ta` or pre-built binary attachments.
> 2. **Reference checksums only**: The reference build checksums below are produced from `TA_FEATURES=""` with OP-TEE's public `default_ta.pem` solely to verify reproducible compilation of the bare ELF payload (`ta_elf_sha256` / `ta_nosig_sha256` / `ta_shdr_digest`) and Normal World host binaries — **NEVER deploy `default_ta.pem`-signed TAs to production**.
> 3. **Production hardware requirements**: Production builds MUST set `REQUIRE_PROD_TA_SIGN_KEY=1 TA_SIGN_KEY=<offline-hardware-protected-key.pem>` (which fails closed with `exit 2` if unset or pointing to `default_ta.pem`), fuse Secure Boot, and compile OP-TEE with `CFG_RPMB_TESTKEY=n` and `CFG_RPMB_WRITE_KEY=n`.

- **Honest Physical Boundary (`b = 32` Full Ceremony in QEMU TCG)**: Completing all `16,777,216` subchunks (`2^32` WOTS+C leaves) in software-emulated QEMU TCG requires days, and TA/core intentionally contain **zero dev/test backdoors** (no seed export, no ceremony fast-forward). Live QEMU proves `b = 32` streaming subchunks `0..=4`, cold-reboot resumption, premature promotion refusal, and live 3-strike DPA lockout/reset recovery; `b = 32` chunk-4095 tail auto-finalization, `PromoteProductionCeremony` seed zeroing & power-loss idempotency, 22-node `upper_path` signing, and `u32::MAX` leaf signing are verified zero-mock against identical `SignerEngine` / HTTP / CLI code in `tz-signer-core`, `tz-signer-http`, and `tz-admin-cli`.

---

## 5. Workspace & Crate Layout (9 Crates + `optee/qemu-harness`; Every Non-Vendored `.rs` File `<= 450` Lines)

Measured across `229` non-vendored `.rs` files in `crates/` and `optee/` (`max = 448` lines, `0` `allow(dead_code)` in `src/`, `0` `#[ignore]`; `265` passed / `0` failed / `0` ignored on Windows and `268` across 3 profiles on Unix/Linux including the `#[cfg(unix)]` P2-2 diag-log permission/symlink test and Unix symlink/FIFO `--target-status-file` guards):

| Crate | Target | `src/` Files (Lines) | Version | Role |
| :--- | :--- | ---: | :--- | :--- |
| `crates/tz-v5` | `#![no_std]` | `9` (`2,308`) | `0.5.0-rc.4` | V5 Clean-Slate storage model (`BootSeal`, `ManifestV5`, `AnchorV5`, `SwmTableV5` `4,105 B`), `Fixed`/`Orbit` journals, EIP-8559 v6 target-bound `transfer_id` (`TZ-EIP8559-TARGET-V5`) & `attest_schema_version = 2` attestation digest, `classify_disk`, `production_pq_enabled() == false`. |
| `crates/tz-signer-wire` | `#![no_std]` | `13` (`3,454`) | `0.5.0-rc.4` | Canonical `postcard` framing with bounded anti-OOM decode (`codec.rs`/`bounded.rs`), panic-free `pq_v25`/`pq_v25_ext`/`pq_v25_handover`/`admin_auth_v25` DTOs (target-board-bound export/import ABI), Phase0..Gloas types. |
| `crates/tz-signer-core` | `#![no_std]` | `52` (`12,364`) | `0.5.0-rc.4` | `SignerEngine` with compile-time `EngineStore` split, BLS12-381, `ERC-8517`, `EIP-8483`/`8559`, target-board-bound `DeviceAttestKey` handover & emergency recovery, 48-slot coexistence, `EpochLease`, `IntraBootBurstGuard`, 3-strike DPA lockout. |
| `crates/tz-signer-ta` | `#![no_std]` (S-EL0) | `7` (`2,026`) | `0.5.0-rc.4` | Single-instance `KEEP_ALIVE` OP-TEE TA (`TA_FEATURES=""` default BLS-only; V5 multi-object RPMB, bidirectional F4 exclusion, S-EL0 telemetry). |
| `crates/tz-signer-http` | `std` Linux | `20` (`5,182`) | `0.5.0-rc.4` | `axum` + `tokio-rustls` Web3Signer daemon with P2-3 strict `--bind` vs `--admin-bind` distinct-CA mTLS, `.tzwt`/`.tzvr`/`.tzw5` verified caches, `GroupCommitScheduler`, HTTP `403` for `ValidatorHandoverLocked`. |
| `crates/tz-admin-cli` | `std` Linux | `21` (`5,838`) | `0.5.0-rc.4` | `clap` M-of-N admin CLI (zero plaintext secret CLI flags, mode-`0600` `--*-file`/`--*-stdin`, OS-locked `.xmss-journal.json`, fail-closed RFC 3986 idempotent `<redacted-url>` 3-channel URL redaction, checked `skip-ahead-recover` `stderr` warning, panic-free broken-`stderr` exit `3` runtime / exit `2` `clap` `cli_usage` fallback with `TZ_ADMIN_CLI_DIAG_LOG` allowing `0600` and rejecting `0644`/symlinks, `--target-status-file` pre-SMC guard & strict `attest_schema_version = 2` canonical EIP-8559 Draft v6 JSON codec, 14 `v25-*` subcommands). |
| `crates/tz-signer-tests` | `std` Tests | `6` (`1,825`) | `0.5.0-rc.4` | Zero-mock official Ethereum spec suites (SSZ, EIP-3076, BLS12-381, ERC-2335, remote-signing-api) and adversarial security suites. |
| `crates/lean_xmss_v25` | `#![no_std]` (Vendored) | `9` (`1,814`) | `0.1.0` | Pinned upstream `leanVM bindings-v0.26.0` (`5693a0f`) / `lean-xmss` (`3b90ffe`) `leanXMSS` + `b = 32` streaming Merkle derivation. |
| `crates/keccak256_v25` | `#![no_std]` (Vendored) | `10` (`1,909`) | `0.1.0` | Pinned upstream `leanVM bindings-v0.26.0` (`5693a0f`) Keccak-256 primitives for `lean_xmss_v25`. |
| `optee/qemu-harness` | `std` AArch64 | `14` (`4,829`) | `0.5.0-rc.4` | Direct `/dev/tee0` AArch64 QEMU ARMv8 OP-TEE `4.11.0` Stage-3 verifier (`HARNESS_FEATURES=""` default BLS-only; feature-gated V5 Phase 1a..3e + Board B pre-init + Board C 3-shot replay & `v2`-only attestation acceptance with fatal 3-board admin-XMSS ledger assertions). |

---

## 6. Quick Start & `0.5.0-rc.4` Source-Reproducible Reference Build Checksums

### Local Audit, Formal Verification & Full Host Gate (Rust `1.96.0`, `RUSTFLAGS="-D warnings"`)

```powershell
# Windows (PowerShell 5.1 / pwsh 7): G1 8-tree isolation, vector MANIFEST, hygiene & all 3 feature profiles
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/v5_audit.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/v5_gate.ps1
```

```bash
# Formal TLA+ / TLC state-machine & planted-fault verification (Java 17+, SHA-256-pinned tla2tools.jar v1.7.4)
TLA2TOOLS_CACHE_DIR=~/.cache/tz-v5-formal bash ./formal/check.sh
```

### Source-Reproducible Reference Build (`TA_FEATURES=""`, `HARNESS_FEATURES=""`, Dev-Signed with `default_ta.pem` — DO NOT DEPLOY TO PRODUCTION)

```bash
# Reference verification build (dev-signed with default_ta.pem; NOT for production deployment)
OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> \
  TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 \
  bash ./optee/scripts/run_build_in_docker.sh

# Production signing gate (refuses unset TA_SIGN_KEY or default_ta.pem with exit 2)
OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> \
  REQUIRE_PROD_TA_SIGN_KEY=1 TA_SIGN_KEY=<offline-hardware-protected-key.pem> \
  TA_FEATURES="" BUILD_HARNESS=0 TA_ONLY=0 \
  bash ./optee/scripts/run_build_in_docker.sh
```

Verified byte-for-byte deterministic across two consecutive clean isolated `:ro` builds (`TA_FEATURES=""`, `HARNESS_FEATURES=""`, `TA_VERSION=1`, `SOURCE_DATE_EPOCH=1700000000`, `212s` & `188s`, `0` network fetches); the `0`-hit `strings`/`readelf -aW`/build-log isolation proof below is scoped specifically to the V5 experimental symbol/string pattern `tz-v5|tz_v5|lean_xmss_v25|keccak256_v25|DeviceAttest|device_attest|TZ-EIP8559-TARGET-V5` across all 4 default artifacts:

| Artifact (Source-Reproducible Reference Build — Dev-Signed TA NOT for Production) | Size (Bytes) | Deterministic SHA-256 | Determinism & Isolation Proof (Pattern `tz-v5\|tz_v5\|lean_xmss_v25\|keccak256_v25\|DeviceAttest\|device_attest\|TZ-EIP8559-TARGET-V5`) |
| :--- | ---: | :--- | :--- |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (`ta_shdr_digest`) | `628,120` total (`627,536` ELF) | `61a44b0d28893e653afc920ba8e4a936bc686796c0b3f1a02e2536a975f244ea` | **100% identical** (`algo=0x70414930`, `diff_bytes_outside_sig=0`, dev-signed reference only) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (`ta_elf_sha256`) | `627,536` (`[584..628120)`) | `eebba0ce380a8108d1b26ae05bbd3f962c5ec3da273332b0813ceb3c02807b85` | **100% identical** stripped AArch64 S-EL0 ELF (`0` hits for V5 pattern above in `strings`/`readelf -aW`/build logs) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (`ta_nosig_sha256`) | `627,608` (`[0..52) \|\| [564..628120)`) | `74bfc22063305c2cee5bbf4c5dd3bad46be7ae2288eabe2da188dfcb2ff24926` | **100% identical** outside `512 B` RSASSA-PSS sig `[52..564)` |
| `bin/tz-qemu-harness` | `791,376` | `fc7b334c637702d8e1fb1a789d61ecfb9c136574658cb005b60a511fd284ee25` | **100% identical** (`HARNESS_FEATURES=""`, `0` hits for V5 pattern above in `strings`/`readelf -aW`/build logs) |
| `bin/tz-signer-http` | `5,190,032` | `593dc6c076fae93e702a8bc1808fb667ebe77208565da5d1162a47cf018e3948` | **100% identical** (`--features optee`, `0` hits for V5 pattern above in `strings`/`readelf -aW`/build logs) |
| `bin/tz-admin-cli` | `3,610,720` | `3c0306c947854f964a905f73e6f255f221da19e6b56923c710d91191b3f32f57` | **100% identical** (`--features optee`, `0` hits for V5 pattern above in `strings`/`readelf -aW`/build logs) |

> **Note on `.ta` RSASSA-PSS signing**: OP-TEE `sign_encrypt.py` signs TAs with `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256` (`0x70414930`, 32-byte random salt per sign), so only the 512-byte RSA-4096 signature slice `[52..564)` changes across re-signs while all remaining `627,608` bytes are byte-for-byte identical (`diff_bytes_outside_sig = 0`).

Single-line TA SHDR / ELF / signature-stripped verification command:

```bash
python3 -c 'import hashlib,pathlib,struct,sys,uuid; d=pathlib.Path(sys.argv[1]).read_bytes(); m,t,n,a,hs,ss=struct.unpack("<IIIIHH",d[:20]); s,e=20+hs,20+hs+ss; bs,elf=d[e:e+20],d[e+20:]; dig=hashlib.sha256(d[:20]+bs+elf).digest(); ver=struct.unpack("<I",bs[16:20])[0]; assert m==0x4f545348 and t==1 and hs==32 and len(elf)==n and d[20:s]==dig; print(f"uuid={uuid.UUID(bytes=bs[:16])} ver={ver} algo=0x{a:08x} sig=[{s}..{e}) ({ss}B) shdr_digest={dig.hex()} elf_sha256={hashlib.sha256(elf).hexdigest()} elf_bytes={n} nosig_sha256={hashlib.sha256(d[:s]+d[e:]).hexdigest()} ta_bytes={len(d)}")' <path/to/7a519e32-1220-49f0-a831-012209abcdef.ta>
```

---

## 7. G1–G6 Admission Gate Status

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| **G1** | Build isolation, `--locked` dependency trees, default BLS-only TA & harness | **PASS** | `scripts/v5_audit.ps1`, `scripts/v5_gate.ps1`, `.github/workflows/v5-ci.yml`, dual isolated `:ro` reference builds (`0` hits for V5 experimental pattern `tz-v5\|tz_v5\|lean_xmss_v25\|keccak256_v25\|DeviceAttest\|device_attest\|TZ-EIP8559-TARGET-V5` across build logs, `strings`, and `readelf -aW`) |
| **G2** | Upstream `bindings-v0.26.0` parity, 5 vectors, S-EL0 telemetry | **PASS** | `test-vectors/MANIFEST.json`, `lean_xmss_v25`, QEMU Phase 3c (`11,160 B` / `101,017 B` / `45,024 B` / `19` frames) |
| **G3** | 48-slot duties, `ERC-8517`, `EIP-8483`, hybrid PQ governance, P2-3 mTLS, DPA lockout/reset | **PASS** | Host zero-mock suites + QEMU Phase 3b live 3-strike DPA lockout & reset recovery + 3-board `AdminSigLedger` (`107/107`) |
| **G4** | `BootSeal S1..S5`, bidirectional F4 mutual exclusion, cold-reboot durability | **PASS** | QEMU Phases 3a, 3b-pre, 3b, 3c, 3d, 3d-c, 3e, 1b, 2b (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`) |
| **G5** | `EIP-8559` Draft v6 target-board-bound device-attested handover (`attest_schema_version = 2`), Board C 3-shot replay rejection, `--target-status-file` guard, `HandoverLocked` refusal, emergency recovery, TLA+/TLC formal models | **PASS** | QEMU Phase 3b-pre/3c/3d/3d-c/3e (Board B pre-init -> Board A target-bound `F3` tombstone -> Board C `v2`-only attestation + 3-shot replay rejection -> resumed Board B `UnlockedByTombstone` & `UnlockedByEmergencySkip` + cold reboot), `formal/check.sh` (`V5SingleBoard` `81` states + `V5Handover` `402` states + 4 planted-fault `exit 12`), `test-vectors/eip8559/` + Python verifier + `leafcheck.py`, zero-mock `b = 32` suites |
| **G6** | Production PQ enablement (`tz_v5::production_pq_enabled()`) | **CLOSED** | Intentionally `false` until target network freezes fork table, EIP-8483 bytecode, `leanXMSS` parameters, and physical hardware audit completes |

Licensed under dual `MIT OR Apache-2.0` (100% strictly permissive dependencies across all workspace and TA manifests).
