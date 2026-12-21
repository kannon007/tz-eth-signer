# `tz-eth-signer` (`v0.5.0-rc.1` Pre-Release — V5 Clean-Slate Architecture & Default BLS-Only Configuration)

**Open-source Rust Ethereum validator remote signer isolating `BLS12-381` (V5 default BLS-only production configuration) and feature-gated Post-Quantum `leanXMSS` v0.25 (`bindings-v0.26.0`) secrets inside Arm TrustZone / OP-TEE 4.11+ Secure World (`S-EL0`, `#![no_std]`) backed exclusively by hardware eMMC 5.1 RPMB anti-rollback.**

![Pre-Release v0.5.0-rc.1](https://img.shields.io/badge/release-v0.5.0--rc.1%20Source%20Pre--Release-orange?style=flat-square)
![Default Build: BLS-Only](https://img.shields.io/badge/default_build-BLS--only%20%28TA__FEATURES%3D%22%22%29-2EA043?style=flat-square)
![PQ Gate Closed](https://img.shields.io/badge/production__pq__enabled-false%20%28G6%20Closed%29-informational?style=flat-square)
![OP-TEE 4.11 RPMB](https://img.shields.io/badge/OP--TEE%204.11-PrivateRpmb%20Multi--Object-00A3FF?style=flat-square)
![Rust 1.96+](https://img.shields.io/badge/Rust-1.96%2B%20%7C%20%3C%3D450%20LOC%2Ffile-DEA584?style=flat-square)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue?style=flat-square)

> **V5 Core Docs**: [`docs/ARCHITECTURE_V5.md`](docs/ARCHITECTURE_V5.md) | [`docs/V5_P0_REMEDIATION_SPEC.md`](docs/V5_P0_REMEDIATION_SPEC.md) | [`docs/V5_AUDIT_REPORT.md`](docs/V5_AUDIT_REPORT.md) | [`docs/V5_V25_MIGRATION.md`](docs/V5_V25_MIGRATION.md) | [`audit/v5_gap_report.md`](audit/v5_gap_report.md) | [`audit/v5_validation_report.md`](audit/v5_validation_report.md)
>
> **Operations & Legacy Reference Docs**: [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md) | [`optee/README.md`](optee/README.md) | [`docs/ARCHITECTURE_V4.md`](docs/ARCHITECTURE_V4.md)

---

## 1. Pre-Release Positioning & Production Safety Gate

`v0.5.0-rc.1` is a **source-only Pre-Release** (`assets = []`; no pre-signed `.ta` or binary attachments are published) delivering the audited **V5 Clean-Slate (`v0.5.0-rc.1`)** codebase under strict compile-time isolation (**G1**):

- **V5 default BLS-only production configuration (`TA_FEATURES=""`, `HARNESS_FEATURES=""`)**: Compiles the AArch64 OP-TEE TA (`ta_version=1`), `tz-qemu-harness`, `tz-signer-http`, and `tz-admin-cli` with **zero dependency reachability, zero compilation, and zero binary symbols/strings** for `tz-v5`, `lean_xmss_v25`, or `keccak256_v25`. All 11 `CMD_*_V25` (`0x0009..=0x0013`) entrypoints return `InvalidFrame`.
- **Experimental feature profile (`--features experimental-suites`) remains fail-closed (`G6`)**: `tz_v5::production_pq_enabled()` is hardcoded to **`false`**, so all 11 `CMD_*_V25` and 4 legacy PQ entrypoints return `InvalidScheme`.
- **Isolated development verification (`--features experimental-suites,v25-dev-unlocked`)**: Strictly opt-in for isolated QEMU / host verification of the V5 Clean-Slate PQ engine.

---

## 2. V5 Clean-Slate Architecture

- **Compile-Time Engine Isolation & Bidirectional F4 Mutual Exclusion**: `EngineStore` separates the default BLS storage layout and `V5CleanSlate`. Legacy and V5 RPMB objects are bidirectionally mutually exclusive (`MixedLegacyV4` / `TEE_ERROR_STORAGE_NOT_AVAILABLE` hard stop; no in-place upgrade).
- **48-Slot Atomic Multi-Object RPMB State**:
  - `BootSeal` (`88 B`, stepwise M-of-N self-signed `S1..S5` over `TZ-INIT-ID-V5`), `ManifestV5` (`208 B`), `AnchorV5` (`48 B`, single atomic commit root), and `SwmTableV5` (`4,105 B` = `73 B` header + `48 x 84 B` `TZSW\x05B` hot slot table).
  - Deterministic startup disk classifier (`B0 / P1..P5 / T1..T5 / F1..F4`) with zero rollback to stale generations.
  - Every signing commit writes `SWM_v5` (`17` frames) + `ManifestV5` (`1` frame) + `AnchorV5` (`1` frame) = **`19` 256-byte RPMB frames** atomically **before** WOTS+C chain computation.
- **Standards Alignment (`ERC-8517`, `EIP-8483`, `EIP-8559`)**:
  - **`ERC-8517`**: Hardened HKDF-SHA256 derivation `m/5326'/3600'/chain_id'/role'/account'` with directory collision rejection.
  - **`EIP-8483`**: Domain/chain/GVR/slot/BLS-bound PoP (`80 B` Validator / `40 B` Builder `pq_data`), write-ahead burn of arbitrary unused `pop_leaf`, and atomic `v25_admin_nonce` + `admin_xmss_last_leaves` + DPA strike commit on invalid `upper_path`.
  - **`EIP-8559`**: Monotonic-union anti-rollback import (never auto-unlocks tombstones or DPA-locked slots) and `--freeze-for-handover` permanent `gen == 0` `ANCHOR_FLAG_REVOKED` tombstone receipt (`F3 RevokedTombstone`).
- **`b = 32` Streaming Ceremony & `.tzw5` Host Witness Cache**:
  - Constant-size `O(log N)` streaming Merkle frontiers (`<= 580 B`, `<= 3` RPMB data frames per commit; `< 2.6M` frames across `2^32` leaves at `batch=64`, `< 0.06%` of `u32::MAX`) with auto-finalization and power-loss idempotent `PromoteProductionCeremony` seed wipe.
  - Authenticated `544 B` `.tzw5` witness cache in `tz-signer-http` verifies SHA-256 + upward Merkle paths locally before every SMC call and auto-evicts on corruption (`0` SMC / `0` DPA strikes).
- **Normal World Hardening & Zero Plaintext Secret CLI**:
  - **P2-3 Dual-Tier Admin mTLS**: Strict `--bind` vs `--admin-bind` listener separation (`/api/v1/tz/*` returns `404` on `--bind`; `--admin-bind` requires distinct-CA mTLS and refuses plaintext even on loopback or `--allow-insecure-remote-http`).
  - **Zero Plaintext Secret CLI Flags**: `tz-admin-cli` rejects plaintext secret arguments and accepts only `Zeroizing` mode-`0600` `--*-file` / `--*-stdin` inputs, with OS-locked (`.xmss-journal.lock`) crash-atomic `.xmss-journal.json` and live `CMD_STATUS_V25` `v25_admin_nonce` / `admin_xmss_last_leaves` (`0` `unwrap_or(1)` fallbacks).

---

## 3. Pinned Upstream `leanXMSS` Cryptography

- **Upstream Pin**: `crates/lean_xmss_v25` and `crates/keccak256_v25` are pinned to [`leanEthereum/leanVM`](https://github.com/leanEthereum/leanVM) tag **`bindings-v0.26.0`** (`5693a0f899bf77f02e59c567e88c8ac22302555a`) / [`ethereum/lean-xmss`](https://github.com/ethereum/lean-xmss) (`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`, PR `#68` `pruning-160`).
- **Vector Integrity**: All 5 upstream vectors (`spec.hex`, `known_answer.hex`, `known_answer_rejects.hex`, `reference.hex`, `v25_pruned_registration.txt`) live under `test-vectors/lean_xmss/` with pure LF endings enforced by `.gitattributes` and byte-length + SHA-256 integrity verified in [`test-vectors/MANIFEST.json`](test-vectors/MANIFEST.json).

---

## 4. Live QEMU ARMv8 OP-TEE Verification, S-EL0 Telemetry & Security Boundaries

### 3-Phase Isolated QEMU ARMv8 OP-TEE `4.11.0` Acceptance (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`)
Executed end-to-end against real `/dev/tee0` inside OP-TEE `4.11.0` (`optee/scripts/verify_v5_p0_qemu.sh`, zero TA/core backdoors):
- **Phase 1a & 2a**: Default BLS-only TA (`TA_FEATURES=""`) rejects all 11 `CMD_*_V25` (`InvalidFrame`); experimental-locked TA (`experimental-suites`) rejects all 11 `CMD_*_V25` + 4 legacy PQ entrypoints (`InvalidScheme`); default BLS-only signing healthy.
- **Phase 3a, 1b & 2b**: Bidirectional F4 mutual exclusion verified both ways (`MixedLegacyV4` and `TEE_ERROR_STORAGE_NOT_AVAILABLE` / `0xF0100003`).
- **Phase 3b, 3c & 3d**: Clean `B0` stepwise `BootSeal S1..S5`, 2-of-3 hybrid PQ governance, 4 concurrent slots (`Mode::Orbit`, Builder + `RotatePolicyV25`, `Mode::Fixed`, `b = 32` streaming subchunks `0..=4`), **live 3-strike DPA lockout (`ValidatorLockedDpa`) -> M-of-N `ResetDpaLockout` -> verified XMSS signing**, two cold reboots (REE wiped, RPMB preserved), `CMD_EIP8559_IMPORT_V25`, and permanent `--freeze-for-handover` `F3(RevokedTombstone)`.

### Measured AArch64 OP-TEE S-EL0 Telemetry (`12 MiB` Heap / `256 KiB` Stack)

| Metric | Measured Value | Budget / Composition | Utilization |
| :--- | ---: | :--- | ---: |
| `resident_heap_bytes` | **`10,296` B** (`10.05 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.09%` |
| `peak_heap_bytes` | **`100,281` B** (`97.93 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.80%` |
| `peak_stack_bytes` | **`44,224` B** (`43.19 KiB`) | `256 KiB` S-EL0 TA stack | `16.9%` |
| `last_batch_rpmb_write_delta` | **`19` frames** | `SWM_v5` (`17`) + `ManifestV5` (`1`) + `AnchorV5` (`1`) | Exact (PQ & BLS) |

### Honest Physical Boundary & Production Signing Blocker

> [!WARNING]
> **Source-Only Pre-Release & Production Signing Gate**:
> 1. **Source-only release (`assets = []`)**: GitHub Pre-Release `v0.5.0-rc.1` publishes **source code only** and NEVER uploads `default_ta.pem`-signed `.ta` or pre-built binary attachments.
> 2. **Reference checksums only**: The reference build checksums below are produced from `TA_FEATURES=""` with OP-TEE's public `default_ta.pem` solely to verify reproducible compilation of the bare ELF payload (`ta_elf_sha256` / `ta_nosig_sha256` / `ta_shdr_digest`) and Normal World host binaries — **NEVER deploy `default_ta.pem`-signed TAs to production**.
> 3. **Production hardware requirements**: Production builds MUST set `REQUIRE_PROD_TA_SIGN_KEY=1 TA_SIGN_KEY=<offline-hardware-protected-key.pem>` (which fails closed with `exit 2` if unset or pointing to `default_ta.pem`), fuse Secure Boot, and compile OP-TEE with `CFG_RPMB_TESTKEY=n` and `CFG_RPMB_WRITE_KEY=n`.

- **Honest Physical Boundary (`b = 32` Full Ceremony in QEMU TCG)**: Completing all `16,777,216` subchunks (`2^32` WOTS+C leaves) in software-emulated QEMU TCG requires days, and TA/core intentionally contain **zero dev/test backdoors** (no seed export, no ceremony fast-forward). Live QEMU proves `b = 32` streaming subchunks `0..=4`, cold-reboot resumption, premature promotion refusal, and live 3-strike DPA lockout/reset recovery; `b = 32` chunk-4095 tail auto-finalization, `PromoteProductionCeremony` seed zeroing & power-loss idempotency, 22-node `upper_path` signing, and `u32::MAX` leaf signing are verified zero-mock against identical `SignerEngine` / HTTP / CLI code in `tz-signer-core`, `tz-signer-http`, and `tz-admin-cli`.

---

## 5. Workspace & Crate Layout (9 Crates + `optee/qemu-harness`; Every Non-Vendored `.rs` File `<= 450` Lines)

Measured across `202` `.rs` files in `crates/` and `optee/` (`max = 448` lines, `0` `allow(dead_code)` in `src/`, `0` `#[ignore]`):

| Crate | Target | `src/` Files (Lines) | Version | Role |
| :--- | :--- | ---: | :--- | :--- |
| `crates/tz-v5` | `#![no_std]` | `9` (`2,193`) | `0.5.0-rc.1` | V5 Clean-Slate storage model (`BootSeal`, `ManifestV5`, `AnchorV5`, `SwmTableV5` `4,105 B`), `Fixed`/`Orbit` journals, `classify_disk`, `production_pq_enabled() == false`. |
| `crates/tz-signer-wire` | `#![no_std]` | `12` (`3,285`) | `0.5.0-rc.1` | Canonical `postcard` framing with bounded anti-OOM decode (`codec.rs`/`bounded.rs`), panic-free `pq_v25`/`admin_auth_v25` DTOs, Phase0..Gloas types. |
| `crates/tz-signer-core` | `#![no_std]` | `51` (`11,391`) | `0.5.0-rc.1` | `SignerEngine` with compile-time `EngineStore` split, BLS12-381, `ERC-8517`, `EIP-8483`/`8559`, 48-slot coexistence, `EpochLease`, `IntraBootBurstGuard`, 3-strike DPA lockout. |
| `crates/tz-signer-ta` | `#![no_std]` (S-EL0) | `7` (`1,993`) | `0.5.0-rc.1` | Single-instance `KEEP_ALIVE` OP-TEE TA (`TA_FEATURES=""` default BLS-only; V5 multi-object RPMB, bidirectional F4 exclusion, S-EL0 telemetry). |
| `crates/tz-signer-http` | `std` Linux | `20` (`5,161`) | `0.5.0-rc.1` | `axum` + `tokio-rustls` Web3Signer daemon with P2-3 strict `--bind` vs `--admin-bind` distinct-CA mTLS, `.tzwt`/`.tzvr`/`.tzw5` verified caches, `GroupCommitScheduler`. |
| `crates/tz-admin-cli` | `std` Linux | `15` (`3,623`) | `0.5.0-rc.1` | `clap` M-of-N admin CLI (zero plaintext secret CLI flags, mode-`0600` `--*-file`/`--*-stdin`, OS-locked `.xmss-journal.json`, 12 `v25-*` subcommands). |
| `crates/tz-signer-tests` | `std` Tests | `6` (`1,825`) | `0.5.0-rc.1` | Zero-mock official Ethereum spec suites (SSZ, EIP-3076, BLS12-381, ERC-2335, remote-signing-api) and adversarial security suites. |
| `crates/lean_xmss_v25` | `#![no_std]` (Vendored) | `9` (`1,814`) | `0.1.0` | Pinned upstream `leanVM bindings-v0.26.0` (`5693a0f`) / `lean-xmss` (`3b90ffe`) `leanXMSS` + `b = 32` streaming Merkle derivation. |
| `crates/keccak256_v25` | `#![no_std]` (Vendored) | `10` (`1,909`) | `0.1.0` | Pinned upstream `leanVM bindings-v0.26.0` (`5693a0f`) Keccak-256 primitives for `lean_xmss_v25`. |
| `optee/qemu-harness` | `std` AArch64 | `10` (`3,407`) | `0.5.0-rc.1` | Direct `/dev/tee0` AArch64 QEMU ARMv8 OP-TEE `4.11.0` Stage-3 verifier (`HARNESS_FEATURES=""` default BLS-only; feature-gated V5 acceptance). |

---

## 6. Quick Start & `0.5.0-rc.1` Source-Reproducible Reference Build Checksums

### Local Audit & Full Host Gate (Rust `1.96.0`, `RUSTFLAGS="-D warnings"`)

```powershell
# Windows (PowerShell 5.1 / pwsh 7): G1 8-tree isolation, vector MANIFEST, hygiene & all 3 feature profiles
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/v5_audit.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/v5_gate.ps1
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

Verified byte-for-byte deterministic across two consecutive clean isolated builds (`TA_FEATURES=""`, `HARNESS_FEATURES=""`, `TA_VERSION=1`, `SOURCE_DATE_EPOCH=1700000000`; `0` build-log hits and `0` `strings`/`readelf` symbols for `tz-v5`/`lean_xmss_v25`/`keccak256_v25` across all 4 default artifacts):

| Artifact (Source-Reproducible Reference Build — Dev-Signed TA NOT for Production) | Size (Bytes) | Deterministic SHA-256 | Determinism & Isolation Proof |
| :--- | ---: | :--- | :--- |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (`ta_shdr_digest`) | `632,216` total (`631,632` ELF) | `2ad7be7eccb8ee4db0abe74c187fb0c2e02e5d16412a874232f7b50f2e8a1714` | **100% identical** (`algo=0x70414930`, `diff_bytes_outside_sig=0`, dev-signed reference only) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (`ta_elf_sha256`) | `631,632` (`[584..632216)`) | `6fccecaaf0e533e1034abae89dfcb8fa2958dc6b9d9356fce20b3bdaeb0cfabb` | **100% identical** stripped AArch64 S-EL0 ELF (`0` V5/v25 strings & symbols) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (`ta_nosig_sha256`) | `631,704` (`[0..52) \|\| [564..632216)`) | `f53dc2a88a7f1e16c00b00bb4ce9fd671d79257e4ac9a6679bbe78fdcb36e0d1` | **100% identical** outside `512 B` RSASSA-PSS sig `[52..564)` |
| `bin/tz-qemu-harness` | `791,376` | `17ec788d7c77e96e99140eaaa59ad708e23511078cb674685f3197890beae98a` | **100% identical** (`HARNESS_FEATURES=""`, `0` V5/v25 strings & symbols) |
| `bin/tz-signer-http` | `5,190,032` | `76ca60e102ef7bbf5dbb8a3919e880d80af1faba12f85d32d6f4c72457e66e6f` | **100% identical** (`--features optee`, `0` V5/v25 strings & symbols) |
| `bin/tz-admin-cli` | `3,610,720` | `173d1d242d50854e5b4eaef7e0d0af70c61feb974b75ebe97c9eedacab9d748d` | **100% identical** (`--features optee`, `0` V5/v25 strings & symbols) |

> **Note on `.ta` RSASSA-PSS signing**: OP-TEE `sign_encrypt.py` signs TAs with `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256` (`0x70414930`, 32-byte random salt per sign), so only the 512-byte RSA-4096 signature slice `[52..564)` changes across re-signs while all remaining `631,704` bytes are byte-for-byte identical (`diff_bytes_outside_sig = 0`).

Single-line TA SHDR / ELF / signature-stripped verification command:

```bash
python3 -c 'import hashlib,pathlib,struct,sys,uuid; d=pathlib.Path(sys.argv[1]).read_bytes(); m,t,n,a,hs,ss=struct.unpack("<IIIIHH",d[:20]); s,e=20+hs,20+hs+ss; bs,elf=d[e:e+20],d[e+20:]; dig=hashlib.sha256(d[:20]+bs+elf).digest(); ver=struct.unpack("<I",bs[16:20])[0]; assert m==0x4f545348 and t==1 and hs==32 and len(elf)==n and d[20:s]==dig; print(f"uuid={uuid.UUID(bytes=bs[:16])} ver={ver} algo=0x{a:08x} sig=[{s}..{e}) ({ss}B) shdr_digest={dig.hex()} elf_sha256={hashlib.sha256(elf).hexdigest()} elf_bytes={n} nosig_sha256={hashlib.sha256(d[:s]+d[e:]).hexdigest()} ta_bytes={len(d)}")' <path/to/7a519e32-1220-49f0-a831-012209abcdef.ta>
```

---

## 7. G1–G6 Admission Gate Status

| Gate | Scope | Status | Evidence |
| :--- | :--- | :--- | :--- |
| **G1** | Build isolation, `--locked` dependency trees, default BLS-only TA & harness | **PASS** | `scripts/v5_audit.ps1`, `scripts/v5_gate.ps1`, `.github/workflows/v5-ci.yml`, dual isolated reference builds (`0` V5/v25 log hits & symbols) |
| **G2** | Upstream `bindings-v0.26.0` parity, 5 vectors, S-EL0 telemetry | **PASS** | `test-vectors/MANIFEST.json`, `lean_xmss_v25`, QEMU Phase 3c (`10,296 B` / `100,281 B` / `44,224 B` / `19` frames) |
| **G3** | 48-slot duties, `ERC-8517`, `EIP-8483`, hybrid PQ governance, P2-3 mTLS, DPA lockout/reset | **PASS** | Host zero-mock suites + QEMU Phase 3b live 3-strike DPA lockout & reset recovery |
| **G4** | `BootSeal S1..S5`, bidirectional F4 mutual exclusion, cold-reboot durability | **PASS** | QEMU Phases 3a, 3b, 3c, 3d, 1b, 2b (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`) |
| **G5** | `EIP-8559` anti-rollback import & permanent `--freeze-for-handover` revocation | **PASS** | QEMU Phase 3c/3d (`F3 RevokedTombstone`) + zero-mock `SignerEngine`/HTTP/CLI `b = 32` suites |
| **G6** | Production PQ enablement (`tz_v5::production_pq_enabled()`) | **CLOSED** | Intentionally `false` until target network freezes fork table, EIP-8483 bytecode, `leanXMSS` parameters, and physical hardware audit completes |

Licensed under dual `MIT OR Apache-2.0` (100% strictly permissive dependencies across all workspace and TA manifests).
