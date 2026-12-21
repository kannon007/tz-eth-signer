# V5 Clean-Slate Post-Remediation Build, Host Gate & Live QEMU OP-TEE Validation Report

- **Repository**: `tz-eth-signer` (`v0.5.0-rc.1` Pre-Release; V5 Clean-Slate stack above `4d4047d`)
- **Validation Date**: `2026-12-21`
- **Upstream Pin**: `leanEthereum/leanVM` tag `bindings-v0.26.0` (`5693a0f899bf77f02e59c567e88c8ac22302555a`) / `ethereum/lean-xmss` (`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`, PR `#68` `pruning-160`)
- **Host Toolchain**: `rustc 1.96.0` on Windows PowerShell `5.1` (`RUSTFLAGS="-D warnings"`) and GitHub Actions (`windows-latest` + `ubuntu-latest`)
- **Containerized Cross-Build / QEMU Environment**: Docker image `arm-tz-eth-signer-optee:latest` (OP-TEE `4.11.0`, `CFG_RPMB_FS=y`, `CFG_REE_FS=n`) — executed directly from repo mount with pure LF scripts (zero temporary source copy, zero external `leanVM` checkout)
- **Isolation Guarantee**: All QEMU acceptance runs (`CONTAINER_NAME=<isolated-container>`, `WORK_ROOT=<isolated-work-root>`) and consecutive dual 4-artifact reference builds (`OUT_DIR=<isolated-out-dir>`, `BUILD_DIR=<isolated-build-dir>`) used isolated scratch directories completely removed after checksum verification, with zero modification to existing deployment artifacts or persistent RPMB state.

---

## 1. Verified Commit Stack (`4d4047d..HEAD`)

| # | Commit | Summary |
|---|---|---|
| 1 | `79f0fc5` | `chore(v5): sync lean_xmss_v25 & keccak256_v25 to leanVM bindings-v0.26.0 and relocate test vectors` |
| 2 | `c339820` | `feat(v5): add tz-v5 multi-slot boot-seal/journal core and panic-free v25 wire protocol` |
| 3 | `a295b19` | `feat(core): integrate tz-v5 48-slot engine, ERC-8517, EIP-8483/8559, and close remaining security gaps` |
| 4 | `d6f508a` | `feat(ta): add V5 multi-object RPMB storage, F4 mutual exclusion, S-EL0 telemetry, and remove offline-v5` |
| 5 | `e96c479` | `feat(http): enforce P2-3 dual-tier admin mTLS and add v25 2^32 witness cache & JSON signing routes` |
| 6 | `8c21bcb` | `feat(cli): enable hybrid PQ v25 admin signing, live v25_admin_nonce, and full v25/EIP-8559 subcommands` |
| 7 | `b8f37c3` | `test(optee): gate qemu-harness keccak256_v25 and expand isolated 3-phase ARMv8 OP-TEE V5 acceptance` |
| 8 | `e7c0dba` | `ci(v5): add GitHub Actions workflow, expand audit/gate scripts, and align all V5 docs & validation reports` |
| 9 | `324412f` | `fix(v5): close review P1/P2 findings (CLI secret files, codec bounds, deps, LF scripts, live 3-strike DPA)` |
| 10 | `7b8f0a4` | `ci(v5): wire audit/gate scripts in CI and refresh validation evidence` |
| 11 | `HEAD` | `build(optee): emit deterministic TA SHDR/ELF digests and clarify RSASSA-PSS & secret_audit docs` |

---

## 2. Executive Summary Matrix

| # | Validation Suite | Environment | Command | Exit | Verdict | Key Results |
|---|---|---|---|---:|---|---|
| 1 | **Expanded V5 Audit Script** | Windows PS 5.1 (`RUSTFLAGS=-D warnings`) | `powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_audit.ps1` | `0` | **PASS** | Verifies all 8 `cargo tree` isolation profiles (`core`, `wire`, `http`, `cli`, `ta-default`, `ta-exp`, `ta-dev`, `qemu-default`), `production_pq_enabled() == false`, `TA_FEATURES="${TA_FEATURES:-}"`, `0` banned/prototype/panic/`unwrap_or(1)` (across all `crates/tz-admin-cli/src/**`)/plaintext secret CLI flag hits, and `5/5` `test-vectors/MANIFEST.json` SHA-256 checksums. |
| 2 | **Expanded V5 Host Gate** | Windows PS 5.1 (`RUSTFLAGS=-D warnings`) | `powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_gate.ps1` | `0` | **PASS** | `0` warnings; `--workspace --all-targets --locked` clean across all 3 feature profiles (`default`, `experimental-suites`, `experimental-suites,v25-dev-unlocked`); all non-vendored `.rs` files `<= 450` lines; `0` `allow(dead_code)` in `src/`; `0` `#[ignore]`; `0` personal paths; full `#![no_std]` + unit/integration tests pass. |
| 3 | **Supervisor Shell Suite & Dry-Run** | Direct Linux/WSL (pure LF via `.gitattributes`, zero source copy) | `bash ./optee/scripts/test_run_v25_ceremony_supervisor.sh` + `verify_v5_p0_qemu.sh --dry-run` | `0` | **PASS** | `11 / 11` supervisor tests passed; `--dry-run` verified directly on repo mount. |
| 4 | **Live 3-Phase Isolated QEMU ARMv8 OP-TEE V5 Acceptance** | Containerized QEMU ARMv8 OP-TEE `4.11.0` (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`) | `CONTAINER_NAME=<isolated-container> WORK_ROOT=<isolated-work-root> bash ./optee/scripts/verify_v5_p0_qemu.sh --isolated-rpmb <isolated-rpmb-file> --allow-reset-isolated` | `0` | **PASS** | All phases (`1a`, `2a`, `3a`, `3b`, `3c`, `3d`, `1b`, `2b`) passed end-to-end (`4m32s`), including live 3-strike DPA lockout -> `ValidatorLockedDpa` -> `ResetDpaLockout` -> verified XMSS sign (`"live_3strike_dpa_lockout_and_reset_recovery_verified": true`), zero TA/core backdoors, two cold reboots (`write_counter=56 -> 517 -> 604`). |
| 5 | **Dual Isolated 4-Artifact Source-Reproducible Reference Build (`0.5.0-rc.1`)** | Containerized cross-build (`TA_FEATURES=""`, `HARNESS_FEATURES=""`, dev-signed with `default_ta.pem`, zero external `leanVM`) | `OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh` | `0` | **PASS** | Two consecutive clean AArch64 reference builds compiled with `0` warnings, `0` `tz-v5`/`lean_xmss_v25`/`keccak256_v25` build-log hits, `0` `strings`/`readelf` symbols across all 4 default artifacts, and 100% byte-for-byte determinism (`diff_bytes_outside_sig=0`); `REQUIRE_PROD_TA_SIGN_KEY=1` verified `exit 2` when `TA_SIGN_KEY` is unset or points to `default_ta.pem`; isolated build dirs removed after capture. |
| 6 | **CI & Security Audit** | `.github/workflows/v5-ci.yml` + external regex secret scanner + `git diff --check` | Windows (`pwsh` `v5_audit.ps1` + `v5_gate.ps1`) + Linux (G1 + `--all-targets` x3 + tests + supervisor + dry-run + portable zero-secret/path scan) | `0` (`diff`/CI scan) | **PASS (0 real secrets)** | `git diff --check 4d4047d..HEAD` exit `0`; the repo's self-contained portable CI scanner (`.github/workflows/v5-ci.yml`) reports **`0` hits** across all tracked files; external regex secret scanner reports **`0` hits** across `4d4047d..HEAD` changes and hits only `4` documented ERC-2335 false-positive baseline lines (see Section 6 Waiver Table). |

---

## 3. Live Measured AArch64 OP-TEE S-EL0 Telemetry (Phase 3c)

Measured on live QEMU ARMv8 OP-TEE `4.11.0` (`12 MiB` S-EL0 TA heap, `256 KiB` S-EL0 TA stack) using `crates/tz-signer-ta/src/metrics_v5.rs` (`v25-dev-unlocked` `--wrap=memalign`/`--wrap=free` + AArch64 `sp` high-water sampling) and `crates/tz-signer-ta/src/rpmb_v5.rs` (exact 256-byte RPMB frame counter):

| Metric | Measured Value | Budget / Reference | Utilization |
|---|---:|---|---:|
| `resident_heap_bytes` | **`10,296` B** (`10.05 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.09%` |
| `peak_heap_bytes` | **`100,281` B** (`97.93 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.80%` |
| `peak_stack_bytes` | **`44,224` B** (`43.19 KiB`) | `256 KiB` S-EL0 TA stack | `16.9%` |
| `last_batch_rpmb_write_delta` (PQ `CMD_SIGN_V25`) | **`19` frames** | `SWM_v5` (`4,105 B` = `17`) + `ManifestV5` (`208 B` = `1`) + `AnchorV5` (`48 B` = `1`) | Exact |
| `last_batch_rpmb_write_delta` (BLS `CMD_SIGN_BATCH`) | **`19` frames** | `SWM_v5` (`4,105 B` = `17`) + `ManifestV5` (`208 B` = `1`) + `AnchorV5` (`48 B` = `1`) | Exact |

---

## 4. Live 3-Phase Isolated QEMU ARMv8 OP-TEE Verification (`verify_v5_p0_qemu.sh`, `4m32s`)

### Phase 1a — V5 Default BLS-Only TA (`TA_FEATURES=""`)
- **Signed TA**: `618 KiB`, SHA-256 `21eb6fa9a6afbf060a65943bf6891532a09c960b3df5c15f1c086a7f905e0777`
- **Result**: All `11 / 11` `CMD_*_V25` (`0x0009..=0x0013`) returned `InvalidFrame`; default BLS-only signing healthy (`write_counter=56`).

### Phase 2a — Experimental Locked TA (`TA_FEATURES="experimental-suites"`, `production_pq_enabled() == false`)
- **Signed TA**: `614 KiB`, SHA-256 `000f9a6af98ba15f79cc628055049fe1d98ad8166c3fe246f3204f63b1c0b5f6`
- **Result**: All `11 / 11` `CMD_*_V25` + `4` legacy PQ entrypoints returned `InvalidScheme`; default BLS-only signing healthy.

### Phase 3a — Forward F4 Mutual Exclusion (`dev-unlocked` TA vs Phase 1a V4 RPMB)
- **Signed TA**: `682 KiB` (`TA_FEATURES="experimental-suites,v25-dev-unlocked"`), SHA-256 `e05006f9c7926d26810762b44192aa678be2ebc45fed16566d0848cdf26204d9`
- **Result**: Against Phase 1a V4 RPMB (`write_counter=56`), V5 triggered F4 hard stop (`MixedLegacyV4`); all init, admin, pubkeys, and sign commands refused with `StorageError`.

### Phase 3b — Clean V5 `B0` Boot 1 (Including Live 3-Strike DPA Lockout & Reset Recovery)
- Rejected V4 `CMD_INIT` (`InvalidScheme`).
- Completed stepwise `BootSeal S1..S5` (`P1 -> P2 -> P3SwmPending -> P4BootSealBPending -> P5Sealed`) with 2-of-3 hybrid PQ admin governance (`v25_admin_nonce=13`, `admin_xmss_last_leaves=[13, 13, null]`).
- Verified `b=17..31` -> `CapacityExceeded` and `ERC-8517` path collision -> `PolicyViolation`.
- Exercised 4 concurrent slots:
  - **Slot 0**: pruned Validator `b=6` (`Mode::Orbit`), `80 B` EIP-8483 PoP (`pop_leaf=3`), native BLS + PQ coexistence, and `u32::MAX` leaf rejection.
  - **Slot 1**: pruned Builder `b=4`, `40 B` EIP-8483 PoP, `RotatePolicyV25`, **live 3-strike DPA lockout (`dpa_strikes: 0 -> 1 -> 2 -> 3` via invalid `Some(upper_path)` atomically persisted via `AnchorV5`, 4th valid request refused with `ValidatorLockedDpa`) -> M-of-N `ResetDpaLockout` -> 5th valid request signs & verifies XMSS signature (`"live_3strike_dpa_lockout_and_reset_recovery_verified": true`)**, and `DisableValidator` tombstone.
  - **Slot 2**: pruned Validator `b=4` (`Mode::Fixed`), `VoluntaryExit`.
  - **Slot 3**: live `b=32` streaming ceremony subchunks `0..2` + premature `PromoteProductionCeremony` refused.

### Phase 3c — Cold Reboot 1 -> Boot 2 (`write_counter=517`)
- Container destroyed (RAM and REE FS wiped); isolated RPMB preserved (`write_counter=517`).
- Slot 3 `b=32` ceremony resumed cleanly from RPMB (`subchunks 3..=4 -> next_subchunk=5`).
- Slot 1 tombstone and slashing replay protections persisted across reboot.
- Steady-state S-EL0 telemetry captured (`resident_heap=10,296 B`, `peak_heap=100,281 B`, `peak_stack=44,224 B`, `rpmb_delta=19`).
- Verified live `CMD_EIP8559_IMPORT_V25`, non-freezing export, and `--freeze-for-handover` (`AnchorV5.gen==0`, `ANCHOR_FLAG_REVOKED`, receipt `0x545a414e00000000000000004ca47e289b619d1edc7f14121f76ed829395766c3526df793fe9467d97ca937701000000`), with post-freeze signing immediately refused.

### Phase 3d — Cold Reboot 2 -> Boot 3 Revoked (`write_counter=604`)
- Confirmed permanent revocation across cold reboot: `boot_state="F3"`, `storage_fault="Some(RevokedTombstone)"`, all PQ, BLS, and admin commands permanently refused.

### Phase 1b & 2b — Reverse F4 Refusal Against V5 Operational RPMB (`write_counter=517`)
- Both default production TA (`TA_FEATURES=""`) and experimental-locked TA (`TA_FEATURES="experimental-suites"`) refused session open with `TEE_ERROR_STORAGE_NOT_AVAILABLE` (`0xF0100003`).

### Honest Physical Boundary (`b = 32` Full Ceremony in QEMU TCG)
Completing all `16,777,216` subchunks (`2^32` WOTS+C leaves) inside QEMU TCG takes days, and TA/core intentionally contain **zero dev/test backdoors** (no seed export, no ceremony fast-forward). Live QEMU now proves `b = 32` streaming subchunks `0..=4`, cold-reboot persistence/resumption, premature promotion refusal, **and** live 3-strike DPA lockout (`dpa_strikes == 3`, 4th valid rejected `ValidatorLockedDpa`) -> `ResetDpaLockout` -> 5th valid verified XMSS signing on Slot 1; the `b = 32` chunk-4095 tail -> `PromoteProductionCeremony` seed zeroing & power-loss idempotency -> 22-node `upper_path` signing -> signing at leaf `u32::MAX` path is verified zero-mock against identical `SignerEngine` / HTTP / CLI code in `tz-signer-core` (`v25_ceremony_signing`, `v25_p0_security`), `tz-signer-http` (`v25_witness_e2e`), and `tz-admin-cli` (`v25_hybrid_and_dpa`).

---

## 5. Dual Isolated 4-Artifact Source-Reproducible Reference Build (`v0.5.0-rc.1`, `TA_FEATURES=""`, `HARNESS_FEATURES=""`, Dev-Signed with `default_ta.pem` — NOT for Production Deployment)

> **Release & Production Signing Blockers**:
> 1. GitHub Pre-Release `v0.5.0-rc.1` is **source-only** (`assets = []`; no `default_ta.pem`-signed `.ta` or pre-built binary attachments are uploaded).
> 2. The checksums below are from a **Source-Reproducible Reference Build** dev-signed with OP-TEE `default_ta.pem` solely to verify reproducible compilation of the bare ELF payload (`ta_elf_sha256` / `ta_nosig_sha256` / `ta_shdr_digest`) and Normal World host binaries — **NEVER deploy `default_ta.pem`-signed TAs in production**.
> 3. Any production deployment MUST set `REQUIRE_PROD_TA_SIGN_KEY=1 TA_SIGN_KEY=<offline-hardware-protected-key.pem>` (fails closed with `exit 2` if unset or pointing to `default_ta.pem`) and disable `CFG_RPMB_TESTKEY` / `CFG_RPMB_WRITE_KEY` on fused Secure Boot hardware.

Reproducible 1-line reference build command (executed twice consecutively in clean isolated directories inside `arm-tz-eth-signer-optee:latest`, requiring zero external `leanVM` checkout; both temporary directories removed after byte-for-byte verification; `0` build-log hits and `0` `strings`/`readelf` symbols for `tz-v5`/`lean_xmss_v25`/`keccak256_v25` across all 4 artifacts):

```bash
OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh
```

| Artifact (Source-Reproducible Reference Build — Dev-Signed TA NOT for Production) | Size (Bytes) | SHA-256 | Notes |
|---|---:|---|---|
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (deterministic SHDR `digest`) | `632,216` total (`631,632` ELF) | `2ad7be7eccb8ee4db0abe74c187fb0c2e02e5d16412a874232f7b50f2e8a1714` | **100% reproducible** `SHA-256(shdr[0..20] \|\| shdr_bootstrap_ta[564..584] \|\| elf[584..])` (`ta_version=1`, `ta_features=<none>`, G1 zero V5/v25 deps, dev-signed reference only) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (deterministic stripped ELF payload) | `631,632` (`[584..632216)`) | `6fccecaaf0e533e1034abae89dfcb8fa2958dc6b9d9356fce20b3bdaeb0cfabb` | **100% reproducible** stripped AArch64 S-EL0 ELF payload (`ta_nosig_sha256` over `[0..52) \|\| [564..632216)` = `f53dc2a88a7f1e16c00b00bb4ce9fd671d79257e4ac9a6679bbe78fdcb36e0d1`; `0` V5/v25 strings & symbols) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (dev-signed `.ta` samples) | `632,216` | Build 1: `76728ed5b2f8b0c09cffb569e742b91dac977171104fbd94330deaf73db1d466`<br>Build 2: `3c564027bbbf08ebcf98d5608bdd16f67aba5e74c5f87672c1ce778bba3a91d1` | Dev-signed with OP-TEE `default_ta.pem` using `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256` (`0x70414930`, 32-byte random salt); only the `512`-byte RSA-4096 signature `[52..564)` varies across re-signs while all remaining `631,704` bytes are 100% byte-for-byte identical (`diff_bytes_outside_sig=0`). **DO NOT DEPLOY.** |
| `bin/tz-qemu-harness` | `791,376` | `17ec788d7c77e96e99140eaaa59ad708e23511078cb674685f3197890beae98a` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`HARNESS_FEATURES=""`, `0` V5/v25 strings & symbols) |
| `bin/tz-signer-http` | `5,190,032` | `76ca60e102ef7bbf5dbb8a3919e880d80af1faba12f85d32d6f4c72457e66e6f` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`--features optee`, `0` V5/v25 strings & symbols) |
| `bin/tz-admin-cli` | `3,610,720` | `173d1d242d50854e5b4eaef7e0d0af70c61feb974b75ebe97c9eedacab9d748d` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`--features optee`, `0600` `--*-file`/`--*-stdin` secrets, `0` V5/v25 strings & symbols) |

Independent 1-line verification command to extract and cross-check the deterministic SHDR `digest`, stripped ELF payload SHA-256, and signature-stripped SHA-256 from any freshly signed `.ta`:

```bash
python3 -c 'import hashlib,pathlib,struct,sys,uuid; d=pathlib.Path(sys.argv[1]).read_bytes(); m,t,n,a,hs,ss=struct.unpack("<IIIIHH",d[:20]); s,e=20+hs,20+hs+ss; bs,elf=d[e:e+20],d[e+20:]; dig=hashlib.sha256(d[:20]+bs+elf).digest(); ver=struct.unpack("<I",bs[16:20])[0]; assert m==0x4f545348 and t==1 and hs==32 and len(elf)==n and d[20:s]==dig; print(f"uuid={uuid.UUID(bytes=bs[:16])} ver={ver} algo=0x{a:08x} sig=[{s}..{e}) ({ss}B) shdr_digest={dig.hex()} elf_sha256={hashlib.sha256(elf).hexdigest()} elf_bytes={n} nosig_sha256={hashlib.sha256(d[:s]+d[e:]).hexdigest()} ta_bytes={len(d)}")' <path/to/7a519e32-1220-49f0-a831-012209abcdef.ta>
```

---

## 6. External Regex Secret Scanner False-Positive Waiver Table

The repository's fail-closed CI and audit gates (`.github/workflows/v5-ci.yml` and `scripts/v5_audit.ps1`) enforce these 4 hash-pinned ERC-2335 false-positive waivers and the immutable upstream ERC-2335 Markdown link exclusion against [`audit/scanner_waivers.json`](scanner_waivers.json) (any unwaived hit, hash drift, or stale waiver fails closed with exit `1`):

| # | Repository Path & Exact Line | Match Cause & Non-Secret Verification | Immutability / Retention Rationale | CI Verification & Waiver Status |
|---|---|---|---|---|
| 1 | `crates/tz-admin-cli/src/eip2335.rs:25` | Rust `DecryptedKeystore` struct field declaration for `secret_key` with type `Zeroizing<[u8; 32]>` matches generic key-value regex; contains no literal secret or credential. | Zeroizing struct definition used by zero-mock ERC-2335 keystore decryption tests; altering field/type breaks existing API contract. | `.github/workflows/v5-ci.yml` portable zero-secret scan **`0` hits**; formally waived for external regex secret scanners. |
| 2 | `crates/tz-admin-cli/src/eip2335.rs:139` | Rust `DecryptedKeystore` struct literal binding field `secret_key` to runtime local variable `sk_bytes` (`Zeroizing<[u8; 32]>`) matches generic key-value regex; contains no hardcoded secret. | ERC-2335 decryption return path directly exercised against official ERC-2335 specification test vectors. | `.github/workflows/v5-ci.yml` portable zero-secret scan **`0` hits**; formally waived for external regex secret scanners. |
| 3 | `test-vectors/eip2335/erc-2335.md:210` | Public official Ethereum ERC-2335 specification scrypt vector `Encoded Password` hex example (`0x7465737470617373776f7264f09f9491`, NFKD-encoded public sample passphrase); not a real credential. | Immutable upstream specification vector pinned by `test-vectors/MANIFEST.json` SHA-256 `c2eb0c9d06c403d73885299b33ae040fba1b71b5d8797ab3f6eac312ac216097` (`ethereum/ercs@be307c948f28897adb8f25afcc253c2c909de35d`). | `.github/workflows/v5-ci.yml` portable zero-secret scan **`0` hits**; formally waived for external regex secret scanners. |
| 4 | `test-vectors/eip2335/erc-2335.md:251` | Public official Ethereum ERC-2335 specification PBKDF2 vector `Encoded Password` hex example (`0x7465737470617373776f7264f09f9491`, NFKD-encoded public sample passphrase); not a real credential. | Immutable upstream specification vector pinned by `test-vectors/MANIFEST.json` SHA-256 `c2eb0c9d06c403d73885299b33ae040fba1b71b5d8797ab3f6eac312ac216097` (`ethereum/ercs@be307c948f28897adb8f25afcc253c2c909de35d`). | `.github/workflows/v5-ci.yml` portable zero-secret scan **`0` hits**; formally waived for external regex secret scanners. |

---

## 7. Production Release Guardrail (G6)

Per [`docs/ARCHITECTURE_V5.md`](../docs/ARCHITECTURE_V5.md) §1 & §7 (G6), `tz_v5::production_pq_enabled()` remains **`false`** and default TA builds ship with `TA_FEATURES=""` (BLS-only) until the target Ethereum consensus network freezes its fork table, EIP-8483 registration contract bytecode, and `leanXMSS` suite/leaf mapping, and physical hardware endurance/audit qualification is completed.
