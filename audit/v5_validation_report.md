# V5 Clean-Slate Post-Remediation Build, Host Gate & Live QEMU OP-TEE Validation Report

- **Repository**: `arm-tz-eth-signer-v5` (branch `feat/v5-clean-slate`, baseline `4d4047d`, Commits 1–8 `79f0fc5..e7c0dba` + Review Remediation & Closure Commits 9–11)
- **Validation Date**: `2026-12-21`
- **Upstream Pin**: `leanEthereum/leanVM` tag `bindings-v0.26.0` (`5693a0f899bf77f02e59c567e88c8ac22302555a`) / `ethereum/lean-xmss` (`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`, PR `#68` `pruning-160`)
- **Host Toolchain**: `rustc 1.96.0` on Windows PowerShell `5.1` (`RUSTFLAGS="-D warnings"`)
- **WSL / Docker Environment**: WSL Ubuntu + Docker image `arm-tz-eth-signer-optee:latest` (OP-TEE `4.11.0`, `CFG_RPMB_FS=y`, `CFG_REE_FS=n`) — executed directly from WSL repo mount with pure LF scripts (zero `/tmp` copy, zero external `leanVM` checkout)
- **Isolation Guarantee**: All QEMU acceptance runs (`CONTAINER_NAME=arm-tz-v5-accept`, `WORK_ROOT=/tmp/tz-v5-accept`) and 4-artifact Docker builds (`/tmp/tz-v5-prod-build`) used isolated scratch directories cleaned up after checksum capture. Production container `arm-tz-signer-qemu`, `$HOME/.cache/arm-tz-optee/out-v4`, and `$HOME/.cache/arm-tz-optee/rpmb_hw_v4/rpmb_state.bin` (`1,048,628` B, SHA-256 `9ebab3fa5630f6c4d8d44a141027594f7929701eeba42002a619176a5231105d`) were verified 100% unchanged BEFORE vs AFTER.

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
| 3 | **Supervisor Shell Suite & Dry-Run** | Direct WSL Ubuntu (pure LF via `.gitattributes`, zero `/tmp` copy) | `bash ./optee/scripts/test_run_v25_ceremony_supervisor.sh` + `verify_v5_p0_qemu.sh --dry-run` | `0` | **PASS** | `11 / 11` supervisor tests passed; `--dry-run` verified directly on repo mount. |
| 4 | **Live 3-Phase Isolated QEMU ARMv8 OP-TEE V5 Acceptance** | Direct WSL Ubuntu + Docker + QEMU ARMv8 OP-TEE `4.11.0` (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`) | `CONTAINER_NAME=arm-tz-v5-accept WORK_ROOT=/tmp/tz-v5-accept bash ./optee/scripts/verify_v5_p0_qemu.sh --isolated-rpmb /tmp/tz-v5-accept/isolated-rpmb/rpmb_state.bin --allow-reset-isolated` | `0` | **PASS** | All phases (`1a`, `2a`, `3a`, `3b`, `3c`, `3d`, `1b`, `2b`) passed end-to-end (`4m32s`), including live 3-strike DPA lockout -> `ValidatorLockedDpa` -> `ResetDpaLockout` -> verified XMSS sign (`"live_3strike_dpa_lockout_and_reset_recovery_verified": true`), zero TA/core backdoors, two cold reboots (`write_counter=56 -> 517 -> 604`). |
| 5 | **Isolated 4-Artifact Default Production Cross-Build** | Direct WSL Ubuntu + Docker (`TA_FEATURES=""`, zero external `leanVM`) | `OUT_DIR=/tmp/tz-v5-prod-build/out TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh` | `0` | **PASS** | All 4 AArch64 release artifacts compiled cleanly (`2m59s`, `0` warnings) without any external `$HOME/.cache/arm-tz-optee/leanVM` checkout; `/tmp/tz-v5-prod-build` removed after checksum capture. |
| 6 | **CI & Security Audit** | `.github/workflows/v5-ci.yml` + `secret_audit.py` + `git diff --check` | Windows (`pwsh` `v5_audit.ps1` + `v5_gate.ps1`) + Linux (G1 + `--all-targets` x3 + tests + supervisor + dry-run + portable zero-secret/path scan) | `0` (`diff`/CI scan) | **PASS (0 real secrets)** | `git diff --check 4d4047d..HEAD` exit `0`; `secret_audit.py` reports **`0` hits** across all files changed in `4d4047d..HEAD`; `secret_audit.py` raw repo-wide scan exits `1` solely due to `4` pre-existing untouched V4 baseline regex false positives (`crates/tz-admin-cli/src/eip2335.rs:25,139` and `test-vectors/eip2335/erc-2335.md:210,251`); the repo's self-contained portable CI scanner (`.github/workflows/v5-ci.yml`) reports **`0` hits** across all tracked files. |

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

### Phase 1a — Default Production TA (`TA_FEATURES=""`)
- **Signed TA**: `618 KiB`, SHA-256 `21eb6fa9a6afbf060a65943bf6891532a09c960b3df5c15f1c086a7f905e0777`
- **Result**: All `11 / 11` `CMD_*_V25` (`0x0009..=0x0013`) returned `InvalidFrame`; V4 BLS signing healthy (`write_counter=56`).

### Phase 2a — Experimental Locked TA (`TA_FEATURES="experimental-suites"`, `production_pq_enabled() == false`)
- **Signed TA**: `614 KiB`, SHA-256 `000f9a6af98ba15f79cc628055049fe1d98ad8166c3fe246f3204f63b1c0b5f6`
- **Result**: All `11 / 11` `CMD_*_V25` + `4` legacy PQ entrypoints returned `InvalidScheme`; V4 BLS healthy.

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

## 5. Isolated 4-Artifact Default Production Cross-Build (`TA_FEATURES=""`, Zero External `leanVM`)

Reproducible 1-line command (executed directly from WSL repo mount inside `arm-tz-eth-signer-optee:latest`, requiring zero external `$HOME/.cache/arm-tz-optee/leanVM` checkout; `/tmp/tz-v5-prod-build` removed after checksum capture):

```bash
OUT_DIR=/tmp/tz-v5-prod-build/out TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh
```

| Artifact | Size (Bytes) | SHA-256 | Notes |
|---|---:|---|---|
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (deterministic SHDR `digest`) | `632,216` total (`631,632` ELF) | `3696fa5c8590a95372ea47fd760167861e086b2a1fbfa7d5a308ddc9b56ebd61` | **100% reproducible** `SHA-256(shdr[0..20] \|\| shdr_bootstrap_ta[564..584] \|\| elf[584..])` (`ta_features=<none>`, G1 zero V5/v25 deps) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (deterministic stripped ELF payload) | `631,632` (`[584..632216)`) | `434bf51d085930de40c05c4298eaa4a0c91d873b1ca690ca1a5487ff0dc72bcd` | **100% reproducible** stripped AArch64 S-EL0 ELF payload (`ta_nosig_sha256` over `[0..52) \|\| [564..632216)` = `b5d8e87890ae089c2b27df3e7afae96e59f41628ab916994cdb24929d6103e1a`) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (signed `.ta` sample) | `632,216` | `7f3cd6b58584dfe535b0fa0559c8ddf26df83ea9f44413e638539ef9b611aee5` *(per-sign randomized)* | Signed with OP-TEE `sign_encrypt.py` `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256` (`0x70414930`, 32-byte random salt); only the `512`-byte RSA-4096 signature `[52..564)` varies across re-signs while all remaining `631,704` bytes are 100% byte-for-byte identical (`0` differing bytes outside `[52..564)` verified across consecutive independent builds). |
| `bin/tz-qemu-harness` | `1,250,128` | `4234799a4bef179dd0c78ecbe60b21131a56d2b109b9523de04bea838f4a4111` | **100% reproducible** AArch64 direct `/dev/tee0` verifier |
| `bin/tz-signer-http` | `5,190,032` | `4eb5895ad198e7b2b8525375dfb446ece070f5565d1986b1b899e9a65c9babbe` | **100% reproducible** AArch64 Normal World HTTP/mTLS daemon (`--features optee`) |
| `bin/tz-admin-cli` | `3,610,720` | `38e83ef18a576b6c8d53eb08bba7a80b28253a35abb309b03a8c66a36efd0e18` | **100% reproducible** AArch64 standalone admin CLI (`--features optee`, `0600` `--*-file`/`--*-stdin` secrets) |

Independent 1-line verification command to extract and cross-check the deterministic SHDR `digest`, stripped ELF payload SHA-256, and signature-stripped SHA-256 from any freshly signed `.ta`:

```bash
python3 -c 'import hashlib,pathlib,struct,sys,uuid; d=pathlib.Path(sys.argv[1]).read_bytes(); m,t,n,a,hs,ss=struct.unpack("<IIIIHH",d[:20]); s,e=20+hs,20+hs+ss; bs,elf=d[e:e+20],d[e+20:]; dig=hashlib.sha256(d[:20]+bs+elf).digest(); ver=struct.unpack("<I",bs[16:20])[0]; assert m==0x4f545348 and t==1 and hs==32 and len(elf)==n and d[20:s]==dig; print(f"uuid={uuid.UUID(bytes=bs[:16])} ver={ver} algo=0x{a:08x} sig=[{s}..{e}) ({ss}B) shdr_digest={dig.hex()} elf_sha256={hashlib.sha256(elf).hexdigest()} elf_bytes={n} nosig_sha256={hashlib.sha256(d[:s]+d[e:]).hexdigest()} ta_bytes={len(d)}")' <path/to/7a519e32-1220-49f0-a831-012209abcdef.ta>
```

---

## 6. Production Release Guardrail (G6)

Per [`docs/ARCHITECTURE_V5.md`](../docs/ARCHITECTURE_V5.md) §1 & §7 (G6), `tz_v5::production_pq_enabled()` remains **`false`** and default TA builds ship with `TA_FEATURES=""` (BLS-only) until the target Ethereum consensus network freezes its fork table, EIP-8483 registration contract bytecode, and `leanXMSS` suite/leaf mapping, and physical hardware endurance/audit qualification is completed.
