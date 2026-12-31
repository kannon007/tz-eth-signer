# V5 Clean-Slate Post-Remediation Build, Host Gate & Live QEMU OP-TEE Validation Report

- **Repository**: `tz-eth-signer` (`v0.5.0-rc.4` release-candidate codebase; V5 Clean-Slate stack including target-board-bound `TZ-EIP8559-TARGET-V5` `DeviceAttestKey` tombstone handover with `attest_schema_version = 2`, `--target-status-file` pre-SMC guard, TLA+/TLC formal verification in [`formal/`](../formal/README.md), Board C `v2`-only attestation + 3-shot hardware replay rejection, `HandoverLocked` refusal, `EmergencySkipAheadRecoverV25`, Rounds 2–7 P1/P2 hardening, and canonical EIP-8559 Draft v6 JSON; code frozen at Wave 1 commit `532690e5787e628cb600e5a7307d504ba5b7db9e`)
- **Validation Date**: `2026-12-28`
- **Upstream Pin**: `leanEthereum/leanVM` tag `bindings-v0.26.0` (`5693a0f899bf77f02e59c567e88c8ac22302555a`) / `ethereum/lean-xmss` (`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`, PR `#68` `pruning-160`)
- **Host Toolchain**: `rustc 1.96.0` on Windows PowerShell `5.1` (`RUSTFLAGS="-D warnings"`) and GitHub Actions (`windows-latest` + `ubuntu-latest`)
- **Containerized Cross-Build / QEMU Environment**: Docker image `arm-tz-eth-signer-optee:latest` — QEMU ARMv8 running real OP-TEE OS `4.11.0` S-EL0 TA calls over **file-backed emulated RPMB (`RPMB_EMU=1`, see `optee/Dockerfile:71, 106`; `CFG_RPMB_FS=y`, `CFG_REE_FS=n`)**, explicitly distinct from physical silicon / physical hardware eMMC RPMB — executed directly from repo mount with pure LF scripts (zero temporary source copy, zero external `leanVM` checkout)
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
| 11 | `1a8624d` | `Merge pull request #5 from kannon007/ci/v0.5.0-rc.1-auditable-waivers` (`v0.5.0-rc.1` `main` baseline) |
| 12 | `de4ff69` | `feat(v5): Wave 1 EIP-8559 v6 handover attestation, handover lock, and emergency skip-ahead` |
| 13 | `ecba3ec` | `feat(v5): Wave 2 TA/HTTP/CLI handover, EIP-8559 Draft v6 JSON, Hoodi vectors, and CI/audit gates` |
| 14 | `f0d0d28` | `feat(v5): Wave 3A QEMU Phase 3e Board A->B handover harness and 0.5.0-rc.2 version bump` |
| 15 | `2584447` | `docs(v5): sync v0.5.0-rc.2 handover, EIP-8559 Draft v6, telemetry, and 4-artifact checksums` |
| 16 | `e31d643` | `Merge pull request #6 from kannon007/feat/v0.5.0-rc.2-handover-eip8559-v6` |
| 17 | `14f967b` | `fix(v5): Round 2 audit hardening (P1-1..P1-6, P2-1)` |
| 18 | `7ef21e4` | `docs(v5): sync Round 2 metrics, hashes, operator runbook and release wording` |
| 19 | `1f891af` | `Merge pull request #7 from kannon007/fix/v0.5.0-rc.2-audit-r2` |
| 20 | `172227f` | `fix(v5): Round 3 audit hardening (P1-2A/B, P1-5, P1-7 CLI tests, P2-1)` |
| 21 | `e6a3fd0` | `docs(v5): sync Round 3 metrics, hashes, operator guide and .tzw5 facts` |
| 22 | `a9f352b` | `Merge pull request #8 from kannon007/fix/v0.5.0-rc.2-audit-r3` |
| 23 | `99157d9` | `fix(r4): panic-free CLI diag channel, GITHUB_BASE_REF diff range, and fatal QEMU ledger assertions` |
| 24 | `8bb44f7` | `docs(v5): sync Round 4 hashes, metrics, calibrated operator guide and test boundaries` |
| 25 | `d868a6a` | `Merge pull request #9 from kannon007/fix/v0.5.0-rc.2-audit-r4` |
| 26 | `be59ccd` | `Merge pull request #10 from kannon007/fix/v0.5.0-rc.2-audit-r5` (Round 5 P2-1..P2-4 hardening; 7 files inside `crates/tz-admin-cli/` + docs) |
| 27 | `2ad808f` | `Merge pull request #11 from kannon007/fix/v0.5.0-rc.2-audit-r6` (Round 6 P2-1/P2-3A/P2-3B hardening; 6 files inside `crates/tz-admin-cli/` + docs) |
| 28 | `fad1791` | `Merge pull request #12 from kannon007/fix/v0.5.0-rc.2-audit-r7` (`v0.5.0-rc.2` Round 7 P2-1 idempotent `<redacted-url>` closure) |
| 29 | `d849c9f` | `feat(v5): enforce target-board-bound handover transfer_id in tz-v5, wire, and core` (Wave 1 `v0.5.0-rc.3`) |
| 30 | `ba3b1f4` | `feat(v5-cli): enforce target-board-bound handover in tz-admin-cli, EIP-8559 v6 JSON, and Hoodi vector` (Wave 2 `v0.5.0-rc.3`) |
| 31 | `7473ba8` | `feat(v5-qemu): bump v0.5.0-rc.3 and add Board B preinit + Board C 3-shot replay QEMU acceptance` (Wave 3A `v0.5.0-rc.3`) |
| 32 | `d8a8967` | `Merge pull request #13 from kannon007/feat/v0.5.0-rc.3-target-board-binding` (`v0.5.0-rc.3` `main` baseline) |
| 33 | `532690e` | `feat(v5): bump handover schema v2, add --target-status-file guard, formal TLC models, and v0.5.0-rc.4 bump` (Wave 1 `v0.5.0-rc.4` frozen code commit) |

---

## 2. Executive Summary Matrix (`v0.5.0-rc.4` Baseline Snapshot)

| # | Validation Suite | Environment | Command | Exit | Verdict | Key Results |
|---|---|---|---|---:|---|---|
| 1 | **Expanded V5 Audit Script** | Windows PS 5.1 / `pwsh` (`RUSTFLAGS=-D warnings`) | `pwsh -NoProfile -File ./scripts/v5_audit.ps1` | `0` | **PASS** | `v0.5.0-rc.4` baseline: verifies all 8 `cargo tree` isolation profiles (`core`, `wire`, `http`, `cli`, `ta-default`, `ta-exp`, `ta-dev`, `qemu-default`), `production_pq_enabled() == false`, `TA_FEATURES="${TA_FEATURES:-}"`, `0` banned/prototype/panic/`unwrap_or(1)` (across all `crates/tz-admin-cli/src/**`)/plaintext secret CLI flag hits, `5/5` `test-vectors/MANIFEST.json` SHA-256 checksums, `18` repo docs (`61` links, `0` broken), and `319` tracked files (`0` unwaived hits, `4/4` waivers). |
| 2 | **Expanded V5 Host Gate (`v0.5.0-rc.4` baseline)** | Windows PS 5.1 / `pwsh` (`RUSTFLAGS=-D warnings`) | `pwsh -NoProfile -File ./scripts/v5_gate.ps1` | `0` | **PASS** | `v0.5.0-rc.4` baseline (`532690e`; superseded by `v0.6.0-dev` M1+M2 addendum below: `256` non-vendored `.rs` files, `max = 449`): `0` warnings; `--workspace --all-targets --locked` clean across all 3 feature profiles (`default`, `experimental-suites`, `experimental-suites,v25-dev-unlocked`); `229` non-vendored `.rs` files `<= 450` lines (`max = 448` in `crates/tz-signer-http/src/scheduler_batch.rs`); `0` `allow(dead_code)` in `src/`; `0` `#[ignore]`; `0` `eprint`/`eprintln` in `crates/tz-admin-cli/src/`; `0` personal paths; P2-1 committed-range `git diff --check` regression suite `5/5` temp-repo scenarios passed (including Scenario 5 invoking real script without `-BaseRefOverride` under `GITHUB_BASE_REF`); **`265` passed / `0` failed / `0` ignored** on Windows (and **`268`** across 3 profiles on Unix/Linux including the `#[cfg(unix)]` P2-2 diag-log permission/symlink test and Unix symlink/FIFO `--target-status-file` guards in `v25_rc4_handover_cli.rs`), adding `v25_rc4_handover_cli` (`attest_schema_version = 2` strict rejection + `--target-status-file` guard), `v5_target_board_binding`, and `v25_target_board_binding_cli` on top of `v5_round2_hardening`, `v5_round3_hardening`, `v25_round2_cli`, `v25_round3_cli`, and all 4 real OS subprocess suites (`v25_round4_cli_proc`..`v25_round7_cli_proc`: combined default `19` Win / `20` Unix, experimental/dev `21` Win / `22` Unix). |
| 3 | **Formal TLA+ / TLC Verification & Supervisor Shell Suite** | Java 21 + Git Bash / Linux (`formal/check.sh`, SHA-256-pinned `tla2tools.jar v1.7.4`) + Linux/WSL | `TLA2TOOLS_CACHE_DIR=~/.cache/tz-v5-formal bash ./formal/check.sh` + `bash ./optee/scripts/test_run_v25_ceremony_supervisor.sh` + `verify_v5_p0_qemu.sh --dry-run` | `0` | **PASS** | `formal/check.sh`: `6/6` TLC checks passed (`V5SingleBoard`: `exit 0`, `81` distinct states / `183` generated; `V5Handover`: `exit 0`, `402` distinct states / `1,508` generated; `4/4` planted-fault negative controls `Fault1_SignBeforeAnchor` -> `NoLeafReuse`, `Fault2_ReadbackFailStillSigns` -> `ReadbackFailNeverSignsAttestation`, `Fault3_SkipTargetOrV1Downgrade` -> `NoCrossBoardLeafReuse`, `Fault4_UnlockLockedWithoutTombstone` -> `NoSigningWhileHandoverLocked` all `exit 12`); `11 / 11` supervisor tests passed; `--dry-run` verified directly on repo mount. |
| 4 | **Live Isolated QEMU ARMv8 OP-TEE V5 Acceptance (Phase 1a..3e + Board B Pre-Init + Board C `v2`-Only & 3-Shot Replay + Bidirectional F4)** | Containerized QEMU ARMv8 running real OP-TEE OS `4.11.0` S-EL0 TA calls over file-backed emulated RPMB (`RPMB_EMU=1`, `optee/Dockerfile:71, 106`; `CFG_RPMB_FS=y`, `CFG_REE_FS=n`) — distinct from physical hardware eMMC RPMB | `CONTAINER_NAME=<isolated-container> WORK_ROOT=<isolated-work-root> bash ./optee/scripts/verify_v5_p0_qemu.sh --isolated-rpmb <isolated-rpmb-file> --allow-reset-isolated` | `0` | **PASS** | All phases (`1a`, `2a`, `3a`, `3b-pre`, `3b`, `3c`, `3d`, `3d-c`, `3e` + Board B cold reboot, `1b`, `2b`) passed end-to-end (`550s` / `9m10s`; physical silicon eMMC RPMB remains out-of-scope for host/QEMU CI), including `"schema_v2_attestation_verified_and_v1_rejected": true` (Board A real S-EL0 `handover_attestation_sig` verified `v2` `[2, 6, 1]` PASS and `v1` `[1, 6, 1]` FAIL), 3-board disjoint admin Ed25519 + leanXMSS key sets and fatal `AdminSigLedger` assertions (`v5-f4-refuse-v4-disk`: `4/4`, `v5-board-b-preinit`: `2/2`, `v5-boot1`: `39/39`, `v5-boot2`: `71/71`, `v5-boot3-revoked`: `73/73`, `v5-board-c-replay`: `83/83`, `v5-boot4-handover`: `107/107`, `v5-boot4-handover-reboot`: `107/107`; `"cross_board_admin_leaf_uniqueness_verified": true`), Builder duty isolation, live 3-strike DPA lockout/reset recovery, export target-binding negative checks (`0` writes), sole-active-slot Board A target-bound `F3` tombstone freeze (`device_attest_pk_a` `0x89212074...63a9`, `transfer_id` `0xeccfef96...2b81`), Board C (`device_attest_pk_c` `0xebc54f85...9e8e`) 3-shot hardware replay rejection (`PolicyViolation`/`PolicyViolation`/`InvalidSignature`, `manifest_gen 2 -> 2`, leaf 3 refused `ValidatorHandoverLocked`), resumed Board B (`device_attest_pk_b` `0x7729149e...3159`, NO wipe) 7 negatives rejected -> `UnlockedByTombstone` (Slot 0) & `UnlockedByEmergencySkip` (Slot 1), and 4 independent isolated emulated-RPMB disk `write_counter` traces: (1) Phase 3a legacy V4 disk `56 -> 57`; (2) Board A V5 disk `0 -> 517 -> 738 -> 739`; (3) Board C V5 disk `0 -> 145`; (4) Board B replacement V5 disk `0 -> 84 -> 275 -> 316`. |
| 5 | **Dual Isolated 4-Artifact Source-Reproducible Reference Build (`0.5.0-rc.4`)** | Containerized Option-B `:ro` cross-build (`TA_FEATURES=""`, `HARNESS_FEATURES=""`, `TA_VERSION=1`, `SOURCE_DATE_EPOCH=1700000000`, dev-signed with `default_ta.pem`, `212s` & `188s`, `0` network fetches, zero external `leanVM`) | `OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh` | `0` | **PASS** | Two consecutive clean AArch64 reference builds compiled with `0` warnings, `0` build-log / `strings` / `readelf -aW` hits scoped specifically to the V5 experimental pattern `tz-v5\|tz_v5\|lean_xmss_v25\|keccak256_v25\|DeviceAttest\|device_attest\|TZ-EIP8559-TARGET-V5` across all 4 default artifacts (`TOTAL_LEAKAGE_HITS=0`), and 100% byte-for-byte determinism (`diff_bytes_outside_sig=0`); `REQUIRE_PROD_TA_SIGN_KEY=1` verified `exit 2` across all 3 cases (unset `TA_SIGN_KEY`, `default_ta.pem`, and disguised byte-identical dev key); isolated build dirs removed after capture. |
| 6 | **5/5 CI, Standalone Python 3 Verifier, EIP-8559 `leafcheck.py` & Security Audit** | `.github/workflows/v5-ci.yml` (`5/5` jobs incl. `linux-formal-tlc`) + Python 3 + `leafcheck.py` + committed-range `git diff --check` | Windows (`pwsh` `v5_audit.ps1` + `v5_gate.ps1`) + Linux (G1 + `--all-targets` x3 + tests + supervisor + dry-run + portable zero-secret/path scan + `formal/check.sh`) + standalone Python 3 verifier + `leafcheck.py --json` on `test-vectors/eip8559/` | `0` (`0`/`0`/`0`/`1`) | **PASS (0 real secrets)** | Committed-range `git diff --check` exit `0`; `18` repo docs (`61` links, `0` broken); Hoodi `frozen_handover_v6.json` (`attest_schema_version = 2`, `target_device_pk = 0xb84db2b6...19db`, `transfer_id = 0xf76d7e13...57c1`) verified `exit 0` by standalone Python 3 verifier; `leafcheck.py --json` 4 groups: 3 single files `exit 0` (`findings=[]`, `notes=[]`, `not_read=[]`), directory `exit 1` (1 `old_history`, `notes=[]`, `not_read=[]`); repo's fail-closed CI scanner covers `319` tracked files and reports `0` unwaived hits with `4/4` hash-pinned ERC-2335 false-positive waivers verified (Section 6). |

---

## 3. Live Measured AArch64 OP-TEE S-EL0 Telemetry (`v0.5.0-rc.4`, Phase 3c)

Measured on live QEMU ARMv8 OP-TEE `4.11.0` (`12 MiB` S-EL0 TA heap, `256 KiB` S-EL0 TA stack) using `crates/tz-signer-ta/src/metrics_v5.rs` (`v25-dev-unlocked` `--wrap=memalign`/`--wrap=free` + AArch64 `sp` high-water sampling) and `crates/tz-signer-ta/src/rpmb_v5.rs` (exact 256-byte RPMB frame counter):

| Metric | Measured Value | Budget / Reference | Utilization |
|---|---:|---|---:|
| `resident_heap_bytes` | **`11,160` B** (`10.90 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.09%` |
| `peak_heap_bytes` | **`101,017` B** (`98.65 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.81%` |
| `peak_stack_bytes` | **`45,024` B** (`43.97 KiB`) | `256 KiB` S-EL0 TA stack (`< 64 KiB` target, `20,512 B` headroom) | `17.2%` |
| `last_batch_rpmb_write_delta` (PQ `CMD_SIGN_V25`) | **`19` frames** | `SWM_v5` (`4,105 B` = `17`) + `ManifestV5` (`208 B` = `1`) + `AnchorV5` (`48 B` = `1`) | Exact |
| `last_batch_rpmb_write_delta` (BLS `CMD_SIGN_BATCH`) | **`19` frames** | `SWM_v5` (`4,105 B` = `17`) + `ManifestV5` (`208 B` = `1`) + `AnchorV5` (`48 B` = `1`) | Exact |

---

## 4. Live Isolated QEMU ARMv8 OP-TEE Verification (`verify_v5_p0_qemu.sh`, Phase 1a..3e + Board B Pre-Init + Board C `v2`-Only & 3-Shot Replay + Bidirectional F4, `550s` / `9m10s`)

> [!NOTE]
> **`v0.6.0` (M1 + M2 + M3) Addendum**: Sections 1–4 below preserve the historical `v0.5.0-rc.4` (`532690e`) baseline report. The active **`v0.6.0`** codebase (M1 `5246ae8` + M2 `e1223df` + M3 `feat/v0.6-m3-subtraction-docs`, verified on live QEMU commit `09fda400df1120271199bafcee23f49c04b21d3c` / tree `6ad2a7d8492d5e32a60f12a1f2011581575a7147`) supersedes it with:
> - **Legacy V4 PQ Removal & 0 Git Dependencies**: Retired dead V4 PQ (`leanEthereum/leanVM` rev `28368657`, `CMD_EXPORT_PUBLIC_LEAVES`/`CMD_DERIVE_R0`/`CMD_FINALIZE_TREE`, `SCHEME_LEAN_XMSS`/`SCHEME_DUAL_BLS_XMSS`, `/api/v1/pq/*`, `.tzwt`/`.tzvr`), shrinking default AArch64 `.ta` by `-81,952 B` (`546,168 B` total / `545,584 B` ELF) while preserving Production BLS V4.1 (`SWM_V4_RECORD_SIZE = 84 B`, `TZV4` compat) and bidirectional F4 exclusion.
> - **V5 Clean-Slate Engine**: `V5_DATA_VERSION = 8`, `V25_CEREMONY_VERSION = 7`, **15** `CMD_*_V25` commands (`0x0009..=0x0017`), `TZ-SIGNER-ADMIN-V6`, 12/29 `EIP-8483` dual domains + `leanVRF` + Lido `LIP-46`, Izar 6 consensus duties (`compute_signing_root || [0u8; 8]`), native `ethereum/EIPs#13059` (`attest_schema_version = "1"`, `optee-rpmb-v5`) unified single/multi-slot freeze + F3 `0`-write `CMD_GET_FROZEN_BUNDLE_V25` re-export, **8/8** TLC formal checks (`V5SingleBoard` `209` states + `V5Handover` `11,970` states + 6 planted faults), **209** non-vendored `.rs` files (`max = 836 <= 850` lines), and **`298 / 298`** host tests passing across all 3 profiles.
> - **Live QEMU ARMv8 OP-TEE `4.11.0` (`RPMB_EMU=1`, `10m17s`, `exit 0`)**: Phases `1a..3g` + bidirectional F4 passed end-to-end, including Phase `1a`/`2a` rejection of removed legacy commands (`0x0005`/`0x0006`/`0x0008` -> `InvalidFrame`, `GenerateKey(0x0201)` -> `InvalidScheme`), Phase `3c` steady-state S-EL0 telemetry (`resident_heap = 13,144 B`, `peak_heap = 118,188 B`, `peak_stack = 50,544 B`, `rpmb_delta = 19`), Phase `3f` strict `delta == 0` F3 re-export (`374 -> 374 -> 374`) + `verify_eip8559_ext.py` 3-pin + pinned `leafcheck 0.6.0` (`keys=3 findings=0 not_read=0`), and Phase `3g` M2 live interop (`171` unique admin XMSS sigs).

### Phase 1a — V5 Default BLS-Only TA (`TA_FEATURES=""`)
- **Result**: All `15 / 15` `CMD_*_V25` (`0x0009..=0x0017`) returned `InvalidFrame`; default BLS-only signing healthy (`write_counter=56`).

### Phase 2a — Experimental Locked TA (`TA_FEATURES="experimental-suites"`, `production_pq_enabled() == false`)
- **Result**: All `15 / 15` `CMD_*_V25` (`0x0009..=0x0017`) + `4` legacy PQ entrypoints returned `InvalidScheme`; default BLS-only signing healthy.

### Phase 3a — Forward F4 Mutual Exclusion (`dev-unlocked` TA vs Phase 1a V4 RPMB)
- **Result**: Against Phase 1a legacy V4 RPMB disk (`write_counter = 56 -> 57` on F4 probe), V5 triggered F4 hard stop (`MixedLegacyV4`); all init, admin, pubkeys, and sign commands refused with `StorageError`; P2-2 fatal admin-XMSS ledger assertion `v5-f4-refuse-v4-disk`: **`4/4`**.

### Phase 3b-pre — Replacement Board B Pre-Initialization (`v5-board-b-preinit`, Independent Empty RPMB, `write_counter: 0 -> 84`)
- Booted clean Board B on its own isolated empty RPMB with an independent Board B admin key set (`v5-board-b-preinit` ledger: **`2/2`**), reaching `P5Sealed` and exposing hardware `device_attest_pk_b` (`0x7729149e9e491f7dd2e428bd17d2bc4f40d196d0a8a9d06cc3b3df2a2cb93159`) and `import_x25519_pk_b` before freezing Board A.

### Phase 3b — Clean V5 `B0` Boot 1 (Board A, Including Unique Admin XMSS Leaves, Builder Duty Isolation & Live 3-Strike DPA Lockout)
- Rejected V4 `CMD_INIT` (`InvalidScheme`).
- Completed stepwise `BootSeal S1..S5` (`P1 -> P2 -> P3SwmPending -> P4BootSealBPending -> P5Sealed`) with 2-of-3 hybrid PQ admin governance (`b=6`, unique monotonically advancing XMSS leaves per signed message, `v25_admin_nonce=13`, `admin_xmss_last_leaves=[17, 18, null]`, admin leaf replay rejected with `UnauthorizedAdmin`; P2-2 fatal ledger assertion `v5-boot1`: **`39/39`**).
- Verified `b=17..31` -> `CapacityExceeded` and `ERC-8517` path collision -> `PolicyViolation`.
- Exercised 4 concurrent slots:
  - **Slot 0**: pruned Validator `b=6` (`Mode::Orbit`), `80 B` EIP-8483 PoP (`pop_leaf=3`), native BLS + PQ coexistence, and `u32::MAX` leaf rejection.
  - **Slot 1**: pruned Builder `b=4`, `40 B` EIP-8483 PoP, Builder duty isolation (refuses `BlockProposal` and `Attestation` with `PolicyViolation` / `0` leaf burn; signs `VoluntaryExit` verified by `lean_xmss_v25::verify`), `RotatePolicyV25`, **live 3-strike DPA lockout (`dpa_strikes: 0 -> 1 -> 2 -> 3` via invalid `Some(upper_path)` atomically persisted via `AnchorV5`, 4th valid request refused with `ValidatorLockedDpa`) -> M-of-N `ResetDpaLockout` -> 5th valid request signs & verifies XMSS signature (`"live_3strike_dpa_lockout_and_reset_recovery_verified": true`)**, and `DisableValidator` tombstone.
  - **Slot 2**: pruned Validator `b=4` (`Mode::Fixed`), `VoluntaryExit`.
  - **Slot 3**: live `b=32` streaming ceremony subchunks `0..2` + premature `PromoteProductionCeremony` refused.

### Phase 3c — Cold Reboot 1 -> Boot 2 (`write_counter: 0 -> 517 -> 738`, Target-Board-Bound Freeze)
- Container destroyed (RAM and REE FS wiped); isolated RPMB preserved (`write_counter=517`).
- Slot 3 `b=32` ceremony resumed cleanly from RPMB (`subchunks 3..=4 -> next_subchunk=5`).
- Slot 1 tombstone and slashing replay protections persisted across reboot.
- Steady-state S-EL0 telemetry captured (`resident_heap=11,160 B`, `peak_heap=101,017 B`, `peak_stack=45,024 B`, `rpmb_delta=19`).
- Board A exposed `device_attest_pk_a` (`0x8921207445f5e39e0ed2bef82b834db2164bb6c8c309ec2c993a7c4c923163a9`) and `import_x25519_pk_a`.
- Verified live `CMD_EIP8559_IMPORT_V25`, active-slot non-frozen export refusal (`PolicyViolation`), 5 export target-binding negative checks (`0` RPMB writes, `manifest_gen` unchanged), disabled Builder Slot 1 non-frozen export (all 3 watermarks `None`), disabled Slot 0 non-frozen export, multi-active-slot `--freeze-for-handover` refusal (`PolicyViolation`, board remains `P5Sealed`) -> disable Slots 0 & 2 -> sole-active-slot Slot 4 target-bound `--freeze-for-handover --target-device-pk <pk_B>` (`target_nonce = 0x7e7e...7e7e`, TA-derived `transfer_id = 0xeccfef96ebdecc4a2eea355379ce2b8f452a46f6a01abd6c22e2a3f23a882b81`, `AnchorV5.gen==0`, `ANCHOR_FLAG_REVOKED`, 48-byte revocation receipt, and 64-byte Ed25519 `handover_attestation_sig`), with post-freeze signing immediately refused (`StorageError`; P2-2 fatal ledger assertion `v5-boot2`: **`71/71`**).

### Phase 3d — Cold Reboot 2 -> Boot 3 Revoked (`write_counter: 738 -> 739`)
- Confirmed permanent revocation across cold reboot: `boot_state="F3"`, `storage_fault="Some(RevokedTombstone)"`, all PQ, BLS, and admin commands permanently refused; P2-2 fatal ledger assertion `v5-boot3-revoked`: **`73/73`**.

### Phase 3d-c — Third Board C Schema v2-Only Verification & 3-Shot Hardware Replay Rejection (`v5-board-c-replay`, Independent Empty RPMB, `write_counter: 0 -> 145`)
- Verified Board A's real S-EL0 `handover_attestation_sig` passes on `v2` (`[2, 6, 1]`) and fails on `v1` (`[1, 6, 1]`) (`"schema_v2_attestation_verified_and_v1_rejected": true`).
- Booted independent third Board C with a pairwise-disjoint Board C admin key set (`device_attest_pk_c` `0xebc54f85e0204e339ab51e22188b23a7dacbf52715fef58721a0813196d29e8e`, 3-board `AdminSigLedger`: **`83/83`**), imported the identical validator seed into Slot 0 with `expected_source_device_pk = pk_A` (`HandoverLocked`), and executed 3 hardware replay attacks against the live OP-TEE TA:
  - **Shot A** (untouched Board B frozen bundle): rejected with **`PolicyViolation`**.
  - **Shot B** (forged `transfer_id(pk_C, nonce)` + original `revocation_receipt`): rejected with **`PolicyViolation`**.
  - **Shot C** (forged `transfer_id` + recomputed `revocation_receipt` + original `handover_attestation_sig`): rejected with **`InvalidSignature`**.
- Verified `manifest_gen` stayed `2 -> 2` (`0` RPMB writes across all 3 replay shots), Slot 0 remained `HandoverLocked`, and leaf `3` signing was refused with `ValidatorHandoverLocked`.

### Phase 3e — Resumed Pre-Initialized Board B (`v5-boot4-handover` via `resume_phase_rpmb`, NO Wipe + Cold Reboot, `write_counter: 84 -> 275 -> 316`)
- Resumed pre-initialized Board B from Phase 3b-pre **without wiping** (`resume_phase_rpmb`), preserving hardware `device_attest_pk_b` (`0x7729149e...3159` distinct from `pk_A` and `pk_C`) with fatal 3-board cross-board admin leaf uniqueness ledger assertions (`"cross_board_admin_leaf_uniqueness_verified": true`, `v5-boot4-handover`: **`107/107`**).
- **Slot 0 (Target-Bound Tombstone Handover)**: `ImportValidatorV25` started `HandoverLocked` and refused signing (`ValidatorHandoverLocked`); 7 negative handover/target-binding tests were rejected (`0` RPMB writes); valid Board A target-bound tombstone unlocked Slot 0 (`UnlockedByTombstone`), rejected old leaves `[1, 2]` (`LeafReuseViolation`), and signed & verified fresh leaf `3`.
- **Slot 1 (Dead-Board Emergency Recovery)**: `EmergencySkipAheadRecoverV25` rejected empty skip range, unlocked Slot 1 with `[0, 7]` (`UnlockedByEmergencySkip`), rejected skipped leaf `7`, and signed & verified fresh leaf `8`.
- **Board B Cold Reboot (`write_counter: 275 -> 316`)**: Container destroyed (RAM + REE FS wiped); preserved Board B RPMB booted into `P5Sealed`, persisted `UnlockedByTombstone` (rejected `[2, 3]`, signed `4`) and `UnlockedByEmergencySkip` (rejected `[7, 8]`, signed `9`); P2-2 fatal ledger assertion `v5-boot4-handover-reboot`: **`107/107`**.

### Phase 1b & 2b — Reverse F4 Refusal Against V5 Operational RPMB (`write_counter=517`)
- Both default production TA (`TA_FEATURES=""`) and experimental-locked TA (`TA_FEATURES="experimental-suites"`) refused session open with `TEE_ERROR_STORAGE_NOT_AVAILABLE` (`0xF0100003`).

### Honest Physical & Test-Layer Boundaries (`b = 32` Ceremony & Host vs. Subprocess vs. QEMU)
- **Full `b = 32` Ceremony in QEMU TCG**: Completing all `16,777,216` subchunks (`2^32` WOTS+C leaves) inside QEMU TCG takes days, and TA/core intentionally contain **zero dev/test backdoors** (no seed export, no ceremony fast-forward). Live QEMU proves `b = 32` streaming subchunks `0..=4`, cold-reboot persistence/resumption, premature promotion refusal, live 3-strike DPA lockout/reset recovery on Slot 1, Board C 3-shot hardware replay rejection, and full Board B pre-init -> target-bound Board A -> resumed Board B tombstone & emergency skip-ahead handover with cold reboot; the `b = 32` chunk-4095 tail -> `PromoteProductionCeremony` seed zeroing & power-loss idempotency -> 22-node `upper_path` signing -> signing at leaf `u32::MAX` path is verified zero-mock against identical `SignerEngine` / HTTP / CLI code in `tz-signer-core` (`v25_ceremony_signing`, `v25_p0_security`), `tz-signer-http` (`v25_witness_e2e`), and `tz-admin-cli` (`v25_hybrid_and_dpa`).
- **Host vs. OS Subprocess vs. Live QEMU Boundaries**:
  - `v25_round3_cli`, `v5_target_board_binding`, and `v25_target_board_binding_cli` verify empty-board default-parameter (`--max-epoch 100000`) handover, emergency recovery, target-board-bound export/import + Board C 3-shot replay rejection, and **post-hardware-freeze double failure** (file write fail + `stderr` write/flush fail -> `F3(RevokedTombstone)` + `v25-emergency-recover`) at **host-level** (`tz-admin-cli` -> `SignerEngine` backed by in-memory `MemoryStorage`).
  - `v25_round4_cli_proc`..`v25_round7_cli_proc` verify OS-level broken-`stderr` fallback (`std::io::pipe()` -> runtime exit `3` + structured `stdout` / `TZ_ADMIN_CLI_DIAG_LOG` diagnostics), fail-closed RFC 3986 3-channel URL redaction into single canonical mathematically idempotent `<redacted-url>`, dedicated `clap` usage classification (`error_code=cli_usage_error category=cli_usage`, exit `2`), paired control vs broken-`stderr` `skip-ahead-recover` checked warning, and `TZ_ADMIN_CLI_DIAG_LOG` permission/symlink boundaries (`0o600` allowed, `0o644`/symlinks rejected).
  - End-to-end Secure World execution in **QEMU ARMv8 running real OP-TEE OS `4.11.0` S-EL0 TA calls over file-backed emulated RPMB (`RPMB_EMU=1`, see `optee/Dockerfile:71, 106`; `CFG_RPMB_FS=y`, `CFG_REE_FS=n`)** — explicitly distinct from physical silicon / physical hardware eMMC RPMB — is verified on `v0.5.0-rc.4` by the isolated Live QEMU acceptance suite (`optee/scripts/verify_v5_p0_qemu.sh` Phase `1a..3e` + Board B pre-init + Board C `v2`-only attestation & 3-shot replay + bidirectional F4, `550s`, `exit 0`; physical silicon eMMC RPMB remains out-of-scope for host/QEMU CI).

---

## 5. Dual Isolated 4-Artifact Source-Reproducible Reference Build (`v0.6.0`, `TA_FEATURES=""`, `HARNESS_FEATURES=""`, Dev-Signed with `default_ta.pem` — NOT for Production Deployment)

> **Release & Production Signing Blockers**:
> 1. The `v0.6.0` release line follows a **source-only release policy** (`assets = []`; no `default_ta.pem`-signed `.ta` or pre-built binary attachments are distributed).
> 2. The checksums below are from a **Source-Reproducible Reference Build** dev-signed with OP-TEE `default_ta.pem` solely to verify reproducible compilation of the bare ELF payload (`ta_elf_sha256` / `ta_nosig_sha256` / `ta_shdr_digest`) and Normal World host binaries — **NEVER deploy `default_ta.pem`-signed TAs in production**.
> 3. Any production deployment MUST set `REQUIRE_PROD_TA_SIGN_KEY=1 TA_SIGN_KEY=<offline-hardware-protected-key.pem>` (verified fail-closed with `exit 2` when `TA_SIGN_KEY` is unset, missing, `default_ta.pem`, or a disguised byte-identical dev key) and disable `CFG_RPMB_TESTKEY` / `CFG_RPMB_WRITE_KEY` on fused Secure Boot hardware.

Reproducible 1-line reference build command (executed twice consecutively in clean isolated Option-B `:ro` directories inside `arm-tz-eth-signer-optee:latest`, `TA_VERSION=1`, `SOURCE_DATE_EPOCH=1700000000`, `145s` & `141s`, `0` network fetches, **0 Git dependencies**; both temporary directories removed after byte-for-byte verification; **`TOTAL_G1_HITS=0`**, **`TOTAL_DEAD_HITS=0`**, **`BUILD_LOG_LEAK_HITS=0`** across `strings`, `readelf -aW`, and build logs for both the V5 experimental pattern `tz-v5|tz_v5|lean_xmss_v25|keccak256_v25|DeviceAttest|device_attest|TZ-EIP8559-TARGET-V5` and retired legacy V4 PQ symbols):

```bash
OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> TA_FEATURES="" HARNESS_FEATURES="" TA_VERSION=1 SOURCE_DATE_EPOCH=1700000000 BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh
```

| Artifact (Source-Reproducible Reference Build — Dev-Signed TA NOT for Production) | Size (Bytes) | SHA-256 | Notes (G1 V5 Leak = `0` & Dead Legacy V4 PQ = `0`) |
|---|---:|---|---|
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (deterministic SHDR `digest`) | `546,168` total (`545,584` ELF) | `e7ad721a1bddc433e3bda08c9a4a5a18cd48a632037279374fc36eb13735b22c` | **100% reproducible** `SHA-256(shdr[0..20] \|\| shdr_bootstrap_ta[564..584] \|\| elf[584..])` (`ta_version=1`, `ta_features=<none>`, `0` G1/dead-symbol hits, dev-signed reference only) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (deterministic stripped ELF payload) | `545,584` (`[584..546168)`) | `27ce2ee49211d42e412f709505ad60a4209fba63dd76e26c669e0b73f9e520dd` | **100% reproducible** stripped AArch64 S-EL0 ELF payload (`ta_nosig_sha256` over `[0..52) \|\| [564..546168)` = `7c70d9274bf00ac797d50de62fa62f9ceb966ba1abf27f0a7420777c8161b7ee`; `0` hits in `strings`/`readelf -aW`/build logs) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (dev-signed `.ta` RSASSA-PSS behavior) | `546,168` | Random-salt `[52..564)` only (`diff_bytes_outside_sig=0`) | Dev-signed with OP-TEE `default_ta.pem` using `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256` (`0x70414930`, 32-byte random salt); only the `512`-byte RSA-4096 signature `[52..564)` varies across re-signs while all remaining `545,656` bytes are 100% byte-for-byte identical (`diff_bytes_outside_sig=0`). **DO NOT DEPLOY.** |
| `bin/tz-qemu-harness` | `660,304` | `4c90555e626689f7f2c8686511663c2658b114f9b90f397de0704cef9db23c71` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`HARNESS_FEATURES=""`, `0` G1/dead-symbol hits) |
| `bin/tz-signer-http` | `4,796,816` | `a121c831f3140c762d1dbd133d047bd6c691c6827cc1734a5434a812620ed3cf` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`--features optee`, `0` G1/dead-symbol hits) |
| `bin/tz-admin-cli` | `3,348,288` | `12cc83a0547d09e0de85f54f7f5deb39de772dd7dca4f34c342219c16881571d` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`--features optee`, `0600` `--*-file`/`--*-stdin` secrets, `0` G1/dead-symbol hits) |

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
