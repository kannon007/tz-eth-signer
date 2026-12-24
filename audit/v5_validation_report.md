# V5 Clean-Slate Post-Remediation Build, Host Gate & Live QEMU OP-TEE Validation Report

- **Repository**: `tz-eth-signer` (`v0.5.0-rc.2` release-candidate codebase; V5 Clean-Slate stack including `DeviceAttestKey` tombstone handover, `HandoverLocked` refusal, `EmergencySkipAheadRecoverV25`, Round 2, Round 3, Round 4, Round 5, Round 6 & Round 7 P1/P2 hardening frozen at code commit `21210d9acfe2df7bd6d1c03305b25a5e58ed00e0`, and canonical EIP-8559 Draft v6 JSON)
- **Validation Date**: `2026-12-24`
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
| 28 | `21210d9a` | `fix(tz-admin-cli): make URL redaction idempotent (<redacted-url>) and close apostrophe/schemeless/digit-scheme gaps (R7 P2-1)` (frozen Round 7 code commit; 6 files inside `crates/tz-admin-cli/` only) |

---

## 2. Executive Summary Matrix

| # | Validation Suite | Environment | Command | Exit | Verdict | Key Results |
|---|---|---|---|---:|---|---|
| 1 | **Expanded V5 Audit Script** | Windows PS 5.1 (`RUSTFLAGS=-D warnings`) | `powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_audit.ps1` | `0` | **PASS** | Verifies all 8 `cargo tree` isolation profiles (`core`, `wire`, `http`, `cli`, `ta-default`, `ta-exp`, `ta-dev`, `qemu-default`), `production_pq_enabled() == false`, `TA_FEATURES="${TA_FEATURES:-}"`, `0` banned/prototype/panic/`unwrap_or(1)` (across all `crates/tz-admin-cli/src/**`)/plaintext secret CLI flag hits, and `5/5` `test-vectors/MANIFEST.json` SHA-256 checksums. |
| 2 | **Expanded V5 Host Gate** | Windows PS 5.1 (`RUSTFLAGS=-D warnings`) | `powershell -NoProfile -ExecutionPolicy Bypass -File ./scripts/v5_gate.ps1` | `0` | **PASS** | `0` warnings; `--workspace --all-targets --locked` clean across all 3 feature profiles (`default`, `experimental-suites`, `experimental-suites,v25-dev-unlocked`); `225` `.rs` files `<= 450` lines (`max = 448` in `crates/tz-signer-http/src/scheduler_batch.rs`); `0` `allow(dead_code)` in `src/`; `0` `#[ignore]`; `0` `eprint`/`eprintln` in `crates/tz-admin-cli/src/`; `0` personal paths; P2-1 committed-range `git diff --check` regression suite `5/5` temp-repo scenarios passed (including Scenario 5 invoking real script without `-BaseRefOverride` under `GITHUB_BASE_REF`); **`256` passed / `0` failed / `0` ignored** on Windows (and **`259`** across 3 profiles on Unix/Linux including the `#[cfg(unix)]` P2-2 diag-log permission/symlink test): `v5_round2_hardening` (5), `v5_round3_hardening` (2), `v25_round2_cli` (2), `v25_round3_cli` (3 host-level incl. post-hardware-freeze double-failure fault-injection), `v25_round4_cli_proc.rs` (default `4` [`3` real OS subprocess (`2` broken-`stderr`, `1` intact-`stderr`) + `1` in-process unit]; `experimental-suites`/`v25-dev-unlocked` `5` [`4` real OS subprocess (`3` broken-`stderr`, `1` intact-`stderr`) + `1` in-process unit]), `v25_round5_cli_proc.rs` (Windows `7` [`5` real OS subprocess (`4` broken-`stderr`, `1` intact-`stderr`) + `2` in-process unit]; Unix/Linux `8` [`6` real OS subprocess (`5` broken-`stderr` incl. `#[cfg(unix)]` test rejecting `0o644`/symlink and allowing `0o600`, `1` intact-`stderr`) + `2` in-process unit]), `v25_round6_cli_proc.rs` (default `5` [`3` real OS subprocess (`1` exact-`assert_eq!` 4-variant x 3-channel URL redaction = 12 spawns [8 broken-`stderr`, 4 intact-`stderr`] + `1` broken-`stderr` `skip-ahead-recover` + `1` intact-`stderr` control) + `2` in-process unit]; `experimental-suites`/`v25-dev-unlocked` `6` [`4` real OS subprocess (adds broken-`stderr` `v25-emergency-recover` missing-args `clap` exit-`2` `cli_usage` test) + `2` in-process unit]), and `v25_round7_cli_proc.rs` (all 3 profiles `3/3/3` [`2` real OS subprocess (7 `--http-url` edge variants x 3 channels = 21 exact-`assert_eq!` spawns covering apostrophe `'`, schemeless URLs, digit-leading schemes `1http://`/`99://`, and single-`<redacted-url>` idempotence + 3 `clap` usage-error URL variants x 3 channels = 9 exact-`assert_eq!` spawns) + `1` mathematical idempotence & `sanitize_url_arg` in-process unit]; combined across all 4 proc suites: default `19` Win / `20` Unix [`13`/`14` subprocess tests, `6` unit tests]; `experimental-suites` & `v25-dev-unlocked` `21` Win / `22` Unix [`15`/`16` subprocess tests, `6` unit tests]). |
| 3 | **Supervisor Shell Suite & Dry-Run** | Direct Linux/WSL (pure LF via `.gitattributes`, zero source copy) | `bash ./optee/scripts/test_run_v25_ceremony_supervisor.sh` + `verify_v5_p0_qemu.sh --dry-run` | `0` | **PASS** | `11 / 11` supervisor tests passed; `--dry-run` verified directly on repo mount. |
| 4 | **Live Isolated QEMU ARMv8 OP-TEE V5 Acceptance (Phase 1a..3e + Bidirectional F4)** | Containerized QEMU ARMv8 running real OP-TEE OS `4.11.0` S-EL0 TA calls over file-backed emulated RPMB (`RPMB_EMU=1`, `optee/Dockerfile:71, 106`; `CFG_RPMB_FS=y`, `CFG_REE_FS=n`) — distinct from physical hardware eMMC RPMB | `CONTAINER_NAME=<isolated-container> WORK_ROOT=<isolated-work-root> bash ./optee/scripts/verify_v5_p0_qemu.sh --isolated-rpmb <isolated-rpmb-file>` | `0` | **PASS** | All phases (`1a`, `2a`, `3a`, `3b`, `3c`, `3d`, `3e` + Board B cold reboot, `1b`, `2b`) passed end-to-end (`358s` / `5m58s`; captured at Round 4 `99157d94` and not re-run in Rounds 5–7 because Rounds 5–7 modified only `crates/tz-admin-cli/` + docs with zero edits to TA/core/wire/http/QEMU harness; physical silicon eMMC RPMB remains out-of-scope for host/QEMU CI), including P1-5 disjoint Board A vs Board B admin Ed25519 + leanXMSS key sets and P2-2 fatal cross-board admin XMSS leaf uniqueness ledger assertions (`v5-f4-refuse-v4-disk`: `4/4`, `v5-boot1`: `39/39`, `v5-boot2`: `59/59`, `v5-boot3-revoked`: `61/61`, `v5-boot4-handover`: `79/79`, `v5-boot4-handover-reboot`: `79/79`; `"cross_board_admin_leaf_uniqueness_verified": true`), Builder duty isolation, live 3-strike DPA lockout/reset recovery, active-slot non-frozen export refusal, multi-active-slot freeze refusal, sole-active-slot Board A `F3` tombstone freeze with 64 B `DeviceAttest` Ed25519 proof (`device_attest_pk_a` `0xbc5364d9...1853`), Board B (`device_attest_pk_b` `0x1fffc386...941c`) `HandoverLocked` refusal -> `UnlockedByTombstone` (Slot 0) & `UnlockedByEmergencySkip` (Slot 1), and 3 independent isolated emulated-RPMB disk `write_counter` traces: (1) Phase 3a legacy V4 disk `56` (`-> 57` on F4 probe); (2) Board A V5 disk (Phase 3b -> 3c -> 3d) `0 -> 517 -> 738`; (3) Board B replacement V5 disk (Phase 3e -> cold reboot) `0 -> 274 -> 315`. |
| 5 | **Dual Isolated 4-Artifact Source-Reproducible Reference Build (`0.5.0-rc.2`)** | Containerized Option-B `:ro` cross-build (`TA_FEATURES=""`, `HARNESS_FEATURES=""`, `TA_VERSION=1`, `SOURCE_DATE_EPOCH=1700000000`, dev-signed with `default_ta.pem`, `273s` & `253s`, `0` network fetches, zero external `leanVM`) | `OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh` | `0` | **PASS** | Two consecutive clean AArch64 reference builds compiled with `0` warnings, `0` build-log / `strings` / `readelf -aW` hits scoped specifically to the V5 experimental pattern `tz-v5\|tz_v5\|lean_xmss_v25\|keccak256_v25\|DeviceAttest\|device_attest` across all 4 default artifacts (container & host), and 100% byte-for-byte determinism (`diff_bytes_outside_sig=0`); `REQUIRE_PROD_TA_SIGN_KEY=1` verified `exit 2` across all 3 cases (unset `TA_SIGN_KEY`, `default_ta.pem`, and disguised byte-identical dev key); isolated build dirs removed after capture. |
| 6 | **CI, EIP-8559 `leafcheck.py` & Security Audit** | `.github/workflows/v5-ci.yml` + `leafcheck.py` + committed-range `git diff --check` | Windows (`pwsh` `v5_audit.ps1` + `v5_gate.ps1`) + Linux (G1 + `--all-targets` x3 + tests + supervisor + dry-run + portable zero-secret/path scan) + `leafcheck.py --json` on `test-vectors/eip8559/` | `0` (`0`/`0`/`0`/`1`) | **PASS (0 real secrets)** | Committed-range `git diff --check` exit `0`; `17` repo docs (`44` links, `0` broken); canonical EIP-8559 Draft v6 Hoodi vectors cross-verified with `leafcheck.py --json` (`frozen_handover_v6.json` exit `0`, `earlier_unfrozen_v6.json` exit `0`, `builder_stopped_v6.json` exit `0`, directory exit `1` with exactly 1 `old_history`); repo's fail-closed CI scanner covers `305` tracked files and reports `0` unwaived hits with `4/4` hash-pinned ERC-2335 false-positive waivers verified (Section 6). |

---

## 3. Live Measured AArch64 OP-TEE S-EL0 Telemetry (`v0.5.0-rc.2`, Phase 3c)

Measured on live QEMU ARMv8 OP-TEE `4.11.0` (`12 MiB` S-EL0 TA heap, `256 KiB` S-EL0 TA stack) using `crates/tz-signer-ta/src/metrics_v5.rs` (`v25-dev-unlocked` `--wrap=memalign`/`--wrap=free` + AArch64 `sp` high-water sampling) and `crates/tz-signer-ta/src/rpmb_v5.rs` (exact 256-byte RPMB frame counter):

| Metric | Measured Value | Budget / Reference | Utilization |
|---|---:|---|---:|
| `resident_heap_bytes` | **`11,160` B** (`10.90 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.09%` |
| `peak_heap_bytes` | **`101,017` B** (`98.65 KiB`) | `12 MiB` S-EL0 TA heap | `< 0.81%` |
| `peak_stack_bytes` | **`44,912` B** (`43.86 KiB`) | `256 KiB` S-EL0 TA stack (`< 64 KiB` target, `20,624 B` headroom) | `17.1%` |
| `last_batch_rpmb_write_delta` (PQ `CMD_SIGN_V25`) | **`19` frames** | `SWM_v5` (`4,105 B` = `17`) + `ManifestV5` (`208 B` = `1`) + `AnchorV5` (`48 B` = `1`) | Exact |
| `last_batch_rpmb_write_delta` (BLS `CMD_SIGN_BATCH`) | **`19` frames** | `SWM_v5` (`4,105 B` = `17`) + `ManifestV5` (`208 B` = `1`) + `AnchorV5` (`48 B` = `1`) | Exact |

---

## 4. Live Isolated QEMU ARMv8 OP-TEE Verification (`verify_v5_p0_qemu.sh`, Phase 1a..3e + Bidirectional F4, `358s` / `5m58s`)

### Phase 1a — V5 Default BLS-Only TA (`TA_FEATURES=""`)
- **Deterministic TA ELF**: `627,536 B`, `ta_shdr_digest` `0d47fb51e3bcfb6fb80e56997c3af1634a5571f86b135f2b1bce39e45f54987d`, `ta_elf_sha256` `5ee4d21e3e8e26f48c4b5f99e3e6a7dee9c5bba99d28355741b9eab6e6eeb86c`
- **Result**: All `11 / 11` `CMD_*_V25` (`0x0009..=0x0013`) returned `InvalidFrame`; default BLS-only signing healthy (`write_counter=56`).

### Phase 2a — Experimental Locked TA (`TA_FEATURES="experimental-suites"`, `production_pq_enabled() == false`)
- **Deterministic TA ELF**: `631,632 B`, `ta_shdr_digest` `b546c9c1fcda1fdf26ffda639d50c087e383806274a9f21e8d120423503fc171`, `ta_elf_sha256` `0f2c98417aee8fd878ca2bc2e9b20aa45c039f288e38eb6eedb27858f37a1042`
- **Result**: All `11 / 11` `CMD_*_V25` + `4` legacy PQ entrypoints returned `InvalidScheme`; default BLS-only signing healthy.

### Phase 3a — Forward F4 Mutual Exclusion (`dev-unlocked` TA vs Phase 1a V4 RPMB)
- **Deterministic TA ELF**: `750,176 B` (`TA_FEATURES="experimental-suites,v25-dev-unlocked"`), `ta_shdr_digest` `a23f89a0565339363176fb2bfb6f143b75e9a141c05e87bccc6407238168c746`, `ta_elf_sha256` `77f4cb138eef21a896aa416abf31319e7edf3a24c3d3f783f49c2d6496083190`, `ta_nosig_sha256` `cf53c7205c779ccee08378a49378eeff8e766fed9bb9d5ed1dfd343e2b3ac73e`
- **Result**: Against Phase 1a legacy V4 RPMB disk (`write_counter = 56 -> 57` on F4 probe), V5 triggered F4 hard stop (`MixedLegacyV4`); all init, admin, pubkeys, and sign commands refused with `StorageError`; P2-2 fatal admin-XMSS ledger assertion `v5-f4-refuse-v4-disk`: **`4/4`**.

### Phase 3b — Clean V5 `B0` Boot 1 (Including Unique Admin XMSS Leaves, Builder Duty Isolation & Live 3-Strike DPA Lockout)
- Rejected V4 `CMD_INIT` (`InvalidScheme`).
- Completed stepwise `BootSeal S1..S5` (`P1 -> P2 -> P3SwmPending -> P4BootSealBPending -> P5Sealed`) with 2-of-3 hybrid PQ admin governance (`b=6`, unique monotonically advancing XMSS leaves per signed message, `v25_admin_nonce=13`, `admin_xmss_last_leaves=[17, 18, null]`, admin leaf replay rejected with `UnauthorizedAdmin`; P2-2 fatal ledger assertion `v5-boot1`: **`39/39`**).
- Verified `b=17..31` -> `CapacityExceeded` and `ERC-8517` path collision -> `PolicyViolation`.
- Exercised 4 concurrent slots:
  - **Slot 0**: pruned Validator `b=6` (`Mode::Orbit`), `80 B` EIP-8483 PoP (`pop_leaf=3`), native BLS + PQ coexistence, and `u32::MAX` leaf rejection.
  - **Slot 1**: pruned Builder `b=4`, `40 B` EIP-8483 PoP, Builder duty isolation (refuses `BlockProposal` and `Attestation` with `PolicyViolation` / `0` leaf burn; signs `VoluntaryExit` verified by `lean_xmss_v25::verify`), `RotatePolicyV25`, **live 3-strike DPA lockout (`dpa_strikes: 0 -> 1 -> 2 -> 3` via invalid `Some(upper_path)` atomically persisted via `AnchorV5`, 4th valid request refused with `ValidatorLockedDpa`) -> M-of-N `ResetDpaLockout` -> 5th valid request signs & verifies XMSS signature (`"live_3strike_dpa_lockout_and_reset_recovery_verified": true`)**, and `DisableValidator` tombstone.
  - **Slot 2**: pruned Validator `b=4` (`Mode::Fixed`), `VoluntaryExit`.
  - **Slot 3**: live `b=32` streaming ceremony subchunks `0..2` + premature `PromoteProductionCeremony` refused.

### Phase 3c — Cold Reboot 1 -> Boot 2 (`write_counter: 0 -> 517`)
- Container destroyed (RAM and REE FS wiped); isolated RPMB preserved (`write_counter=517`).
- Slot 3 `b=32` ceremony resumed cleanly from RPMB (`subchunks 3..=4 -> next_subchunk=5`).
- Slot 1 tombstone and slashing replay protections persisted across reboot.
- Steady-state S-EL0 telemetry captured (`resident_heap=11,160 B`, `peak_heap=101,017 B`, `peak_stack=44,912 B`, `rpmb_delta=19`).
- Board A exposed `device_attest_pk_a` (`0xbc5364d9...1853`) and `import_x25519_pk_a`.
- Verified live `CMD_EIP8559_IMPORT_V25`, active-slot non-frozen export refusal (`PolicyViolation`), disabled Builder Slot 1 non-frozen export (all 3 watermarks `None`), disabled Slot 0 non-frozen export, multi-active-slot `--freeze-for-handover` refusal (`PolicyViolation`, board remains `P5Sealed`) -> disable Slots 0 & 2 -> sole-active-slot Slot 4 `--freeze-for-handover` (`AnchorV5.gen==0`, `ANCHOR_FLAG_REVOKED`, 48-byte revocation receipt, and 64-byte Ed25519 `handover_attestation_sig`), with post-freeze signing immediately refused (`StorageError`; P2-2 fatal ledger assertion `v5-boot2`: **`59/59`**).

### Phase 3d — Cold Reboot 2 -> Boot 3 Revoked (`write_counter: 517 -> 738`)
- Confirmed permanent revocation across cold reboot: `boot_state="F3"`, `storage_fault="Some(RevokedTombstone)"`, all PQ, BLS, and admin commands permanently refused; P2-2 fatal ledger assertion `v5-boot3-revoked`: **`61/61`**.

### Phase 3e — Replacement Board B (`v5-boot4-handover` Independent Empty RPMB + Cold Reboot, `write_counter: 0 -> 274`, post-reboot `315`)
- Booted clean Board B on independent empty RPMB with disjoint Board A vs Board B admin Ed25519 + leanXMSS key sets and P2-2 fatal cross-board admin leaf uniqueness ledger assertions (`"cross_board_admin_leaf_uniqueness_verified": true`, `v5-boot4-handover`: **`79/79`**); generated distinct `device_attest_pk_b` (`0x1fffc386...941c` `!= device_attest_pk_a`).
- **Slot 0 (Tombstone Handover)**: `ImportValidatorV25` started `HandoverLocked` and refused signing (`ValidatorHandoverLocked`); unfrozen and tampered bundles were rejected; valid Board A tombstone unlocked Slot 0 (`UnlockedByTombstone`), rejected old leaves `[1, 2]` (`LeafReuseViolation`), and signed & verified fresh leaf `3`.
- **Slot 1 (Dead-Board Emergency Recovery)**: `EmergencySkipAheadRecoverV25` rejected empty skip range, unlocked Slot 1 with `[0, 7]` (`UnlockedByEmergencySkip`), rejected skipped leaf `7`, and signed & verified fresh leaf `8`.
- **Board B Cold Reboot (`write_counter: 274 -> 315`)**: Container destroyed (RAM + REE FS wiped); preserved Board B RPMB booted into `P5Sealed`, persisted `UnlockedByTombstone` (rejected `[2, 3]`, signed `4`) and `UnlockedByEmergencySkip` (rejected `[7, 8]`, signed `9`); P2-2 fatal ledger assertion `v5-boot4-handover-reboot`: **`79/79`**.

### Phase 1b & 2b — Reverse F4 Refusal Against V5 Operational RPMB (`write_counter=517`)
- Both default production TA (`TA_FEATURES=""`) and experimental-locked TA (`TA_FEATURES="experimental-suites"`) refused session open with `TEE_ERROR_STORAGE_NOT_AVAILABLE` (`0xF0100003`).

### Honest Physical & Test-Layer Boundaries (`b = 32` Ceremony & Host vs. Subprocess vs. QEMU)
- **Full `b = 32` Ceremony in QEMU TCG**: Completing all `16,777,216` subchunks (`2^32` WOTS+C leaves) inside QEMU TCG takes days, and TA/core intentionally contain **zero dev/test backdoors** (no seed export, no ceremony fast-forward). Live QEMU proves `b = 32` streaming subchunks `0..=4`, cold-reboot persistence/resumption, premature promotion refusal, live 3-strike DPA lockout/reset recovery on Slot 1, and full Board A -> Board B tombstone & emergency skip-ahead handover with cold reboot; the `b = 32` chunk-4095 tail -> `PromoteProductionCeremony` seed zeroing & power-loss idempotency -> 22-node `upper_path` signing -> signing at leaf `u32::MAX` path is verified zero-mock against identical `SignerEngine` / HTTP / CLI code in `tz-signer-core` (`v25_ceremony_signing`, `v25_p0_security`), `tz-signer-http` (`v25_witness_e2e`), and `tz-admin-cli` (`v25_hybrid_and_dpa`).
- **Host vs. OS Subprocess vs. Live QEMU Boundaries**:
  - `v25_round3_cli` (`crates/tz-admin-cli/tests/v25_round3_cli.rs`) verifies empty-board default-parameter (`--max-epoch 100000`) handover, emergency recovery, and **post-hardware-freeze double failure** (file write fail + `stderr` write/flush fail -> `F3(RevokedTombstone)` + `v25-emergency-recover`) via fault-injection at **host-level** (`tz-admin-cli` -> `SignerEngine` backed by in-memory `MemoryStorage`).
  - `v25_round4_cli_proc` (`crates/tz-admin-cli/tests/v25_round4_cli_proc.rs`), `v25_round5_cli_proc` (`crates/tz-admin-cli/tests/v25_round5_cli_proc.rs`), `v25_round6_cli_proc` (`crates/tz-admin-cli/tests/v25_round6_cli_proc.rs`), and `v25_round7_cli_proc` (`crates/tz-admin-cli/tests/v25_round7_cli_proc.rs`) cover OS-level broken-`stderr` fallback (`std::io::pipe()` -> runtime exit `3` + structured `stdout` / `TZ_ADMIN_CLI_DIAG_LOG` diagnostics), fail-closed RFC 3986 3-channel URL credential/query/matrix/fragment redaction (`sanitize_url_arg` + whitespace-token `redact_urls_in_text` without `;`/`,` stop chars into single canonical mathematically idempotent `<redacted-url>` covering apostrophe `'`, schemeless URLs, and digit-leading schemes `1http://`/`99://`, verified with exact `assert_eq!` assertions across `v25_round6_cli_proc` 4 variants × 3 channels = 12 spawns and `v25_round7_cli_proc` 7 `--http-url` variants × 3 channels = 21 spawns + 3 `clap` usage-error variants × 3 channels = 9 spawns), dedicated `clap` usage classification (`error_code=cli_usage_error category=cli_usage`, exit `2`, never misclassified as `handover_freeze_persist_failed`/`recovery_required`), paired control vs broken-`stderr` `skip-ahead-recover` checked warning (`write_stderr_line_checked` aborting before `CMD_ADMIN`, exit `3`, `0` panic), and `TZ_ADMIN_CLI_DIAG_LOG` permission/symlink boundaries (**`0o600` owner-only files are ALLOWED**, while `0o644`/group-or-other modes [`(mode & 0o077) != 0`] and symlinks are rejected with `0` bytes appended: Unix `#[cfg(unix)]` enforces `O_NOFOLLOW`, `is_file()`, `(mode & 0o077) == 0`; Linux `#[cfg(target_os = "linux")]` additionally verifies `/proc/self` UID match; non-Unix Windows enforces `!is_symlink() && is_file()`). Exact counts: `v25_round4_cli_proc.rs` default `4` (`3` subprocess [`2` broken-`stderr`, `1` intact-`stderr`] + `1` unit), `experimental-suites`/`v25-dev-unlocked` `5` (`4` subprocess [`3` broken-`stderr`, `1` intact-`stderr`] + `1` unit); `v25_round5_cli_proc.rs` Windows `7` (`5` subprocess [`4` broken-`stderr`, `1` intact-`stderr`] + `2` unit), Unix/Linux `8` (`6` subprocess [`5` broken-`stderr` incl. `#[cfg(unix)]` `0o644`/symlink rejected + `0o600` allowed test, `1` intact-`stderr`] + `2` unit); `v25_round6_cli_proc.rs` default `5` (`3` subprocess [`1` exact-`assert_eq!` 4-variant x 3-channel URL redaction + `1` broken-`stderr` `skip-ahead-recover` + `1` intact-`stderr` control] + `2` unit), `experimental-suites`/`v25-dev-unlocked` `6` (`4` subprocess [adds broken-`stderr` `v25-emergency-recover` missing-args `clap` exit-`2` `cli_usage` test] + `2` unit); `v25_round7_cli_proc.rs` all 3 profiles `3/3/3` (`2` subprocess [7 `--http-url` edge variants × 3 channels = 21 exact-`assert_eq!` spawns + 3 `clap` usage-error URL variants × 3 channels = 9 exact-`assert_eq!` spawns] + `1` mathematical idempotence & `sanitize_url_arg` unit); combined default `19` Win / `20` Unix (`13`/`14` subprocess, `6` unit), `experimental-suites` & `v25-dev-unlocked` `21` Win / `22` Unix (`15`/`16` subprocess, `6` unit).
  - End-to-end Secure World execution in **QEMU ARMv8 running real OP-TEE OS `4.11.0` S-EL0 TA calls over file-backed emulated RPMB (`RPMB_EMU=1`, see `optee/Dockerfile:71, 106`; `CFG_RPMB_FS=y`, `CFG_REE_FS=n`)** — explicitly distinct from physical silicon / physical hardware eMMC RPMB — is verified by the isolated Live QEMU acceptance suite (`optee/scripts/verify_v5_p0_qemu.sh` Phase `1a..3e` + bidirectional F4, captured at Round 4 `99157d94` and not re-run in Rounds 5–7 as Rounds 5–7 modified only `crates/tz-admin-cli/` + docs; physical silicon eMMC RPMB remains out-of-scope for host/QEMU CI).

---

## 5. Dual Isolated 4-Artifact Source-Reproducible Reference Build (`v0.5.0-rc.2`, `TA_FEATURES=""`, `HARNESS_FEATURES=""`, Dev-Signed with `default_ta.pem` — NOT for Production Deployment)

> **Release & Production Signing Blockers**:
> 1. The `v0.5.0-rc.2` release line follows a **source-only release policy** (`assets = []`; no `default_ta.pem`-signed `.ta` or pre-built binary attachments are distributed).
> 2. The checksums below are from a **Source-Reproducible Reference Build** dev-signed with OP-TEE `default_ta.pem` solely to verify reproducible compilation of the bare ELF payload (`ta_elf_sha256` / `ta_nosig_sha256` / `ta_shdr_digest`) and Normal World host binaries — **NEVER deploy `default_ta.pem`-signed TAs in production**.
> 3. Any production deployment MUST set `REQUIRE_PROD_TA_SIGN_KEY=1 TA_SIGN_KEY=<offline-hardware-protected-key.pem>` (verified fail-closed with `exit 2` when `TA_SIGN_KEY` is unset, points to `default_ta.pem`, or points to a disguised byte-identical dev key) and disable `CFG_RPMB_TESTKEY` / `CFG_RPMB_WRITE_KEY` on fused Secure Boot hardware.

Reproducible 1-line reference build command (executed twice consecutively in clean isolated Option-B `:ro` directories inside `arm-tz-eth-signer-optee:latest`, `TA_VERSION=1`, `SOURCE_DATE_EPOCH=1700000000`, `273s` & `253s`, `0` network fetches, requiring zero external `leanVM` checkout; both temporary directories removed after byte-for-byte verification; `0` build-log / `strings` / `readelf -aW` hits scoped specifically to the V5 experimental pattern `tz-v5|tz_v5|lean_xmss_v25|keccak256_v25|DeviceAttest|device_attest` across all 4 default artifacts):

```bash
OUT_DIR=<isolated-out-dir> BUILD_DIR=<isolated-build-dir> TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh
```

| Artifact (Source-Reproducible Reference Build — Dev-Signed TA NOT for Production) | Size (Bytes) | SHA-256 | Notes (Zero-Hit Scope: `tz-v5\|tz_v5\|lean_xmss_v25\|keccak256_v25\|DeviceAttest\|device_attest`) |
|---|---:|---|---|
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (deterministic SHDR `digest`) | `628,120` total (`627,536` ELF) | `0d47fb51e3bcfb6fb80e56997c3af1634a5571f86b135f2b1bce39e45f54987d` | **100% reproducible** `SHA-256(shdr[0..20] \|\| shdr_bootstrap_ta[564..584] \|\| elf[584..])` (`ta_version=1`, `ta_features=<none>`, G1 zero `tz-v5`/`lean_xmss_v25`/`keccak256_v25` deps & `0` hits for V5 pattern above, dev-signed reference only) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (deterministic stripped ELF payload) | `627,536` (`[584..628120)`) | `5ee4d21e3e8e26f48c4b5f99e3e6a7dee9c5bba99d28355741b9eab6e6eeb86c` | **100% reproducible** stripped AArch64 S-EL0 ELF payload (`ta_nosig_sha256` over `[0..52) \|\| [564..628120)` = `cd3ef2c819eeefef23a77eb4881692f97358cad6fc50df0776cc68bbe9ee4114`; `0` hits for V5 pattern above in `strings`/`readelf -aW`/build logs) |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (dev-signed `.ta` RSASSA-PSS behavior) | `628,120` | Random-salt `[52..564)` only (`diff_bytes_outside_sig=0`) | Dev-signed with OP-TEE `default_ta.pem` using `TEE_ALG_RSASSA_PKCS1_PSS_MGF1_SHA256` (`0x70414930`, 32-byte random salt); only the `512`-byte RSA-4096 signature `[52..564)` varies across re-signs while all remaining `627,608` bytes are 100% byte-for-byte identical (`diff_bytes_outside_sig=0`). **DO NOT DEPLOY.** |
| `bin/tz-qemu-harness` | `791,376` | `45c5a89b04ecf2d7f282456947efddce94c0286f8b8d4f75c8448cece2a2a16b` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`HARNESS_FEATURES=""`, `0` hits for V5 pattern above in `strings`/`readelf -aW`/build logs) |
| `bin/tz-signer-http` | `5,190,032` | `9e9c160a17cc2a562dab31bf6370a28d17ac78cecbc445d9a5a4de79f493de8c` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`--features optee`, `0` hits for V5 pattern above in `strings`/`readelf -aW`/build logs) |
| `bin/tz-admin-cli` | `3,610,720` | `aafe883cb8cfda1f5fa83f41d3f8ed3d925838c0d9f4963891cc48436b3fd009` | **100% byte-for-byte reproducible** across Build 1 & Build 2 (`--features optee`, `0600` `--*-file`/`--*-stdin` secrets, `0` hits for V5 pattern above in `strings`/`readelf -aW`/build logs) |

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
