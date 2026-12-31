# V5 Clean-Slate & P0 Remediation Specification (Historical `v0.5.0-rc.3` Snapshot)

> [!NOTE]
> **Historical Snapshot Notice**: This document preserves the converged `v0.5.0-rc.3` P0-1..P0-11 remediation baseline (`V5_DATA_VERSION = 6`, 11 `CMD_*_V25` commands `0x0009..=0x0013`, `TZ-SIGNER-ADMIN-V5`, `TZ-V25-DUTY-V1`, `EIP-8483-V25-POP-V1`, `TZ-EIP8559-TARGET-V5`). For the current **`v0.6.0-dev` (M1 + M2)** authoritative specification (`V5_DATA_VERSION = 8`, `V25_CEREMONY_VERSION = 7`, **15** `CMD_*_V25` commands `0x0009..=0x0017`, hardware-bound `TZ-SIGNER-ADMIN-V6`, 12/29 `EIP-8483` dual domains + `leanVRF` + Lido `LIP-46`, Izar 6 consensus duties `compute_signing_root || [0u8; 8]`, and native `ethereum/EIPs#13059` `attest_schema_version = "1"` `optee-rpmb-v5` unified single/multi-slot freeze with `EIP-8559-TARGET-BIND-V1` 91 B / `EIP-8559-HANDOVER-V1`), refer to [`docs/ARCHITECTURE_V5.md`](../ARCHITECTURE_V5.md), [`docs/V5_V25_MIGRATION.md`](../V5_V25_MIGRATION.md), and [`docs/OPERATOR_GUIDE.md`](../OPERATOR_GUIDE.md).

This historical specification documents the `v0.5.0-rc.3` V5 Clean-Slate wire protocol, cryptographic derivation, multi-object RPMB storage (`BootSeal` / `ManifestV5` / `AnchorV5` / `SwmTableV5`, `V5_DATA_VERSION = 6`), target-board-bound `DeviceAttestKey` tombstone handover (`TZ-EIP8559-TARGET-V5`) & emergency skip-ahead recovery, governance, S-EL0 resource telemetry, and fail-closed gating resolving all **P0-1 through P0-11**, **P1-8**, and **P2-3** findings for the experimental `leanXMSS` (`40 B` `P || root` public key, `2,264 B` signature, height `H = 32`) architecture.

> **Upstream Pin**: `leanEthereum/leanVM` tag `bindings-v0.26.0` (`5693a0f899bf77f02e59c567e88c8ac22302555a`) / `ethereum/lean-xmss` (`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`, PR `#68` `pruning-160`). Five pinned vectors verified in `test-vectors/MANIFEST.json` (`test-vectors/lean_xmss/`).

---

## 1. P0 / P1 / P2 Finding-to-Remediation Matrix

| ID | Audit Blocker (`audit/v5_gap_report.md`) | Protocol / Implementation Fix |
|---|---|---|
| **P0-1** | Host-injected `chunk_root` bypass in `CMD_FINALIZE_TREE_V25` | Removed `chunk_root` from `FinalizeTreeRequestV25`; TA computes subchunk/chunk roots internally from its sealed seed, enforces `next_subchunk == 0` on whole-chunk commit, and rolls back RAM on storage failure. |
| **P0-2** | Four cryptographic bugs in `lean_xmss_v25` production Merkle derivation | Fixed level-8 subchunk root (zero surrogate contamination), global chunk offset in `fold_production_subchunk_roots`, levels `21..=32` in `fold_production_chunk_roots`, and `u32::MAX` chunk `4095` termination; synced to `bindings-v0.26.0` (`#68` `pruning-160`). |
| **P0-3** | Subchunk/batch ceremony cannot finalize, never exposes `final_root`, no `2^32` signing path | Auto-finalizes on `(4095, 4095)` / chunk `4095`; exposes `final_root`, `xmss_pk`, `promoted` in `CeremonyStatusV25` & responses; adds `PromoteProductionCeremony` (power-loss idempotent seed wipe) + 22-node `upper_path` bounded-RAM signing (measured `101,017 B` peak S-EL0 heap, `45,024 B` peak stack). |
| **P0-4** | `CMD_SIGN_BATCH_V25` computes WOTS+C chains before leaf reservation & RPMB commit | Stages all checks & leaf reservation on cloned state, commits `SWM_v5` + `ManifestV5` + `AnchorV5` to RPMB BEFORE any WOTS+C signing, and self-verifies every signature. |
| **P0-5** | `reserve_leaf` fails on `u32::MAX` after WOTS chains | Uses `u64` monotonic cursor (`0..=(1u64 << 32)`) and half-open `Closed` intervals in `tz-v5`, allowing `u32::MAX` to sign cleanly and rejecting subsequent leaves with `LeafReuseViolation`. |
| **P0-6** | Unauthenticated `GenerateValidator` overwrites active validator state | `CMD_GENERATE_VALIDATOR_V25` requires M-of-N V5 `AdminCommandEnvelopeV25`, validates `slot_id < 48` & `log_lifetime in 0..=16 | 32` (`17..=31` -> `CapacityExceeded`), enforces `ERC-8517` path uniqueness, and rejects active-slot overwrite. |
| **P0-7** | `RegisterValidator` deterministically self-bricks TA on reboot + non-atomic 2-slot commit | Replaced legacy `V25PolicyRecord` + `V25Registry` with Clean-Slate `EngineStore::V5CleanSlate` (`Vault_v5`, `SDir_v5`, `SWM_v5`, `Cold_v5`, `ManifestV5`, `AnchorV5`), where `AnchorV5` atomically commits all active-side hashes in one write with zero fallback to stale pages. |
| **P0-8** | Per-subchunk full-object RPMB writes (`~5.38B` frames) overflow 32-bit `write_counter` | Uses constant-size `O(log N)` streaming Merkle frontiers (`V25ProductionCeremony <= 580 B`, `3` 256-byte data frames/commit); batch=64 uses `< 2.6M` RPMB write frames (`< 0.06%` `u32::MAX`) and `~155 MB` payload volume. |
| **P0-9** | `RegisterValidator` PoP lacks domain/chain/GVR/BLS binding, fails to burn PoP leaf, wrong `chain_id` encoding | Fixed `compute_eip8483_v5_pop_message` (Validator `80 B` / Builder `40 B` `pq_data`, `contract_domain`, `gvr`, 32B BE `chain_id`, `slot_id`, `role`, optional `bls_pk` & `erc8517_account`, arbitrary unused `pop_leaf`); write-ahead leaf burn via `AnchorV5` before WOTS+C; atomic nonce + admin leaf + DPA strike commit on bad `upper_path`. |
| **P0-10** | Unauthenticated `CMD_INIT_V25` / `CMD_GENERATE_VALIDATOR_V25` & weak/duplicate admin keys | Clean-Slate `CMD_INIT_V25` requires M-of-N self-signatures over `TZ-INIT-ID-V5` (`S1..S5` resumable only under identical `init_id`) and F4 bidirectional mutual exclusion against legacy V4 RPMB; `validate_admin_policy_v25` validates Ed25519 points & rejects duplicate/zero keys. |
| **P0-11** | Raw 40B signing oracle & ungated `CMD_*_V25` commands | Replaced raw 40B oracle with structured `V25ConsensusDuty` (`TZ-V25-DUTY-V1`), shared BLS/PQ EIP-3076 watermarks, `EpochLease`, `IntraBootBurstGuard`, 3-strike DPA lockout, tombstone, and self-verify; all **11** `CMD_*_V25` (`0x0009..=0x0013`) fail closed unless `production_pq_enabled()` (or `v25-dev-unlocked` in isolated verification builds); `build_ta_and_http.sh` defaults `TA_FEATURES=""`. |
| **P1-8** | `tz-v5` `Fixed`/`Orbit` journal disconnected from `SignerEngine` | Integrated `tz-v5` 48-slot `SwmTableV5` (`4,105 B`), `BootSeal` (`88 B`), `ManifestV5` (`208 B`), `AnchorV5` (`48 B`), `classify_disk` (`B0/P1..P5/T1..T5/F1..F4`), `ERC-8517`, and `EIP-8559` handover directly into `EngineStore::V5CleanSlate` (`tz-signer-core`, `tz-signer-ta`, `tz-signer-http`, `tz-admin-cli`). |
| **P2-3** | Single-tier mTLS client CA on HTTP admin routes | Enforced strict `--bind` vs `--admin-bind` split in `tz-signer-http`: `/api/v1/tz/*` returns `404` on `--bind`, `--admin-bind` requires distinct-CA mTLS (plaintext refused even on loopback or `--allow-insecure-remote-http`), and `/api/v1/v25/{status,pubkeys,sign/{pubkey}}` is gated by `--enable-v25-dev-routes` with authenticated `544 B` `.tzw5` witness cache. |

---

## 2. Wire Protocol & SMC Command Surface (`crates/tz-signer-wire`)

All v25 wire types remain `#![no_std]`, panic-free (`0` `assert_eq!` or unchecked indexing in `pq_v25.rs`, `pq_v25_ext.rs`, `admin_auth_v25.rs`), strictly bounded against OOM deserialization amplification (`codec.rs` `CountingSlice` + `BoundedPostcardDe` + bounded `vec_fixed_bytes` and `bounded.rs` zero upfront allocation, covered by `tests/codec_bounds_tests.rs`), and isolated behind `#[cfg(feature = "experimental-suites")]`.

### 2.1 Complete V5 SMC Command IDs (`0x0009..=0x0013`, 11 Commands)

| Command ID | Constant | Purpose |
|---|---|---|
| `0x0009` | `CMD_INIT_V25` | Clean-Slate resumable `S1..S5` (`FullBootstrap` or per-stage) initialization authenticated by M-of-N self-signatures over `TZ-INIT-ID-V5`. |
| `0x000a` | `CMD_ADMIN_V25` | M-of-N hybrid (`Ed25519 + leanXMSS v0.25`) governance over `TZ-SIGNER-ADMIN-V5` (`RotatePolicy`, `GenerateValidator`, `PromoteProductionCeremony`, `RegisterValidator`, `DisableValidator`, `ResetDpaLockout`, `SignEip8483Pop`, `Eip8559Export`, `Eip8559Import`, `ImportValidatorV25`, `EmergencySkipAheadRecoverV25`). |
| `0x000b` | `CMD_GET_PUBKEYS_V25` | Read-only public key & finalization summary across up to 48 V5 validator slots. |
| `0x000c` | `CMD_FINALIZE_TREE_V25` | Single chunk/subchunk TA-internal Merkle derivation (`chunk_root` structurally removed). |
| `0x000d` | `CMD_SIGN_BATCH_V25` | Structured `V25ConsensusDuty` batch signing with optional 22-node `upper_path` (`opt_exact_upper_path`); refuses `HandoverLocked` slots (`ValidatorHandoverLocked` / HTTP `403`). |
| `0x000e` | `CMD_GENERATE_VALIDATOR_V25` | M-of-N authenticated `AdminCommandEnvelopeV25` wrapping `GenerateValidatorRequestV25` (`slot_id < 48`, `log_lifetime in 0..=16 | 32`, `mode`, `role`, optional `erc8517_account`). |
| `0x000f` | `CMD_STATUS_V25` | Live `BootStateV25`, `StorageFaultV25`, `init_id`, `device_attest_pk`, `import_x25519_pk`, `has_import_pq_psk`, `manifest_gen`, `v25_admin_nonce`, `admin_xmss_last_leaves`, multi-slot summaries (including `SlotHandoverState`), `CeremonyStatusV25`, and gated S-EL0 `TaTelemetryV25`. |
| `0x0010` | `CMD_FINALIZE_BATCH_V25` | Up to `V25_MAX_FINALIZE_BATCH = 64` subchunks per SMC call with atomic frontier commit. |
| `0x0011` | `CMD_SIGN_V25` | Single structured `SignV25Request` addressing validator by `Slot(u8)` or `Pubkey(40 B)`; refuses `HandoverLocked` slots (`ValidatorHandoverLocked` / HTTP `403`). |
| `0x0012` | `CMD_EIP8559_EXPORT_V25` | M-of-N authenticated EIP-8559 Draft v6 export (`closed_intervals` on wire / canonical `{metadata, data[]}` JSON in CLI, shared watermarks, refuses `HandoverLocked` slots, refuses active-slot non-frozen export; `--freeze-for-handover` takes `target_device_pk` + `target_nonce`, validates RFC 8032 canonical `y < p` + curve-point + non-small-order `validate_ed25519_pk`, non-zero `target_nonce`, and `target_device_pk != source_device_pk`, derives `transfer_id` inside S-EL0 via `TZ-EIP8559-TARGET-V5`, requires target slot itself to be active (`!tombstoned`) and sole remaining active slot, atomically persists permanent `gen == 0` `AnchorV5` receipt with fail-closed `poison_f3` on write error and locks `F3` BEFORE signing 64 B `DeviceAttest` Ed25519 `handover_attestation_sig`; response echoes `target_device_pk` & `target_nonce`). |
| `0x0013` | `CMD_EIP8559_IMPORT_V25` | M-of-N authenticated EIP-8559 Draft v6 atomic monotonic-union anti-rollback import; wire request appends ONLY `target_nonce` (omitting `target_device_pk` so TA always verifies `compute_target_bound_transfer_id(local_device_pk, target_nonce) == transfer_id` against its own hardware S-EL0 `local_device_pk`), followed by 48 B `AnchorV5` preimage and 64 B Ed25519 signature verification (`UnlockedByTombstone` for `HandoverLocked` slots; `0` RPMB writes on any failure; never auto-unlocks tombstoned or DPA-locked slots). |

### 2.2 Structured Consensus Duty & Witness Frames

- **`V25_UPPER_PATH_LEN = 22`**: Exact sibling count from height 10 (`1,024`-leaf TA-regenerated subtree) to height 32 (`2^32` full tree), enforced at wire decode time by `opt_exact_upper_path`.
- **`V25ConsensusDuty`**: `Attestation`, `BlockProposal`, `VoluntaryExit`.
- **Host `.tzw5` Witness Cache (`544 B`, `b = 32` only)**: `b"TZW5"` magic + version `1` + `40 B` pubkey + `subtree_index` + height-10 subtree root + 22 upper siblings + constant-time `SHA-256(bytes[0..512])`, read by `tz-signer-http` from `<cache-dir>/v25/<80-lowercase-hex-pubkey>_<subtree_index:07>.tzw5` and verified by upward Merkle fold against the validator root before every SMC call with auto-eviction on corruption (`0` SMC / `0` DPA strikes; HTTP `503` when `require_witness: true` or the pubkey/subtree is known in cache / on disk and missing/corrupt, vs cold-start default forwarding `upper_path: None` to the TA where `b = 32` rejects with `InvalidWitness` / HTTP `400`); required only for `b = 32` (`2^32`) production trees (pruned `0..=16` slots store full trees inside Secure World).

---

## 3. Cryptographic Alignment (`lean_xmss_v25`, `H = 32`) & Real S-EL0 Telemetry

1. **Upstream Parity**: `lean_xmss_v25` & `keccak256_v25` track `leanEthereum/leanVM` `bindings-v0.26.0` (`5693a0f899bf77f02e59c567e88c8ac22302555a`) / `ethereum/lean-xmss` (`3b90ffe0b12ca3686240cb4024d1c30a3e7bc345`, `#68` `pruning-160`), with level-8 subchunk roots, global chunk-offset folding (`levels 8..20`), top-tree folding (`levels 21..=32`), and `u32::MAX` overflow-safe chunk `4095` termination.
2. **Bounded-RAM `2^32` Signing (`WOTS_LEAF_CHUNK = 8`)**: Given `leaf_index` and 22-node `upper_path`, the TA regenerates the height-10 subtree (`1,024` leaves) in chunked passes, folds through `upper_path` against sealed `xmss_pk.root()`, commits the leaf burn via `AnchorV5` before WOTS+C signing, and self-verifies the `2,264 B` output.
3. **Measured Real AArch64 OP-TEE S-EL0 Telemetry** (`v0.5.0-rc.3` live Phase 3c QEMU ARMv8 running real OP-TEE OS `4.11.0` S-EL0 TA calls over file-backed emulated RPMB `RPMB_EMU=1` [see `optee/Dockerfile:71, 106` — explicitly distinct from physical silicon / physical hardware eMMC RPMB], `12 MiB` S-EL0 heap, `256 KiB` S-EL0 stack, `v25-dev-unlocked` `--wrap=memalign`/`--wrap=free` + AArch64 `sp` high-water):
   - **`resident_heap_bytes`**: **`11,160` B** (`10.90 KiB`, `< 0.09%` of `12 MiB` heap)
   - **`peak_heap_bytes`**: **`101,017` B** (`98.65 KiB`, `< 0.81%` of `12 MiB` heap)
   - **`peak_stack_bytes`**: **`45,024` B** (`43.97 KiB`, `17.2%` of `256 KiB` stack, `20,512 B` headroom under `64 KiB` target)
   - **`last_batch_rpmb_write_delta`**: **`19` frames** for both PQ `CMD_SIGN_V25` and BLS `CMD_SIGN_BATCH` (`SWM_v5` `4,105 B` = `17` + `ManifestV5` `208 B` = `1` + `AnchorV5` `48 B` = `1`, exact 256-byte RPMB data frames)

---

## 4. RPMB Persistence, Wear Budget & Multi-Object Snapshot Atomicity

### 4.1 V5 Clean-Slate RPMB Objects (`TEE_STORAGE_PRIVATE_RPMB`, `CFG_REE_FS=n`)

| Object ID(s) | Magic / Layout | Size / Bound | 256 B Frames | Role |
|---|---|---|---:|---|
| `tz_signer_boot_seal_{a,b}` | `b"TZBS"` v5 | Exact `88 B` | `1` | `Preparing (gen=1)` / `Sealed (gen=2)` bootstrap seal bound to `TZ-INIT-ID-V5`. |
| `tz_signer_vault_v5_{a,b}` | `b"TZV5"` `v6` (`V5_DATA_VERSION = 6`) + SHA-256 | `~10 KiB` max (48 slots, no `tree_cache`) | `<= 40` | Chain config, M-of-N `AdminPolicyV25`, `admin_nonce`, `admin_xmss_last_leaves`, `master_seed`, `device_attest_sk` (Ed25519), `import_x25519_sk`, optional `import_pq_psk`, slot secrets (`ZeroizeOnDrop`). Rejects `rc.1` `v5` disks fail-closed. |
| `tz_signer_sdir_v5_{a,b}` | `b"TZD5"` `v6` + SHA-256 | `~6.4 KiB` max | `<= 26` | 48-slot validator directory, `role`, `mode`, `erc8517_account`, pubkeys, `registered` / `tombstoned`. |
| `tz_signer_swm_v5_{a,b}` | `b"TZSW\x05B"` (`SwmTableV5`) | Exact `4,105 B` (`73 B` hdr + `48×84 B`) | `17` | Hot anti-slashing watermarks, `Fixed`/`Orbit` cursors & masks, VRF state, DPA counters. |
| `tz_signer_cold_v5_{a,b}` | `b"TZC5"` `v6` + SHA-256 | `<= 16 KiB` | `<= 64` | Per-slot `Closed` `U_base` intervals (`<= 16`), `pending_pop`, `dpa_strikes`, `tombstoned`, `SlotHandoverState`, `expected_source_device_pk`, `HandoverAuditRecord`, handover transfer ID. |
| `tz_signer_manifest_v5_{a,b}` | `b"TZMF"` v5 (`ManifestV5`) | Exact `208 B` | `1` | `gen`, `init_id`, `active_sides_mask`, and 5 SHA-256 digests (`Vault`, `SDir`, `SWM`, `Cold`, `BootSeal_B`). |
| `tz_signer_anchor_v5` | `b"TZAN"` (`AnchorV5`) | Exact `48 B` | `1` | Single atomic commit point (`gen >= 1` active, or `gen == 0` + `ANCHOR_FLAG_REVOKED = 1` permanent tombstone). |
| `tz_signer_v25_ceremony_{a,b}` | `V25ProductionCeremony` | `<= 580 B` (`12×20 B` lower + `12×20 B` upper frontier) | `<= 3` | Constant-size `O(log N)` streaming `b = 32` ceremony state. |

### 4.2 Full `2^32` Ceremony Write-Counter & Flash Endurance Proof

- Total subchunks across `2^32`: `4,096 × 4,096 = 16,777,216` (`2^24`).
- At `V25_MAX_FINALIZE_BATCH = 64` subchunks per SMC call: `262,144` commits × `<= 10` RPMB write frames (3 data frames + OP-TEE RPMB FS metadata) = **`< 2.6M` `write_counter` increments** (`< 0.06%` of `u32::MAX = 4,294,967,295`) and `~155 MB` effective payload (`< 0.06%` of 1.37 TB eMMC RPMB endurance).

---

## 5. Domain Separation & PoP Leaf Burn (Source-Verified Byte-for-Byte)

Every domain tag below is verified directly against `crates/tz-v5/src/boot_seal.rs`, `crates/tz-v5/src/handover.rs`, `crates/tz-v5/src/admission.rs`, `crates/tz-signer-wire/src/commands.rs`, `crates/tz-signer-core/src/crypto/{admin_auth_v25,erc8517}.rs`, `crates/tz-signer-core/src/fork/eip8483.rs`, and `crates/tz-signer-core/src/v25_duty.rs`.

| Domain Tag (Exact ASCII / Bytes) | Hash & Exact Input Layout | Enforcement |
|---|---|---|
| `b"TZ-INIT-ID-V5"` (`INIT_ID_V5_DOMAIN`) | `SHA-256("TZ-INIT-ID-V5" \|\| (cfg.len() as u64)_be \|\| cfg \|\| (admin_bytes.len() as u64)_be \|\| admin_bytes)` where `cfg = gvr(32) \|\| genesis_fork_version(4) \|\| chain_id_be(8) \|\| network_class(1) \|\| slots_per_epoch_be(8) \|\| mode(1) \|\| lease.min_epoch_be(8) \|\| lease.max_epoch_be(8) \|\| postcard(policy)` and `admin_bytes = postcard(admin_policy)`. | Clean-Slate `CMD_INIT_V25` verifies proposed M-of-N Ed25519 over `init_id(32)` and hybrid `leanXMSS` over `init_id(32) \|\| b"TZINITV5"` (`40 B`). Resumption of `P1..P4` requires exact `init_id` match. (`INIT_V25_DOMAIN_PREFIX = b"TZ-INIT-V25"` is retained as a wire constant.) |
| `b"TZ-BOOT-SEAL-V5"` (`BOOT_SEAL_INTEGRITY_DOMAIN`) | `SHA-256("TZ-BOOT-SEAL-V5" \|\| boot_seal_bytes[0..56])` embedded at `BootSeal[56..88]`. | Verified on every `BootSeal::decode` (`88 B`, `b"TZBS"` v5). |
| `b"TZ-ADMIN-SET-V5"` | `SHA-256("TZ-ADMIN-SET-V5" \|\| [threshold, signers.len() as u8] \|\| for s { ed25519_pk(32) \|\| (0u8 \| 1u8 \|\| xmss_pk(40)) })`. | Reported as `admin_set_hash` in `InitResponseV25`. |
| `b"TZ-SIGNER-ADMIN-V5"` (`ADMIN_DOMAIN_PREFIX_V5`) | `digest = SHA-256("TZ-SIGNER-ADMIN-V5" \|\| gvr(32) \|\| chain_id_le(8) \|\| [network_class as u8] \|\| nonce_le(8) \|\| raw_action)`; Ed25519 verifies `digest(32)`; hybrid `leanXMSS` verifies `digest(32) \|\| nonce_be(8)` (`40 B`). | Verified against `VaultV5.admin_policy` M-of-N signers with strictly monotonic `nonce == stored + 1` and per-signer `leaf > admin_xmss_last_leaves[idx]` BEFORE decoding `AdminActionV25`. |
| `b"TZ-DIRECTORY-V5"` (`DIRECTORY_V5_DOMAIN_PREFIX`) | `SHA-256("TZ-DIRECTORY-V5" \|\| init_id(32) \|\| canonical_sdir_entries)`. | Domain-binds V5 validator directory records to `TZ-INIT-ID-V5`. |
| `b"TZ-REVOKE-V5"` (`REVOKE_V5_DOMAIN`) | `SHA-256("TZ-REVOKE-V5" \|\| init_id(32) \|\| prev_anchor_bytes(48) \|\| transfer_id(32))` stored in `AnchorV5(gen=0, flags=1)`. | Written atomically on `--freeze-for-handover` (`CMD_EIP8559_EXPORT_V25`); permanently transitions boot state to `F3(RevokedTombstone)`. |
| `b"TZ-ERC8517-MASTER-V5"` / `b"ERC8517-HARDENED-STEP-V1"` / `b"TZ-ERC8517-XMSS-SEED-V5"` | 5-step chained HKDF-SHA256 along hardened `m/5326'/3600'/chain_id'/role'/account'` (24 B BE canonical path). | Derives isolated `32 B` `leanXMSS` seeds per `(chain_id, role, account)` with `Zeroizing` scrub and `SDir` duplicate-path refusal (`PolicyViolation`). |
| `b"EIP-8483-V25-POP-V1"` (`EIP8483_V25_POP_DOMAIN` wire) + 32 B `EIP8483_V25_POP_DOMAIN` (`0x2fe199f0...97`) | **V5 `SignEip8483Pop`**: `Keccak256("EIP-8483-V25-POP-V1" \|\| EIP8483_V25_POP_DOMAIN(32) \|\| contract_domain(32) \|\| gvr(32) \|\| [0u8; 24] \|\| chain_id_be(8) \|\| [slot_id, role] \|\| (pq_data.len() as u16)_be \|\| pq_data(80 B/40 B) \|\| opt(bls_pk) \|\| opt(erc8517_account_be)) \|\| chain_id_be(8)` (`40 B`).<br>**Compact external-PoP fallback**: `Keccak256(EIP8483_V25_POP_DOMAIN(32) \|\| gvr(32) \|\| [0u8; 24] \|\| chain_id_be(8) \|\| slot_id_be(2) \|\| opt(bls_pk) \|\| xmss_pk(40)) \|\| [0u8; 8]` (`40 B`). | Verifies `proof_of_possession` against `xmss_pk`, extracts embedded BE `pop_leaf`, and burns `pop_leaf` in `SWM_v5`/`Cold_v5` via `AnchorV5` before WOTS+C signing (`pending_pop` cleared on `RegisterValidator`). |
| `b"TZ-V25-DUTY-V1"` (`V25_DUTY_DOMAIN_PREFIX`) | `Keccak256("TZ-V25-DUTY-V1" \|\| [duty_tag] \|\| chain_id_be(8) \|\| gvr(32) \|\| ssz_signing_root(32)) \|\| slot_or_epoch_be(8)` (`40 B`; `duty_tag`: `1`=Attestation/`slot`, `2`=BlockProposal/`block_slot`, `3`=VoluntaryExit/`epoch`). | Derived exclusively inside TA from `V25ConsensusDuty` after GVR, policy, FFG/block anti-slashing, `EpochLease`, `IntraBootBurstGuard`, and `tz-v5` closed-set checks. |
| `b"TZ-EIP8559-TARGET-V5"` (`HANDOVER_TARGET_TRANSFER_ID_DOMAIN`) | `SHA-256("TZ-EIP8559-TARGET-V5" \|\| target_device_pk(32) \|\| target_nonce(32))` (`84 B` preimage -> `32 B` `transfer_id`; rejects all-zero inputs or all-zero output). | Derived authoritatively inside S-EL0 during `--freeze-for-handover` (after `validate_ed25519_pk` + `target_device_pk != source_device_pk`) and recomputed inside replacement TA during `CMD_EIP8559_IMPORT_V25` against hardware `local_device_pk` (wire request omits `target_device_pk`), closing Board C cross-board replay while preserving the `32 B` SHA-256 digest (`TZ-EIP8559-HANDOVER-V5`, `attest_schema_version = 2`) + `64 B` Ed25519 signature + `48 B` `AnchorV5` tombstone layouts. |
| `b"TZ-EIP8559-HANDOVER-V5"` (`HANDOVER_ATTEST_DOMAIN`) | `SHA-256("TZ-EIP8559-HANDOVER-V5" \|\| [schema_ver=2, eip8559_ver=6, frozen=1] \|\| source_init_id(32) \|\| source_anchor_gen_be(8) \|\| source_manifest_hash(32) \|\| source_device_pk(32) \|\| transfer_id(32) \|\| gvr(32) \|\| xmss_pk(40) \|\| count_be(2) \|\| [first_be(4)\|\|last_be(4)]* \|\| opt(highest_block_slot_be) \|\| opt(src_be\|\|tgt_be) \|\| revocation_receipt(48))` (`32 B`). | Signed strictly with `DeviceAttestKey` Ed25519 **after** `AnchorV5(gen == 0, ANCHOR_FLAG_REVOKED)` is persisted & verified in RPMB; verified during target-board-bound `CMD_EIP8559_IMPORT_V25` unlock (`UnlockedByTombstone`). |
| `b"TZ-SIGNER-IMPORT-V5"` (`IMPORT_KEY_V5_DOMAIN`) | `HKDF-SHA256(X25519(ephemeral_pk, import_x25519_sk) \|\| import_pq_psk_or_init_id)` + ChaCha20-Poly1305 bound to `(gvr, chain_id, network_class, admin_nonce)`. | Encrypts `V5KeyImportSecret` for `ImportValidatorV25`, which unconditionally provisions the slot in `SlotHandoverState::HandoverLocked` until tombstone unlock or M-of-N `EmergencySkipAheadRecoverV25`. |

---

## 6. Production PQ Gate & Build Defaults

1. **Mandatory `production_pq_enabled()` Gate**: `tz_v5::production_pq_enabled()` is hardcoded `false`. All **11** v25 SMC commands (`0x0009..=0x0013`) and all 4 legacy PQ entrypoints fail closed (`InvalidFrame` in default `TA_FEATURES=""`, `InvalidScheme` in `TA_FEATURES="experimental-suites"`) unless explicitly built with the non-default `v25-dev-unlocked` verification feature.
2. **Safe Production Build Default**: `optee/scripts/build_ta_and_http.sh` defaults `TA_FEATURES="${TA_FEATURES:-}"` so default ARMv8 OP-TEE TA builds exclude `tz-v5`, `lean_xmss_v25`, and `keccak256_v25` completely (G1 zero-leakage).
