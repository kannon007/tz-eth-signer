# v25 / `bindings-v0.26.0` `leanXMSS` Clean-Slate Migration Map

This document records the completed V5 Clean-Slate migration across `lean_xmss_v25`, `tz-v5`, `tz-signer-wire`, `tz-signer-core`, `tz-signer-ta`, `tz-signer-http`, `tz-admin-cli`, and `optee/qemu-harness`, while keeping the default production BLS path (`TA_FEATURES=""`) 100% isolated (G1).

---

## 1. Pinned Upstream Provenance

- **`leanEthereum/leanVM`**: tag `bindings-v0.26.0`, commit `5693a0f899bf77f02e59c567e88c8ac22302555a`
- **`ethereum/lean-xmss`**: commit `3b90ffe0b12ca3686240cb4024d1c30a3e7bc345` (PR `#68` `pruning-160`)
- **Public key**: `40` bytes (`P(20) || root(20)`)
- **Signature**: `2,264` bytes with big-endian `u32` `leaf_index` embedded in bytes `[0..4)`
- **Message**: `40` bytes, always derived inside Secure World via domain-separated mappings (never zero-padded legacy 32 B signing roots)
- **Test vectors**: 5 pinned vectors relocated under `test-vectors/lean_xmss/` and SHA-256 verified in `test-vectors/MANIFEST.json`

---

## 2. Completed Five-Layer Clean-Slate Architecture (`v0.5.0-rc.2`)

| Layer | Crates / Paths | Completed Implementation |
|---|---|---|
| **1. Crypto & Vectors** | `crates/keccak256_v25`, `crates/lean_xmss_v25`, `test-vectors/lean_xmss/`, `test-vectors/eip8559/` | `#![no_std]` `bindings-v0.26.0` (`#68` `pruning-160`) implementation; fixed level-8 subchunk roots, global chunk-offset folding (`8..20`), top folding (`21..=32`), chunk-4095 `u32::MAX` termination, chunked `WOTS_LEAF_CHUNK = 8` subtree rebuild, single-pass `verify_production_upper_path_lower` + `sign_from_seed_with_auth_path`, plus 3 canonical EIP-8559 Draft v6 Hoodi handover vectors (`frozen_handover_v6.json`, `earlier_unfrozen_v6.json`, `builder_stopped_v6.json`) cross-verified with `leafcheck.py`. |
| **2. Policy, BootSeal & Panic-Free Wire** | `crates/tz-v5`, `crates/tz-signer-wire` | `V5_MAX_VALIDATORS = 48`, `production_pq_enabled() == false`, `BootSeal` (`88 B`), `ManifestV5` (`208 B`), `AnchorV5` (`48 B`), `SwmTableV5` (`4,105 B` = `73 B` header + `48×84 B` `TZSW\x05B` pages = `17` frames), `compute_handover_attestation_digest` (`TZ-EIP8559-HANDOVER-V5`), `classify_disk` (`B0 / P1..P5 / T1..T5 / F1..F4`); panic-free `pq_v25.rs` / `pq_v25_ext.rs` / `pq_v25_handover.rs` / `admin_auth_v25.rs` (`0` `assert_eq!`), bounded zero-upfront-alloc `codec.rs`/`bounded.rs`, `TaError::ValidatorHandoverLocked`, all 11 `CMD_*_V25` (`0x0009..=0x0013`). |
| **3. Secure World Engine & TA** | `crates/tz-signer-core`, `crates/tz-signer-ta` | Compile-time isolated `EngineStore` (`LegacyV4` vs `V5CleanSlate`); `V5_DATA_VERSION = 6` (fail-closed rejection of `rc.1` `v5` disks); bidirectional F4 mutual exclusion (`MixedLegacyV4`); per-board `DeviceAttestKey` Ed25519 + `import_x25519_sk` + optional `import_pq_psk`; `ERC-8517` (`m/5326'/3600'/chain_id'/role'/account'`); `EIP-8483` (`80 B` Validator / `40 B` Builder + arbitrary unused `pop_leaf` + burn-before-sign); atomic tombstone-first `--freeze-for-handover` 64 B Ed25519 attestation; `ImportValidatorV25` unconditional `HandoverLocked` refusal across 5 entrypoints; 10-step verified tombstone unlock (`UnlockedByTombstone`) + independent M-of-N `EmergencySkipAheadRecoverV25` (`UnlockedByEmergencySkip`); multi-object `rpmb_v5.rs` (`19` frames/hot commit); `v25-dev-unlocked` S-EL0 telemetry (`metrics_v5.rs`). |
| **4. Normal World HTTP & Admin CLI** | `crates/tz-signer-http`, `crates/tz-admin-cli` | P2-3 strict `--bind` vs `--admin-bind` distinct-CA mTLS boundary; HTTP `403` mapping for `ValidatorHandoverLocked`; `544 B` `.tzw5` witness cache (`b = 32` only, `<cache-dir>/v25/<80-lowercase-hex-pubkey>_<subtree_index:07>.tzw5`) with local SHA-256 + upward Merkle fold & auto-eviction (`503` when `require_witness: true` or known `b = 32` / on-disk `.tzw5` missing/corrupt; cold-start default forwards `None` -> TA `InvalidWitness` HTTP `400`); `--enable-v25-dev-routes` gated `/api/v1/v25/{status,pubkeys,sign/{pubkey}}`; hybrid `Ed25519 + leanXMSS v0.25` admin signer (`.xmss-journal.lock` + atomic `.xmss-journal.json`), live `CMD_STATUS_V25` `v25_admin_nonce` + `admin_xmss_last_leaves` (`0` `unwrap_or(1)` nonce fallbacks across `crates/tz-admin-cli/src/**`), canonical EIP-8559 Draft v6 `{metadata, data[]}` JSON codec (zero `closed_intervals` key, explicit rejection of legacy `rc.1` flat layout, checked `stderr` write+flush fallback with double-failure recovery notice, plus panic-free broken-`stderr` exit `3` sanitized `stdout`/`TZ_ADMIN_CLI_DIAG_LOG` diagnostics), `Zeroizing` `0600` `--*-file`/`--*-stdin` secret inputs (zero plaintext secret CLI flags), all 14 `v25-*` CLI subcommands (including `v25-import-validator` and `v25-emergency-recover --confirm-dead-board-no-tombstone`). |
| **5. Direct `/dev/tee0` Harness & QEMU Phase 1a..3e** | `optee/qemu-harness`, `optee/scripts/verify_v5_p0_qemu.sh` | `keccak256_v25` optional in default harness (G1 clean); `host_grind_c` uses `tz_signer_core::crypto::keccak_sponge::hash`; zero `v25_message` zero-padding; pure-LF scripts (`.gitattributes`, zero `/tmp` copy); standalone Docker cross-build (`OUT_DIR=<isolated-out-dir> TA_FEATURES="" BUILD_HARNESS=1 TA_ONLY=0 bash ./optee/scripts/run_build_in_docker.sh`, zero external `leanVM`); live isolated ARMv8 OP-TEE QEMU Phase 1a..3e + Bidirectional F4 acceptance passed (`exit 0`, `358s` / `5m58s`, including disjoint Board A vs Board B admin key sets and P2-2 fatal cross-phase admin XMSS leaf uniqueness ledger assertions `4/39/59/61/79/79`, Builder duty isolation, live 3-strike DPA lockout/reset recovery, multi-active-slot freeze refusal -> sole-active-slot Board A -> Board B tombstone handover + emergency skip-ahead + cold reboot) + 11/11 supervisor tests. |

---

## 3. Duty-Specific Message & Leaf Rules (Enforced Inside TA)

The TA never accepts raw caller-supplied 40-byte signing payloads and never zero-pads legacy 32-byte signing roots:

1. **Consensus Duties (`TZ-V25-DUTY-V1`)**: `CMD_SIGN_V25` / `CMD_SIGN_BATCH_V25` accept structured `V25ConsensusDuty` (`Attestation`, `BlockProposal`, `VoluntaryExit`), validate GVR, fork version, FFG/block anti-slashing watermarks (shared across BLS & PQ), `EpochLease`, `IntraBootBurstGuard`, and `tz-v5` `Fixed` / `Orbit` closed sets, then derive `Keccak256("TZ-V25-DUTY-V1" || [duty_tag] || chain_id_be || gvr || ssz_signing_root) || slot_or_epoch_be`.
2. **EIP-8483 Registration PoP (`EIP-8483-V25-POP-V1`)**: Binds `contract_domain`, `gvr`, 32-byte BE `chain_id`, `slot_id`, `role`, `pq_data` (`80 B` Validator / `40 B` Builder), optional `bls_pk`, and optional `erc8517_account`, burning the selected unused `pop_leaf` via `AnchorV5` before WOTS+C signing.
3. **Production Gate**: Default production TA (`TA_FEATURES=""`) remains strictly BLS-only, and `experimental-suites` without `v25-dev-unlocked` stays fail-closed (`InvalidScheme`) until G6 network freeze criteria are satisfied.
