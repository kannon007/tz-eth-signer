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

## 2. Completed Five-Layer Clean-Slate Architecture (`v0.6.0-dev` M1+M2)

| Layer | Crates / Paths | Completed Implementation |
|---|---|---|
| **1. Crypto & Vectors** | `crates/keccak256_v25`, `crates/lean_xmss_v25`, `crates/tz-signer-core/src/crypto/{lean_vrf,erc8517}.rs`, `test-vectors/` | `#![no_std]` `bindings-v0.26.0` (`#68` `pruning-160`) `leanXMSS`, `#![no_std]` streaming SHAKE256 `leanVRF` (`eth-xmss-vrf v0.7.0`, `40 B` `vrf_root`, `1,320 B` `VRFProof`), upstream SLIP-0010 `ERC-8517` (`xmss_seed` + `vrf_seed`), plus 12/29 `EIP-8483` & Lido `LIP-46` (`31` calls + `9` files) vectors and native `ethereum/EIPs#13059` (`attest_schema_version = "1"`, `optee-rpmb-v5`) vectors verified by `scripts/verify_eip8559_ext.py`, `scripts/verify_eip8483_lip46_leafcheck.py`, `scripts/verify_izar_cl_interop.py`, and pinned `leafcheck 0.6.0`. |
| **2. Policy, BootSeal & Panic-Free Wire** | `crates/tz-v5`, `crates/tz-signer-wire` | `V5_MAX_VALIDATORS = 48`, `production_pq_enabled() == false`, `BootSeal` (`88 B`), `ManifestV5` (`208 B`), `AnchorV5` (`48 B`), `SwmTableV5` (`4,105 B` = `73 B` header + `48×84 B` `TZSW\x05B` pages = `17` frames), native `#13059` `EIP-8559-TARGET-BIND-V1` (`91 B`) + `EIP-8559-HANDOVER-V1` (`attest_schema_version = 1`, `OPTEE_RPMB_V5_PROFILE = "optee-rpmb-v5"`), `classify_disk` (`B0 / P1..P5 / T1..T5 / F1..F4`); panic-free `pq_v25`/`pq_v25_ext`/`pq_v25_handover`/`pq_v25_vrf`/`types/izar.rs`/`admin_auth_v25` (`0` `assert_eq!`), bounded zero-upfront-alloc `codec.rs`/`bounded.rs`, all **15** `CMD_*_V25` (`0x0009..=0x0017`). |
| **3. Secure World Engine & TA** | `crates/tz-signer-core`, `crates/tz-signer-ta` | Compile-time isolated `EngineStore` (`LegacyV4` vs `V5CleanSlate`); `V5_DATA_VERSION = 8`, `V25_CEREMONY_VERSION = 7` (fail-closed rejection of older `v5/v6/v7` disks); bidirectional F4 mutual exclusion (`MixedLegacyV4`); hardware-bound `TZ-SIGNER-ADMIN-V6` + retired admin XMSS leaf watermarks; `ERC-8517` SLIP-0010 + `leanVRF` (`CMD_REVEAL_VRF_V25` `0x0016` / `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25` `0x0017`, `0` RPMB writes / `0` XMSS leaf burn); 12/29 `EIP-8483` dual-domain TA-authoritative PoP (`80 B` Validator with non-zero `vrf_root` / `40 B` Builder); unified single/multi-slot (`k = 1..=48`) atomic freeze (`FreezeBundleRecordV5` `TZF2` -> `AnchorV5(gen==0, REVOKED)` -> F3 `0`-write `CMD_GET_FROZEN_BUNDLE_V25` re-export); `ImportValidatorV25` unconditional `HandoverLocked` refusal -> `#13059` target-bound tombstone unlock (`UnlockedByTombstone`) or independent M-of-N `EmergencySkipAheadRecoverV25` (`UnlockedByEmergencySkip`); multi-object `rpmb_v5.rs` (`19` frames/hot commit); `v25-dev-unlocked` S-EL0 telemetry (`11,160 B` / `101,017 B` / `45,024 B`). |
| **4. Normal World HTTP & Admin CLI** | `crates/tz-signer-http`, `crates/tz-admin-cli` | P2-3 strict `--bind` vs `--admin-bind` distinct-CA mTLS boundary; standard Remote Signing API (`GET /api/v1/eth2/publicKeys?scheme=bls|leanxmss`, `POST /api/v1/eth2/sign/{identifier}` for all 6 Izar duties + `VOLUNTARY_EXIT` + `PQ_VRF_PROOF`, `Accept: text/plain` & `application/json`, `b=32` `.tzw5`/`.tzvr5` auto-resolution & corrupt eviction with `0` SMC / `0` DPA strikes, plus gated `/api/v1/v25/status` diagnostics); `16` `v25-*` CLI subcommands (including `v25-finalize-tree` `.tzr5`, offline `v25-build-witness` `.tzw5`/`.tzvr5`, `v25-export-eip8559 --reexport-frozen`, `v25-import-eip8559 --all-slots` full pre-check, `v25-sign-pop` 12/29 & Lido `LIP-46` calldata, `v25-import-validator --vrf-seed-file`), hybrid `Ed25519 + leanXMSS v0.25` admin signer (atomic multi-signer pre-checks + fail-safe per-directory `.xmss-journal.json`), native `#13059` JSON codec (`attest_schema_version: "1"`, `profile: "optee-rpmb-v5"`, rejecting legacy `tz_handover`/schema `2`), and `diag.rs` fail-closed 3-channel URL/secret redaction. |
| **5. Direct `/dev/tee0` Harness & QEMU Phase 1a..3g** | `optee/qemu-harness`, `optee/scripts/verify_v5_p0_qemu.sh` | `keccak256_v25` optional in default harness (G1 clean); 15-command front-gate rejection (`Phase 1a/2a`), bidirectional F4 (`Phase 3a/1b/2b`), `BootSeal S1..S5`, live 3-strike DPA lockout/reset, unified multi-slot freeze + cold-reboot F3 `0`-write re-export (`delta == 0`) + mandatory `verify_eip8559_ext.py` & pinned `leafcheck 0.6.0` (`Phase 3f`), Board C 4-shot replay refusal, Board B unlock & reboot, and `Phase 3g` M2 live interop (12/29 EIP-8483 PoP + LIP-46 + 6 Izar duties + `CMD_REVEAL_VRF_V25` + `b=32` VRF L10 parity). |

---

## 3. Target-Board-Bound `#13059` Handover Sequence (`v0.6.0-dev`)

1. **Pre-initialize replacement Board B**: Run `v25-init --tee ...` through `P5Sealed` and capture Board B's status file (`tz-admin-cli v25-status --tee > ./board_b_status.json`).
2. **Freeze & export on Board A**: Run `tz-admin-cli v25-export-eip8559 --tee --freeze-for-handover --target-status-file ./board_b_status.json --out frozen.json --signer ...` (atomically freezes all `1..=48` active slots via `EIP-8559-TARGET-BIND-V1` 91 B -> `TZF2` -> `AnchorV5(gen==0, REVOKED)` -> per-slot `EIP-8559-HANDOVER-V1` signatures; recoverable read-only via `--reexport-frozen`).
3. **Import & unlock on Board B**: Provision slots via `v25-import-validator` (plus `v25-finalize-tree` / `v25-promote` for `b = 32`) and run `tz-admin-cli v25-import-eip8559 --tee --all-slots --file frozen.json --expected-source-device-pk 0x<pk_A> --require-tombstone --expect-all-locked-unlocked --signer ...`; any third Board C is cryptographically rejected (`0` RPMB writes).

---

## 4. Duty-Specific Message & Leaf Rules (Enforced Inside TA)

The TA never accepts raw caller-supplied 40-byte signing payloads:

1. **Consensus Duties (`consensus-specs v1.7.5` Izar)**: `CMD_SIGN_V25` / `CMD_SIGN_BATCH_V25` accept structured `V25ConsensusDuty` across all 6 Izar duties (`BlockProposal`, `Attestation`, `PayloadAttestation` PTC, `ProposerPreferences`, `ExecutionPayloadEnvelope` Heze/Izar, `BuilderBid`) + `VoluntaryExit`, enforce strict Validator vs Builder permissions, GVR, fork version, shared BLS/PQ EIP-3076 watermarks, `EpochLease`, `IntraBootBurstGuard`, and `tz-v5` `Fixed` / `Orbit` closed sets, and compute exact `40 B = compute_signing_root(obj, domain) || [0u8; 8]` (legacy `"TZ-V25-DUTY-V1"` removed).
2. **`EIP-8483` (12/29) Registration PoP**: Uses dual domain constants (`VALIDATOR_POP_DOMAIN` / `BUILDER_POP_DOMAIN`), `preimage (152 B) = pop_domain(32) || u256_be(chain_id)(32) || bls_pubkey(48) || xmss_pubkey(40)` -> `message (40 B) = keccak256(preimage)(32) || 0x00*8` (legacy `"EIP-8483-V25-POP-V1"` removed), TA-authoritative `pq_data` (`80 B` Validator rejecting zero `vrf_root` / `40 B` Builder), burning the selected unused `pop_leaf` via `AnchorV5` before WOTS+C signing.
3. **`leanVRF` (`eth-xmss-vrf v0.7.0`)**: `CMD_REVEAL_VRF_V25` (`0x0016`) reveals `40 B` `output` + `1,320 B` `VRFProof` (`0` RPMB writes, `0` XMSS leaf burn, Validator-only, `b=32` verifies `climb == vslot.vrf_root` before release); `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25` (`0x0017`) exports `1..=16` public `40 B` level-10 VRF roots.
4. **Production Gate**: Default production TA (`TA_FEATURES=""`) remains strictly BLS-only, and `experimental-suites` without `v25-dev-unlocked` stays fail-closed (`InvalidScheme`) across all 15 `CMD_*_V25` (`0x0009..=0x0017`) until G6 network freeze criteria are satisfied.
