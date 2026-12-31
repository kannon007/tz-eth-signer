# `tz-eth-signer` V4.1 Architecture Specification (Production BLS Active / V4 PQ Retired)

> **Status**: **Production BLS12-381 V4.1 Engine Active** (`TA_FEATURES=""`, `SWM_V4_RECORD_SIZE = 84 B` with `[24..80)` `reserved_v4_compat`, `TZV4` on-disk layout compatible). **Legacy V4 PQ (`leanXMSS` rev `28368657`, V4 VRF, `/api/v1/pq/*`, `.tzwt`/`.tzvr`) was permanently retired and removed in `v0.6.0` (M3)** in favor of the clean-slate V5 PQ architecture in [`docs/ARCHITECTURE_V5.md`](ARCHITECTURE_V5.md).
> **Target**: Lido LEGO RFP #12209 (Production BLS12-381 Web3Signer v1.4.0 Remote Signer)
> **License**: Dual `MIT OR Apache-2.0` (`Rust >= 1.96`, pinned via `rust-version = "1.96"`)

---

## 1. Executive Summary & Core Design Philosophy

`tz-eth-signer` V4.1 is the active default production **BLS12-381 Web3Signer v1.4.0** remote signer for Ethereum consensus validators (Phase0 through Gloas, all **18** consensus signing duties), built on **64-bit Arm TrustZone + OP-TEE OS 4.11+ + hardware eMMC 5.1 RPMB** (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y`).

**Production V4.1 enforces a strict Split-Trust TrustZone microkernel with G1 compile-time isolation:**
- **Trusted Secure World (`tz-signer-ta` + `tz-signer-core` + `tz-signer-wire`, `#![no_std]`, `TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION | TA_FLAG_INSTANCE_KEEP_ALIVE`)**: Holds BLS12-381 validator secret keys (`blst 0.3.17`), M-of-N Ed25519 governance keys, and `X25519 + pq_psk` import/backup secrets exclusively inside OP-TEE `S-EL0` + `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`). Enforces EIP-3076 minimal slashing protection (`bls_source_epoch`, `bls_target_epoch`, `bls_block_slot`), `EpochLease`, and hardware `CNTPCT_EL0` (`TEE_GetSystemTime`) `IntraBootBurstGuard` via crash-atomic **6-object A/B ping-pong** RPMB commits (`*_a`/`*_b`) **before** computing or releasing any BLS signature.
- **Untrusted Normal World (`tz-signer-http`, `tz-admin-cli`, `std` Linux)**: Serves Web3Signer v1.4.0 over hardened HTTP/1.1 + HTTP/2 mutual TLS (`axum`, `tokio-rustls`, `serde_json`), enforces P2-3 strict dual-tier `--bind` (consensus) vs `--admin-bind` (distinct-CA admin mTLS) listener separation, batches up to `64` BLS requests into a single crash-atomic `CMD_SIGN_BATCH` Group Commit, and supports ERC-2335 (`pbkdf2`/`scrypt` + NFKD) encrypted keystore import and M-of-N Ed25519 administration via `Zeroizing` mode-`0600` `--*-file`/`--*-stdin` secret inputs.
- **G1 / G6 Isolation & Bidirectional F4 Mutual Exclusion**: Default production builds (`TA_FEATURES=""`, `HARNESS_FEATURES=""`) have **0 dependency reachability** to `tz-v5`, `lean_xmss_v25`, or `keccak256_v25`, **0 Git dependencies**, and `tz_v5::production_pq_enabled() == false`. V4.1 BLS RPMB disks and V5 Clean-Slate PQ RPMB disks are bidirectionally mutually exclusive (`F4 MixedLegacyV4` hard stop; no in-place upgrade).

---

## 2. Hard Security Invariants (Production BLS V4.1)

| ID | Invariant | V4.1 Enforcement Mechanism |
| :--- | :--- | :--- |
| **I1** | **Zero BLS Slashing & Crash-Atomic Persistence** | EIP-3076 minimal slashing protection (`bls_source_epoch`, `bls_target_epoch`, `bls_block_slot`; `att.slot / spe == target.epoch`, strict FFG surround/double-vote checks, monotonic `Block`/`BlockV2` slot check) persisted in `tz_signer_swm_v4_{a,b}` (`SWM_V4_RECORD_SIZE = 84 B` with `[24..80)` `reserved_v4_compat` pass-through + `48 B` `TZAB` A/B envelope) via crash-atomic **A/B ping-pong** commits **before** `blst` signing and mandatory self-verification. Duplicate `bls_pk` imports are rejected across slots. |
| **I2** | **Zero Secret Exfiltration & Hardened Control Plane** | Validator `bls_sk` never leaves Secure World in plaintext (default `TEE_GenerateRandom`). External import/backup mixes a locally provisioned `/dev/tee0` 256-bit `pq_psk` into `HKDF-SHA256(X25519 \|\| pq_psk)` + ChaCha20-Poly1305 (rejecting remote HTTP `--pq-psk-file`/`--pq-psk-stdin` on `init` and duplicate `ephemeral_x25519_pk`; all CLI secrets require `Zeroizing` `0600` `--*-file`/`--*-stdin` inputs). M-of-N (`1..=7`) admin governance enforces strict RFC 8032 **Ed25519** (`TZ-SIGNER-ADMIN-V4`, monotonic `admin_nonce`, raw-bytes verification before `AdminAction` decode; legacy V4 `xmss_pk` is rejected). |
| **I3** | **Anti-Clock-Tampering, Anti-Rollback & Safe Failover** | `CFG_REE_FS=n`, `CFG_RPMB_FS=y`, `CFG_TA_VERSION_DB_RPMB=y`, `TA_FLAG_INSTANCE_KEEP_ALIVE`. Never reads Linux `CLOCK_REALTIME`. Enforces RPMB-persisted `EpochLease [min_epoch, max_epoch]` (with `(max_epoch + 1) * spe` overflow validation and timestamp-derived `ValidatorRegistration` lease from `vr.timestamp` + `policy.genesis_time`) **and** the anchored intra-boot `CNTPCT_EL0` (`TEE_GetSystemTime`) `IntraBootBurstGuard` (`spe` cold catch-up, `4`-slot boot allowance, `+1` credit per `12 s` capped at `max(spe, 4)`, `16`-epoch onboarding window, committed even on non-slashing BLS duties). |
| **I4** | **Immutable Network / Chain Isolation** | `(genesis_validators_root, genesis_fork_version, chain_id, NetworkClass::Testnet \| Mainnet)` is bound immutably in `tz_signer_vault_v4_{a,b}` at `CMD_INIT` and authenticated into `TZ-SIGNER-ADMIN-V4` digests and `TZ-SIGNER-IMPORT-V4` / `TZ-SIGNER-BACKUP-V4` AEAD salt/AAD. `BuilderRequestAuth` is gated by `PolicyConfig.allow_builder_request_auth` (default `false`) + `EpochLease`. |
| **I5** | **Bidirectional F4 Mutual Exclusion & G1/G6 Isolation** | `EngineStore::LegacyV4` (`open_legacy_v4`) probes and rejects any V5/v25 RPMB object (`TEE_ERROR_STORAGE_NOT_AVAILABLE` / `StorageError`), while `V5CleanSlate` hard-stops (`F4 MixedLegacyV4`) on any V4 object. Default production builds (`TA_FEATURES=""`) exclude all V5 PQ crates; retired legacy V4 PQ SMC IDs (`0x0005`, `0x0006`, `0x0008`) return `InvalidFrame`, and non-BLS `scheme_id` returns `InvalidScheme`. Normal World enforces P2-3 strict `--bind` vs `--admin-bind` distinct-CA mTLS separation (`/api/v1/tz/*` returns `404` on `--bind`; `--admin-bind` refuses plaintext even on loopback). |
| **I6** | **Single-Instance TCB & Bounded Memory Safety** | `TA_FLAG_SINGLE_INSTANCE \| TA_FLAG_MULTI_SESSION \| TA_FLAG_INSTANCE_KEEP_ALIVE` (no `CONCURRENT`, zero `std`/`tokio`/`axum`/`serde_json`/`rayon`, zero threads/locks). SMC inputs (`<= 2 MiB`) use fallible `try_reserve_exact` copy-in into `ZeroizingBuf`, bounded `serde::Deserialize` `Vec` caps (`bounded.rs`, `codec.rs`), command-specific `min_output_capacity` pre-checks before any RPMB write, and zero raw `object_root` blind signing across all 18 strongly typed SSZ BLS duties. |

---

## 3. System Topology & Crash-Atomic BLS Group Commit Flow

```text
  Ethereum CL Validator Clients (Lighthouse, Prysm, Nimbus, Teku, Lodestar)
                     |  HTTPS + Mutual TLS (HTTP/1.1 & HTTP/2, isolated TLS pool)
+--------------------v---------------------------------------------------------+
|  UNTRUSTED NORMAL WORLD (Linux, std)                                         |
|                                                                              |
|  tz-signer-http (axum + tokio-rustls + serde_json)                           |
|   ├── --bind (Consensus mTLS): Web3Signer v1.4.0 BLS API (18 Phase0..Gloas   |
|   │   duties), /upcheck, /metrics (/api/v1/tz/* always returns 404)          |
|   ├── --admin-bind (Distinct-CA Admin mTLS, plaintext refused even loopback):|
|   │   opt-in /api/v1/tz/{status,pubkeys,init,admin} proxy                    |
|   ├── listener.rs: Pre-auth TLS semaphore (128, 3s), max_conns=256, H2=64,   |
|   │   HTTP/1 header/idle timeouts (10s/120s), 15s graceful shutdown drain    |
|   └── GroupCommitScheduler (1..=64 BLS items -> single CMD_SIGN_BATCH)       |
+--------------------------------------|---------------------------------------+
                                       | OP-TEE SMC (bounded TZV4 postcard)
==================== TrustZone Boundary (TZASC + TF-A BL31) ====================
                                       |
+--------------------------------------v---------------------------------------+
|  TRUSTED SECURE WORLD (OP-TEE 4.11+ S-EL0, #![no_std], KEEP_ALIVE)           |
|  CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y                       |
|                                                                              |
|  tz-signer-ta -> tz-signer-core (EngineStore::LegacyV4, zero threads/locks)  |
|   ├── SSZ & Policy: Phase0..Gloas SSZ roots (18 duties), EpochLease,         |
|   │   CNTPCT_EL0 IntraBootBurstGuard, BuilderRequestAuth fail-closed gate    |
|   ├── HotLedger (EIP-3076): Write-ahead 84 B/slot swm_v4 A/B ping-pong       |
|   │   commit (*_a / *_b + monotonic gen) BEFORE blst signing + self-verify   |
|   └── Primitives: blst 0.3.17 | Ed25519 (RFC 8032) | X25519 + pq_psk AEAD    |
+--------------------------------------|---------------------------------------+
                                       | HMAC-SHA256 authenticated frames
                         +-------------v-------------+
                         |   eMMC 5.1 RPMB Partition |
                         | (Fused SoC HUK + Counter) |
                         +---------------------------+
```

---

## 4. Workspace Structure & Dependency Policy (Default `TA_FEATURES=""`)

Across the repository (`v0.6.0` M3), every non-vendored source and test `.rs` file (`209` files total across V4.1 BLS and feature-gated V5) stays within the **`<= 850`-line** cap (`max = 836`), with **0 Git dependencies** and **100% permissive licenses** (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `Zlib`, `Unicode-3.0`, `CDLA-Permissive-2.0`):

```text
crates/
├── tz-signer-wire/       (#![no_std] + alloc, forbid(unsafe_code))
│   └── TZV4 postcard framing, bounded.rs & codec.rs per-Vec serde caps, batch_wire.rs
│       (SignBatchItem::Bls), 5 active V4.1 SMC commands (0x0001..0x0004, 0x0007),
│       12 AdminActions (0..=11), Phase0..Gloas consensus DTOs
├── tz-signer-core/       (#![no_std] + alloc, forbid(unsafe_code))
│   ├── src/crypto/       (bls.rs, admin_auth.rs [RFC 8032 Ed25519 + X25519/pq_psk AEAD])
│   ├── src/ledger/       (bls_eip3076.rs, swm_codec.rs [84 B + reserved_v4_compat], storage.rs)
│   ├── src/fork/         (ssz_root/ [Phase0..Gloas], pq_consensus.rs, burst.rs)
│   └── src/{vault,admin,admin_keys,batch,engine,engine_v4}.rs
├── tz-signer-ta/         (#![no_std], OP-TEE S-EL0, standalone Cargo.toml)
│   └── build.rs (KEEP_ALIVE), main.rs (ZeroizingBuf SHM + min_output_capacity pre-check),
│       rpmb.rs & rpmb_ab.rs (6-object A/B ping-pong PrivateRpmb, 1.5 MiB cap), attest.rs
├── tz-signer-http/       (std Linux, forbid(unsafe_code))
│   └── main.rs, cli.rs, tls.rs, admin_tls.rs (P2-3 distinct-CA mTLS), listener.rs,
│       server.rs (/upcheck, /metrics, Web3Signer v1.4.0 BLS routes), api_types.rs,
│       bls_dto.rs, gloas_dto.rs, scheduler.rs, transport.rs (OpteeTransport)
├── tz-admin-cli/         (std Linux, forbid(unsafe_code))
│   └── 11 BLS clap subcommands, ceremony.rs, eip2335.rs (PBKDF2 + scrypt + NFKD),
│       secret_input.rs (0600 --*-file/--*-stdin), diag.rs & diag_redact.rs,
│       client.rs (.redirects(0)), commands.rs, commands_import.rs, commands_ops.rs
└── tz-signer-tests/      (Zero-mock real test suite: SSZ, EIP-3076, BLS, Web3Signer v1.4.0)
```

### Strict Dependency Boundary (Default Production `TA_FEATURES=""`)
- **Allowed inside Secure World (`tz-signer-ta` / `tz-signer-core` / `tz-signer-wire`)**: `optee-utee`, `blst` (`0.3.17`, `no-threads`), `sha2`, `hkdf`, `chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, `serde`, `postcard`, `zeroize`, `subtle`. **Forbidden**: `tokio`, `axum`, `serde_json`, `rayon`, `std`-only crates, database crates, `tz-v5`, `lean_xmss_v25`, `keccak256_v25`, or `unsafe` outside `tz-signer-ta` FFI/singleton boundary.
- **Allowed in Normal World (`tz-signer-http` / `tz-admin-cli`)**: `tokio`, `axum`, `hyper`, `hyper-util`, `tokio-rustls`, `rustls`, `serde_json`, `hex`, `clap`, `ureq`, `zeroize`, `optee-teec` (optional `--features optee`). **Zero Git dependencies** across all `Cargo.toml` manifests.

---

## 5. Exact Data Layouts & Crash-Atomic 6-Object A/B Ping-Pong RPMB Design (`v4`)

State uses **3 logical `PrivateRpmb` slots across 6 A/B ping-pong objects** (`*_a` / `*_b`), each wrapped in `[MAGIC("TZAB") | gen: u64 LE | payload_len: u32 LE | payload | SHA-256(header || payload)]` (`48 B` overhead, bounded `16 KiB` chunked I/O, `MAX_RPMB_OBJECT_BYTES = 1.5 MiB`). Every `commit_slot` writes `gen + 1` to the inactive side and strictly checks `truncate()` errors before flipping `(active_side, gen)`.

### 5.1 Cold Vault (`tz_signer_vault_v4_{a,b}` — written ONLY on `CMD_INIT` / `CMD_ADMIN`)
- `magic`: `b"TZV4"`, `version: u8 = 4`, self-delimiting `postcard` payload + trailing `32 B` `SHA-256` tag.
- **Immutable Chain Lock**: `genesis_validators_root: [u8; 32]`, `genesis_fork_version: [u8; 4]`, `chain_id: u64`, `network_class: NetworkClass` (`Testnet | Mainnet`).
- **Control Plane**: `admin_nonce: u64`, `admin_policy` (M-of-N Ed25519, `1..=7`; `admin_xmss_last_leaves` retained in wire/disk layout for V4.1 binary compatibility, unused by Ed25519-only V4.1), `import_x25519_sk: [u8; 32]`, `pq_psk: [u8; 32]`.
- **Policy & Compat Bounds**: `preset`, `capella_fork_version`, `fee_recipient_allowlist`, `allow_any_fee_recipient`, `max_gas_limit`, `allow_voluntary_exit`, `allow_deposit`, `allow_builder_request_auth` (default `false`), `genesis_time: Option<u64>`, `pq_mode` (layout compat), `epoch_lease: EpochLease { min_epoch, max_epoch }`, `region_bounds: [LeafRegionBounds; 4]` (layout compat).
- **Validator Secrets**: Indexed by `ValidatorSlotId(u16)`: `scheme_id: u16` (`SCHEME_BLS = 0x0001`), `bls_sk`, `bls_pk` (optional legacy fields preserved as `None` in positional `TZV4` layout for 100% disk compatibility with existing V4.1 BLS deployments).

### 5.2 Append-Only Directory (`tz_signer_sdir_v4_{a,b}`)
`magic`: `b"TZSD"`, `version: u8 = 4`, trailing `32 B` `SHA-256` tag. Maps `ValidatorSlotId(u16)` to `bls_pk: Option<Bytes48>` (`O(1)` lookup via in-RAM `bls_index`).

### 5.3 Hot Mutable Ledger (`tz_signer_swm_v4_{a,b}` — ONLY slot written on `CMD_SIGN_BATCH`)
Fixed **`SWM_V4_RECORD_SIZE = 84 bytes`** per validator slot (`41 B` header `TZSW\x04` + GVR + count + `84 B × N` + `32 B` inner SHA-256 tag = `157 B` for 1 val, **`4,105 B`** for 48 vals [`+ 48 B` A/B envelope = `4,153 B`, **`18` RPMB frames**], `10,825 B` for 128 vals):

| Offset | Size | Field | Semantics |
|---:|---:|---|---|
| `0` | `24 B` | `bls_source_epoch`, `bls_target_epoch`, `bls_block_slot` (`3 × u64`) | EIP-3076 minimal slashing protection (FFG surround/double-vote & monotonic `Block`/`BlockV2` slot watermark) |
| `24` | `56 B` | `reserved_v4_compat: [u8; 56]` | Opaque pass-through preserving exact 84-byte binary compatibility with existing V4.1 BLS RPMB disks |
| `80` | `4 B` | `flags: u16`, `witness_fail_strikes: u8`, `reserved: u8` | Presence bits (`HAS_BLS_BLOCK`, `HAS_BLS_ATT`, `ACTIVE_BLS`), permanent `TOMBSTONE` bit, and V4.1-compat DPA strike counter (`DPA_MAX_STRIKES = 3`) |
| **Total** | **`84 B`** | **Fixed per-validator hot record** | **100% binary compatible with existing V4.1 BLS RPMB partitions** |

---

## 6. SMC Command Contract, Web3Signer Duties & CLI Surface

### 6.1 Active V4.1 SMC Commands (Bounded `TZV4` `postcard` Frames)
| Command | ID | Mutates RPMB? | Purpose |
|---|---:|---|---|
| `CMD_INIT` | `0x0001` | Vault/Sdir/Swm | One-time initialization: immutable chain lock, M-of-N Ed25519 admin set, `EpochLease`, `PolicyConfig`, optional local `/dev/tee0` `pq_psk`. |
| `CMD_GET_STATUS` | `0x0002` | No | Public status, `admin_nonce`, `EpochLease`, `PolicyConfig`, active/tombstoned slot counts. |
| `CMD_GET_PUBKEYS` | `0x0003` | No | List active BLS public keys (`<= 2 MiB` read-only output with bounded `ShortBuffer` grow-retry in `OpteeTransport`). |
| `CMD_ADMIN` | `0x0004` | Vault (+Sdir/Swm) | M-of-N strict RFC 8032 Ed25519 authenticated (`TZ-SIGNER-ADMIN-V4`) dispatch supporting all **12** `AdminAction`s (`0..=11`): `GenerateKey` (`SCHEME_BLS` only), `ImportEncryptedKeys` (`SCHEME_BLS` only, `HKDF(X25519 \|\| pq_psk)`), `DisableKey`, `ExportEncryptedBackup`, `UpdateEpochLease`, `SkipAheadRecover`, `RotateAdminSet`, `UpdatePolicy`, `SignPreSignedExit`, `ImportSlashingInterchange`, `ExportSlashingInterchange`, `ResetDpaLockout`. |
| `CMD_SIGN_BATCH` | `0x0007` | **Swm ONLY** | Crash-atomic BLS Group Commit (`1..=64` `SignBatchItem::Bls`): checks tombstone -> `check_payload_policy` -> `EpochLease` -> SSZ `compute_payload_signing_root` -> EIP-3076 watermarks -> `CNTPCT_EL0` `IntraBootBurstGuard` -> **commits A/B `swm_v4` once** (and commits `burst` even on non-slashing BLS duties) -> signs & self-verifies with `blst`. |

*(Retired legacy V4 PQ command IDs `0x0005`, `0x0006`, `0x0008` are removed and return `TaError::InvalidFrame`; feature-gated V5 Clean-Slate PQ commands `0x0009..=0x0017` are absent in default `TA_FEATURES=""` builds.)*

### 6.2 Web3Signer v1.4.0 HTTP API (All 18 Consensus Duties) & CLI Surface
- **Consensus Listener (`--bind`, mTLS required off loopback)**:
  - `GET /upcheck`, `GET /api/v1/eth2/publicKeys`, `GET /metrics` (disable via `--enable-metrics=false`).
  - `POST /api/v1/eth2/sign/{pubkey}` supporting all **18** Web3Signer v1.4.0 Phase0..Gloas BLS duties (`AGGREGATION_SLOT`, `AGGREGATE_AND_PROOF`, `AGGREGATE_AND_PROOF_V2`, `ATTESTATION`, `BLOCK`, `BLOCK_V2`, `DEPOSIT`, `RANDAO_REVEAL`, `VOLUNTARY_EXIT`, `SYNC_COMMITTEE_MESSAGE`, `SYNC_COMMITTEE_SELECTION_PROOF`, `SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF`, `VALIDATOR_REGISTRATION`, `EXECUTION_PAYLOAD_BID`, `EXECUTION_PAYLOAD_ENVELOPE`, `PAYLOAD_ATTESTATION_MESSAGE`, `PROPOSER_PREFERENCES`, and policy-gated `BUILDER_REQUEST_AUTH`).
  - All `/api/v1/tz/*` routes return `404 Not Found` on `--bind`.
- **Admin Listener (`--admin-bind`, opt-in `--enable-admin-http=true`, distinct-CA mTLS mandatory even on loopback)**:
  - Proxies `GET /api/v1/tz/status`, `GET /api/v1/tz/pubkeys`, `POST /api/v1/tz/init`, `POST /api/v1/tz/admin`.
- **Production BLS `tz-admin-cli` (`11` Subcommands)**: `admin-keygen`, `init`, `keygen`, `disable-key`, `reset-dpa-lockout`, `import` (ERC-2335 PBKDF2/scrypt + NFKD, `--bls-sk-file`, or `--backup`), `backup`, `update-lease`, `skip-ahead-recover`, `presigned-exit`, `status`.

---

## 7. Hardware Targets & Clean-Slate Path to V5 PQ

| Tier | Reference Hardware (Off-the-Shelf, 0 NDA) | Retail Price | Open Trust Root | RPMB Partition |
|---|---|---:|---|---|
| **Tier 1: Entry CSM / Solo** | `STM32MP257F-DK` (2× A35 @ 1.5 GHz, 4 GB RAM, 8 GB eMMC 5.1) | **`~$103`** (`~$135` kit) | Mainline TF-A + OP-TEE, SAES HUK, BSEC Secure Boot | `512 KiB` (~500+ BLS slots) |
| **Tier 2: Pro CSM / On-Prem** | `i.MX 8M Plus` SBC (`DEBIX Model A` / `phyBOARD-Pollux`, 4× A53 @ 1.8 GHz) | **`$146–$240`** | Mainline TF-A + OP-TEE (`CAAM`), HABv4 Secure Boot | `4 MiB` (~1,000–2,000+ BLS slots) |

- **Reproducible Reference Build & Live QEMU Evidence**: See [`audit/v5_validation_report.md`](../audit/v5_validation_report.md) §5 for deterministic AArch64 `:ro` dual-build checksums (`TA_FEATURES=""`, `546,168 B` `.ta` / `545,584 B` ELF, `0` G1/dead-symbol hits) and Phases `1a`/`2a`/`1b`/`2b`/`3a` live QEMU ARMv8 OP-TEE `4.11.0` (`RPMB_EMU=1`) verification.
- **No In-Place Upgrade to V5 PQ**: V4.1 BLS and V5 Clean-Slate PQ (`leanXMSS` v0.25/`bindings-v0.26.0` + `leanVRF` + native `#13059` EIP-8559 handover) are bidirectionally mutually exclusive (`F4 MixedLegacyV4`). See [`docs/ARCHITECTURE_V5.md`](ARCHITECTURE_V5.md) and [`docs/V5_V25_MIGRATION.md`](V5_V25_MIGRATION.md) for clean-slate V5 provisioning and G6 production-gate requirements.
