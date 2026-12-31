# `tz-eth-signer` V4.1 Architecture Specification (Production BLS Active / V4 PQ Retired)

> **Status**: **Production BLS12-381 V4.1 Engine Active** (`TA_FEATURES=""`, `SWM_V4_RECORD_SIZE = 84 B` with `[24..80)` `reserved_v4_compat`, `TZV4` on-disk layout compatible). **Legacy V4 PQ (`leanXMSS` rev `28368657`, V4 VRF, `/api/v1/pq/*`, `.tzwt`/`.tzvr`) was permanently retired and removed in `v0.6.0` (M3)** in favor of the clean-slate V5 PQ architecture in [`docs/ARCHITECTURE_V5.md`](ARCHITECTURE_V5.md).
> **Target**: Lido LEGO RFP #12209 (Production BLS12-381 Web3Signer v1.4.0 Remote Signer)
> **License**: Dual `MIT OR Apache-2.0` (`Rust >= 1.96`, pinned via `rust-version = "1.96"`)

---

## 1. Executive Summary & Core Design Philosophy

Ethereum's accelerated Post-Quantum Consensus roadmap (`EIP-8483` registration, `EIP-8530` PQ Gasper, `PR #12904` PQ Orbit, targeting H1 2027) replaces stateless BLS12-381 signatures with stateful hash-based **`leanXMSS`** signatures and **Merkle-tree RANDAO VRF** reveals.

Compared to BLS, `leanXMSS` introduces five hard physical constraints (verified directly against `leanEthereum/leanVM` `rev 283686575c4e81790591d2c6e3ed21c69c0e3bbe`):
1. **Catastrophic leaf reuse**: Reusing a single `leanXMSS` leaf enables total private-key forgery (not just slashing).
2. **Non-monotonic multi-domain leaf assignment**: `EIP-8530` assigns leaves across disjoint ranges (PoP registration, `target_epoch` attestations, `(slot, type)` duties, general-purpose exits/preregistrations, builder bids).
3. **Tree RAM & cold-boot physics**: One height-16 subtree is `2 MiB` and costs `13.89M` Keccak-256 permutations to build; upstream `LeanXmssExpandedSecretKey` caches `18 MiB/validator`, which exhausts OP-TEE `TZDRAM` (~47 MiB) and stalls cold restarts by 15–22 seconds per validator.
4. **Randomizer grinding cost**: WOTS+C (`w=2, v=58, ZERO_DIGITS=6, TARGET_SUM=106`) requires `~1.05M` Keccak-256 permutations per signature (P95 `~3.15M`), while OP-TEE user TAs (`S-EL0`) cannot spawn threads and mainline OP-TEE OS limits `CFG_NUM_THREADS=2..4`.
5. **Provisioning & governance quantum exposure**: Classical `X25519` key-import envelopes and `Ed25519`-only admin quorums are vulnerable to "Harvest-Now-Decrypt-Later" and CRQC admin forgery.

**V4.1 solves all five with a clean-slate Split-Trust Witness + Disjoint-Region A/B RPMB microkernel:**
- **Trusted Secure World (`tz-signer-ta`, `#![no_std]`, `TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION | TA_FLAG_INSTANCE_KEEP_ALIVE`)**: Holds only `32 B` seeds (`< 64 KiB` stack scratch, **zero heap allocation during signing**, zero threads/locks). Enforces consensus-agnostic disjoint `u32` `LeafRegion` anti-reuse in hardware `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`) via crash-atomic **A/B ping-pong** objects (`*_a`/`*_b`) **before** releasing any signature. Per-signature Secure World CPU work is **322 Keccak permutations (`~0.17 ms` projected on Cortex-A35; `1.84 ms` measured on x86_64 host)**.
- **Untrusted Normal World (`tz-signer-http`, `std` Linux)**: Persists authenticated binary-heap Merkle trees on disk (`.tzwt` `2,098,456 B` / `.tzvr` `4,194,412 B` with SHA-256 + local Merkle pre-SMC verification & bounded self-healing), runs striped multi-core `rayon` randomizer grinding over EF's official `keccak256` SIMD kernels, and batches up to `64` requests into a single crash-atomic RPMB Group Commit.
- **Lean Dual-Mode Codebase**: Replaces Phase-0's hand-rolled HTTP/JSON/CLI/wire parsers with mature permissive crates (`axum`, `tokio-rustls`, `serde_json`, `postcard`, `clap`, `ureq`, `rayon`, `leanEthereum/leanVM`), delivering full dual-mode BLS + `leanXMSS` + VRF + A/B RPMB + network/CLI hardening in **`14,772` production lines (`13,062` SLOC)** — smaller than Phase-0's BLS-only `16,668` lines — with **every source and test file `<= 448` lines** (`<= 450 L` cap).

---

## 2. Hard Security Invariants

| ID | Invariant | V4.1 Enforcement Mechanism |
| :--- | :--- | :--- |
| **I1** | **Zero `leanXMSS` Leaf Reuse & Zero Slashing** | Layer 2 (`XmssLeafLedger`) partitions `[0, 2^32)` into 4 pairwise-disjoint `LeafRegion`s (`SlidingBitmap` / `SequentialCursor`) + shared 24 B FFG & dual `BlockProposal` watermarks persisted in `TEE_STORAGE_PRIVATE_RPMB` via crash-atomic **A/B ping-pong** commits (`*_a`/`*_b` + monotonic `gen`) **before** computing WOTS chain values. Duplicate `xmss_seed` / `xmss_public_param` / `xmss_pk` imports are rejected. |
| **I2** | **Zero Secret Exfiltration & Quantum-Safe Control Plane** | Validator `bls_sk`, `xmss_seed`, and `vrf_seed` never leave Secure World in plaintext (default `TEE_GenerateRandom`). External import/backup mixes a locally provisioned `/dev/tee0` 256-bit `pq_psk` into `HKDF(X25519 \|\| pq_psk)` (rejecting remote HTTP `--pq-psk-file`/`--pq-psk-stdin` on `init` and duplicate `ephemeral_x25519_pk`; all CLI secrets require `Zeroizing` `0600` `--*-file`/`--*-stdin` inputs). M-of-N admin quorum supports Hybrid `Ed25519 + leanXMSS` with **decoupled monotonic admin leaves** (`admin_xmss_last_leaves`) + OS-locked (`.xmss-journal.lock`) crash-atomic CLI `.xmss-journal.json`. |
| **I3** | **Anti-Clock-Tampering, Anti-Rollback & Safe Failover** | `CFG_REE_FS=n`, `CFG_RPMB_FS=y`, `CFG_TA_VERSION_DB_RPMB=y`, `TA_FLAG_INSTANCE_KEEP_ALIVE`. Leaf selection never trusts Linux `CLOCK_REALTIME`. **Both BLS and PQ/VRF** enforce RPMB-persisted `EpochLease [min_epoch, max_epoch]` **and** the anchored intra-boot `CNTPCT_EL0` (`TEE_GetSystemTime`) slot-advancement burst guard (`spe` cold catch-up / `4`-slot intra-boot allowance + `1 slot / 10 s`, preventing Dual BLS `BlockV2` jumps to `lease_max_slot`); sequential PQ duties (`General`/`BuilderBid`) additionally enforce a **capped token bucket** (`8` max tokens, `+1 / 3 s`). `SkipAheadRecover` closes unset lower window bits (`MAX << diff`). |
| **I4** | **Immutable Network / Chain Isolation** | `(genesis_validators_root, genesis_fork_version, chain_id, NetworkClass::Testnet \| Mainnet)` is bound immutably in RPMB at `CMD_INIT` and authenticated into admin digests, VRF outputs, `TZ-CHUNK-MAC-KEY-V4` subkeys, and AEAD AAD. `BuilderRequestAuth` is gated by `PolicyConfig.allow_builder_request_auth` (default `false`) + `EpochLease`. |
| **I5** | **Anti-DPA Witness Ordering & 3-Strike Fuse** | Inside `CMD_SIGN_BATCH` and `admin_sign.rs`: (1) check `expected_leaf_index` (`TaError::CursorMismatch`, 0 DPA strikes) and `c_offset` range; (2) verify `top_signature` against `pk.merkle_root` (0 secrets, 0 RPMB writes); (3) verify `bottom_path` & `resolve_layer0_randomizer` (persisting a sticky **3-strike DPA lockout** in `swm_v4` on mismatch — and committing `admin_nonce` + `admin_xmss_last_leaves` alongside strikes in `admin_sign.rs` — until M-of-N `ResetDpaLockout`, never burning the leaf); (4) commit `swm_v4` and release WOTS chain values. `verify_64_macs` failures also persist DPA strikes. REE verifies authenticated `.tzwt`/`.tzvr` SHA-256 + local Merkle paths before every SMC call and self-heals corrupt files. |
| **I6** | **Single-Instance TCB & Bounded Memory Safety** | `TA_FLAG_SINGLE_INSTANCE \| TA_FLAG_MULTI_SESSION \| TA_FLAG_INSTANCE_KEEP_ALIVE` (no `CONCURRENT`, zero `std`/`tokio`/`serde_json`, zero heap alloc in `leanXMSS` signing). SMC inputs (`<= 2 MiB`) use fallible `try_reserve_exact` copy-in into `ZeroizingBuf`, bounded `serde::Deserialize` `Vec` caps (`bounded.rs`), and command-specific `min_output_capacity` pre-checks before any RPMB write. |

---

## 3. System Topology & Two-Step Zero-Lock Signing Flow

```text
  Stock / PQ CL Validator Clients (Lighthouse, Prysm, Nimbus, Teku, Lodestar)
                     |  HTTPS + Mutual TLS (HTTP/1.1 & HTTP/2, isolated TLS pool)
+--------------------v---------------------------------------------------------+
|  UNTRUSTED NORMAL WORLD (Linux Multi-Core, GB RAM + NVMe/eMMC)               |
|                                                                              |
|  tz-signer-http (axum + tokio-rustls + serde_json + rayon)                   |
|   ├── Web3Signer v1.4.0 BLS API + draft PQ leanXMSS / VRF / EIP-8483 PoP API |
|   ├── listener.rs: Pre-auth TLS semaphore (128, 3s), max_conns=256, H2=64,   |
|   │   HTTP/1 header/idle timeouts (10s/120s), 15s graceful shutdown drain    |
|   ├── witness_file.rs & pq_witness.rs: Authenticated .tzwt (2,098,456 B) /   |
|   │   .tzvr (4,194,412 B) binary-heap cache + pre-SMC verify + self-healing  |
|   └── GroupCommitScheduler (1..=64 items, smc_gate):                         |
|       Step 1: Batch CMD_DERIVE_R0 (bounded <=4/leaf + EpochLease, 0 RPMB)    |
|       Step 2: Striped multi-core rayon least_trial (EF keccak256 SIMD)       |
|       Step 3: Single CMD_SIGN_BATCH (boxed Xmss + expected_leaf_index)       |
+--------------------------------------|---------------------------------------+
                                       | OP-TEE SMC (bounded TZV4 postcard)
==================== TrustZone Boundary (TZASC + TF-A BL31) ====================
                                       |
+--------------------------------------v---------------------------------------+
|  TRUSTED SECURE WORLD (OP-TEE 4.11+ S-EL0, #![no_std], KEEP_ALIVE)           |
|  CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y                       |
|                                                                              |
|  tz-signer-ta -> tz-signer-core (zero locks, zero heap in PQ sign)           |
|   ├── Layer 4: Fork Adapters (BlsGloas | Eip8483Pop | PqGasper | PqOrbit)    |
|   ├── Layer 3: Witness Pre-Verifier (CursorMismatch -> top_sig -> 3-strike   |
|   │            bottom_path / r0 / VRF) + BLS/PQ EpochLease + CNTPCT_EL0      |
|   ├── Layer 2: Crash-Atomic Ledger (EIP-3076 + 4-Region XmssLeafLedger)      |
|   │            -> A/B Ping-Pong PrivateRpmb Group Commit (*_a / *_b + gen)   |
|   └── Layer 1: Crypto Primitives (blst | RustCrypto keccak 0.1.5 |           |
|                leanXMSS WOTS+C | VRF | Ed25519 | X25519+pq_psk AEAD)         |
+--------------------------------------|---------------------------------------+
                                       | HMAC-SHA256 authenticated frames
                         +-------------v-------------+
                         |   eMMC 5.1 RPMB Partition |
                         | (Fused SoC HUK + Counter) |
                         +---------------------------+
```

### Cryptographic Soundness of `CMD_DERIVE_R0` + `c_offset < 2^24`
In upstream `leanVM/crates/lean_xmss/src/wots.rs`, signing computes:
1. `base = Trunc16(Keccak256(pp || tweak(TWEAK_RANDOMIZER, layer, leaf) || seed || message))`
2. Least `c >= 0` such that `message_digest(pp, layer, leaf, base + c, message)` is a valid codeword (`ZERO_DIGITS == 6`, `sum(58 base-4 digits) == 106`; expected `c ≈ 1.05M`).

Splitting only step 2 across the TrustZone boundary preserves **full post-quantum unforgeability**:
- `TWEAK_RANDOMIZER` (`7`) is domain-separated from `TWEAK_PRF` (`0`, used for `wots_secrets`), and `randomizer = base + c` is published inside every signature; returning `base` leaks zero secret key bits. `CMD_DERIVE_R0` enforces `EpochLease` / active sequential cursor, a per-boot `<= 4` calls-per-`(slot, leaf)` cap (`MAX_DERIVE_R0_PER_LEAF`), and lazy/admin pruning of ineligible closed/out-of-lease/tombstoned entries when `r0_counts` reaches `8,192`.
- Inside `CMD_SIGN_BATCH`, the TA recomputes `base` itself (1 Keccak perm) and enforces **`c_offset < 2^24`** (16.7M window -> at most 4 bits of codeword choice -> collision forgery remains `>= 2^124` classical / `>= 2^62` quantum Grover). Values in `2^24..u32::MAX` are rejected immediately; invalid codewords after `bottom_path` passes record a persistent DPA strike without burning a leaf.
- For the `< 10^-7` tail where least valid `c >= 2^24` (or `c_offset == u32::MAX`), the TA transparently falls back to in-TA `least_trial` (`0%` signing failure rate).
- **Layer-1 (`top_sig`) Determinism Rule**: `CMD_DERIVE_R0` is strictly **layer-0 only**. `CMD_FINALIZE_TREE(Bottom)` **NEVER** accepts a host `c_offset`; it always runs deterministic in-TA `least_trial` over the MAC-authenticated `bottom_root`, making layer-1 two-time WOTS reuse mathematically impossible.
- **Striped Single-Sig Acceleration**: Even at `batch_size == 1`, `rayon` searches disjoint 64-trial stripes across cores in parallel and selects the minimum hitting `c`, producing signatures **bit-for-bit identical** to upstream `lean_xmss::sign()`.

---

## 4. Actual V4.1 Workspace Structure & Dependency Policy

Measured production Rust across all 5 production crates (`src/` + `build.rs`): **`14,772` lines (`13,062` SLOC)**, with **every single `.rs` file in `crates/` and `optee/` `<= 448` lines** (`<= 450 L` cap):

```text
crates/
├── tz-signer-wire/       (2,101 lines / 1,761 SLOC, #![no_std] + alloc, forbid(unsafe_code))
│   └── TZV4 postcard framing, bounded.rs per-Vec serde caps, batch_wire.rs (boxed
│       SignBatchXmssItem + expected_leaf_index), 8 SMC commands, Phase0..Gloas & PQ DTOs
├── tz-signer-core/       (6,001 lines / 5,378 SLOC, #![no_std] + alloc, forbid(unsafe_code))
│   ├── src/crypto/       (bls.rs, xmss.rs, xmss_verify.rs [TZ-CHUNK-MAC-KEY-V4],
│   │                      keccak_sponge.rs, vrf.rs, admin_auth.rs)
│   ├── src/ledger/       (bls_eip3076.rs, xmss_region.rs, swm_codec.rs [84B], storage.rs)
│   ├── src/fork/         (ssz_root/ [840/840 Phase0..Gloas], eip8483.rs, pq_consensus.rs,
│   │                      burst.rs [unified BLS+PQ/VRF IntraBootBurstGuard + capped seq bucket])
│   └── src/{vault,admin,admin_keys,admin_sign,batch,prewarm,engine}.rs
├── tz-signer-ta/         (1,053 lines / 852 SLOC incl. A/B tests, #![no_std], OP-TEE S-EL0)
│   └── build.rs (KEEP_ALIVE), main.rs (fallible ZeroizingBuf SHM + p1_out pre-check),
│       rpmb.rs & rpmb_ab.rs (6-object A/B ping-pong PrivateRpmb, 1.5 MiB cap), attest.rs
├── tz-signer-http/       (3,901 lines / 3,503 SLOC, std Linux, forbid(unsafe_code))
│   └── main.rs, cli.rs (ArgAction::Set bools), tls.rs, listener.rs (pre-auth TLS pool +
│       transient accept resilience + graceful drain), server.rs (strict /metrics + 9 counters),
│       api_types.rs, bls_dto.rs, gloas_dto.rs, witness_file.rs (2,098,456 B .tzwt /
│       4,194,412 B .tzvr), pq_witness.rs, grinder.rs, scheduler.rs, scheduler_batch.rs,
│       scheduler_warm.rs, transport.rs (OpteeTransport read-only ShortBuffer grow-retry)
├── tz-admin-cli/         (1,716 lines / 1,568 SLOC, std Linux, forbid(unsafe_code))
│   └── 13 clap subcommands, ceremony.rs (OS-locked .xmss-journal.lock + .xmss-journal.json),
│       eip2335.rs (official PBKDF2 + scrypt + NFKD verified), client.rs (.redirects(0)),
│       commands.rs, commands_ops.rs (warm, disable-key, reset-dpa-lockout, import --backup)
└── tz-signer-tests/      (Zero-mock real test & Schema v2 benchmark suite, max 383 L/file)
    └── 840/840 SSZ, 38/38 EIP-3076, 81/81 BLS, 18/18 API v1.4.0, split PQ adversarial
        suites (pq_adversarial_smc.rs, pq_adversarial_dpa_recovery.rs), bench_amendment1
```

### Strict Dependency Boundary (Permissive `MIT / Apache-2.0 / BSD` Only)
- **Workspace**: `239` external crates (`244` total including `5` workspace crates) + `76` crates in `crates/tz-signer-ta/Cargo.lock`, 100% permissive.
- **Allowed inside Secure World (`tz-signer-ta` / `tz-signer-core` / `tz-signer-wire`)**: `optee-utee`, `blst`, `keccak = "0.1.5"` (RustCrypto, `#![no_std]`, 0 deps, pure safe Rust `keccak::f1600`), `sha2`, `hkdf`, `chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, `serde`, `postcard`, `zeroize`, `subtle`. **Forbidden**: `tokio`, `axum`, `serde_json`, `rayon`, `std`-only crates, database crates, or `unsafe` outside `tz-signer-ta` FFI/singleton boundary.
- **Allowed in Normal World (`tz-signer-http` / `tz-admin-cli` / `tz-signer-tests`)**: `tokio`, `axum`, `hyper`, `hyper-util`, `tokio-rustls`, `rustls`, `serde_json`, `hex`, `clap`, `ureq`, `rayon`, `keccak256` & `lean_xmss` (pinned `leanEthereum/leanVM` `rev 28368657`).

---

## 5. Exact Data Layouts & Crash-Atomic A/B Ping-Pong RPMB Design (`v4`)

State uses **3 logical `PrivateRpmb` slots across 6 A/B ping-pong objects** (`*_a` / `*_b`), each wrapped in `[MAGIC("TZAB") | gen: u64 LE | payload_len: u32 LE | payload | SHA-256(header || payload)]` (`48 B` overhead, bounded `16 KiB` chunked I/O, `MAX_RPMB_OBJECT_BYTES = 1.5 MiB`). Every commit writes `gen + 1` to the inactive side and strictly checks `truncate()` errors before flipping `(active_side, gen)`.

### 5.1 Cold Vault (`tz_signer_vault_v4_{a,b}` — written ONLY on `CMD_INIT` / `CMD_ADMIN` / `CMD_FINALIZE_TREE(Top|Vrf)`)
- `magic`: `b"TZV4"`, `version: u8 = 4`, self-delimiting payload + trailing `SHA-256` tag.
- **Immutable Chain Lock**: `genesis_validators_root: [u8; 32]`, `genesis_fork_version: [u8; 4]`, `chain_id: u64`, `network_class: NetworkClass` (`Testnet | Mainnet`).
- **Control Plane**: `admin_nonce: u64`, `admin_xmss_last_leaves: Vec<Option<u32>>`, `admin_policy` (`M-of-N`, `1..=7`), `import_x25519_sk: [u8; 32]`, `pq_psk: [u8; 32]`.
- **Policy & Static Region Bounds**: `preset`, `capella_fork_version`, `fee_recipient_allowlist`, `allow_any_fee_recipient`, `max_gas_limit`, `allow_voluntary_exit`, `allow_deposit`, `allow_builder_request_auth` (default `false`), `genesis_time: Option<u64>`, `pq_mode`, `epoch_lease: EpochLease { min_epoch, max_epoch }`, `region_bounds: [LeafRegionBounds; 4]`.
- **Validator Secrets**: Indexed by `ValidatorSlotId(u16)`: `scheme_id: u16` (`0x0001 = BLS`, `0x0101 = leanXMSS`, `0x0201 = Dual`), `bls_sk`, `xmss_seed` + `xmss_pk`, `vrf_seed` + 2-slot active+next `vrf_chunks`.

### 5.2 Append-Only Directory (`tz_signer_sdir_v4_{a,b}`)
Maps `ValidatorSlotId(u16)` to public lookup identities (`Option<Bytes48 bls_pk>`, `Option<Bytes32 xmss_pk>`, `vrf_roots`), supporting O(1) lookups across the PQ fork transition.

### 5.3 Hot Mutable Ledger (`tz_signer_swm_v4_{a,b}` — ONLY slot written on `CMD_SIGN_BATCH`)
Fixed **`84 bytes` per validator slot** (`41 B` header + `84 B × N` + `32 B` inner SHA-256 tag = `157 B` for 1 val, **`4,105 B`** for 48 vals [`+ 48 B` A/B envelope = `4,153 B`, **`18` RPMB frames** verified live on QEMU OP-TEE 4.11.0 for both BLS and `leanXMSS` Group Commits], `10,825 B` for 128 vals):

| Offset | Size | Field | Semantics |
|---:|---:|---|---|
| `0` | `24 B` | `bls_source_epoch`, `bls_target_epoch`, `bls_block_slot` (`3 × u64`) | EIP-3076 minimal slashing protection + FFG surround-vote guard (shared across BLS & `PqGasper8530` attestations) + shared `highest_block_slot` on dual-mode `BlockProposal`s |
| `24` | `12 B` | `region_0_att`: `high_leaf: u32`, `bitmap: u64` | Attestation `LeafRegion` (64-leaf sliding window) |
| `36` | `20 B` | `region_1_slot`: `high_leaf: u32`, `bitmap: u128` | Slot+Type duties `LeafRegion` (128-leaf sliding window) |
| `56` | `4 B` | `region_2_gen_next: u32` | General-purpose `SequentialCursor` (leaf 0 = EIP-8483 PoP, exits, preregistrations) |
| `60` | `4 B` | `region_3_bid_next: u32` | Builder bid `SequentialCursor` (EIP-7732 multi-bid/slot) |
| `64` | `16 B` | `vrf_high_slot: u64`, `vrf_bitmap: u64` | VRF reveal watermark + 64-slot anti-re-reveal window |
| `80` | `4 B` | `flags: u16`, `witness_fail_strikes: u8`, `reserved: u8` | Tombstone, active-mode/BLS-presence bits, sticky RPMB-persisted **3-strike DPA lockout counter** |
| **Total** | **`84 B`** | **Fixed per-validator hot record** | **100% consensus-fork-agnostic `LeafIndex: u32` protection** |

---

## 6. SMC Command Contract & Authenticated Witness Cache Format

### 6.1 Canonical SMC Commands (Bounded `TZV4` `postcard` Frames)
| Command | Mutates RPMB? | Purpose |
|---|---|---|
| `CMD_INIT` | Vault/Sdir/Swm | One-time initialization: immutable chain lock, M-of-N admin set, `EpochLease`, `region_bounds`, optional local `/dev/tee0` `pq_psk`. |
| `CMD_GET_STATUS` | No | Public status, `admin_nonce`, `admin_xmss_last_leaves`, `EpochLease`, `region_bounds`, `policy`, slot/lockout counts. |
| `CMD_GET_PUBKEYS` | No | List active BLS + `leanXMSS` + VRF public keys (`<= 2 MiB` read-only output with bounded `ShortBuffer` grow-retry in `OpteeTransport`). |
| `CMD_ADMIN` | Vault (+Sdir/Swm) | M-of-N authenticated (`Ed25519` or Hybrid `Ed25519 + leanXMSS` with decoupled monotonic leaves) supporting all **13** `AdminAction`s: `GenerateKey`, `ImportEncryptedKeys`, `DisableKey`, `ExportEncryptedBackup`, `UpdateEpochLease`, `SkipAheadRecover`, `RotateAdminSet`, `UpdatePolicy`, `SignEip8483Pop`, `SignPreSignedExit`, `ImportSlashingInterchange`, `ExportSlashingInterchange`, `ResetDpaLockout`. |
| `CMD_EXPORT_PUBLIC_LEAVES` | No | Stateless read-only export of **`<= 1,024` public leaf digests** (`16 KiB` XMSS / `32 KiB` VRF; VRF `chunk_idx` bounded by `EpochLease`). When `count == 1024 && start % 1024 == 0`, returns height-10 `chunk_root` plus 32 B `chunk_mac = Keccak256("TZ-CHUNK-MAC-V4" \|\| mac_key \|\| gvr \|\| slot_id_le \|\| kind_tag \|\| tree_idx_le \|\| chunk_idx_le \|\| (chunk_root.len() as u8) \|\| chunk_root)` where `mac_key = Keccak256("TZ-CHUNK-MAC-KEY-V4" \|\| key_seed \|\| gvr \|\| slot_id_le \|\| kind_tag)`. |
| `CMD_FINALIZE_TREE` | `Top`/`Vrf` Vault+Sdir (bounded); `Bottom`: **No** | Verifies 64 `(chunk_root, chunk_mac)` pairs in constant time (persisting DPA strikes on mismatch) and folds top 6 levels: **(a) `Top`**: one-time seal of `xmss_pk` (rejects duplicate `xmss_pk`); **(b) `Bottom`**: verifies `top_path` under 3-strike DPA fuse and runs **deterministic in-TA `least_trial`** (0 RPMB writes); **(c) `Vrf`**: seals `(chunk_idx, vrf_root)` monotonically within `EpochLease` without prematurely evicting active chunks. |
| `CMD_DERIVE_R0` | No | Batch **layer-0 only** derivation of `base` for `1..=64` items; enforces `EpochLease` / active sequential cursor, `<= 4` derivations-per-`(slot, leaf)` per boot (`MAX_DERIVE_R0_PER_LEAF`), and lazy/admin pruning of ineligible stale entries when `r0_counts` hits `8,192`. |
| `CMD_SIGN_BATCH` | **Swm ONLY** | Crash-atomic Group Commit (`1..=64` BLS / boxed `SignBatchXmssItem` / `VRF`): checks `expected_leaf_index` (`CursorMismatch`, 0 strikes) -> `top_sig` (0 secrets, 0 RPMB writes) -> policy/`EpochLease` + `IntraBootBurstGuard` (both BLS & PQ/VRF)/`c_offset` range -> `LeafRegion` + FFG + dual `BlockProposal` -> `bottom_path` / `VrfWitness` / `resolve_layer0_randomizer` (3-strike DPA fuse) -> **commits A/B `swm_v4` once** (and commits `burst` even on non-slashing BLS duties) -> computes & self-verifies signatures. |

### 6.2 Height-16 Merkle-RANDAO VRF Specification (`vrf.rs`)
Each VRF chunk covers `65,536` slots (`~9.1` days) using 32-byte Keccak-256 digests:
- `vrf_secret = Keccak256("TZ-VRF-SECRET-V4" || vrf_seed || gvr || slot_le)`
- `vrf_leaf   = Keccak256("TZ-VRF-LEAF-V4"   || slot_le  || vrf_secret)`
- `vrf_node   = Keccak256("TZ-VRF-NODE-V4"   || level_u8 || global_idx_le || left || right)`
- `vrf_output = Keccak256("TZ-VRF-OUTPUT-V4" || gvr      || slot_le || vrf_secret)`

### 6.3 Authenticated Binary-Heap Witness Cache (`witness_file.rs` & `pq_witness.rs`)
- **XMSS `.tzwt` (`2,098,456 B`)**: `[magic(4)="TZWT" | gvr(32) | expected_root(32) | sha256(32) | tree_idx(4) | top_sig(1,200) | nodes[0..131072](2,097,152)]`.
- **VRF `.tzvr` (`4,194,412 B`)**: `[magic(4)="TZVR" | gvr(32) | expected_root(32) | sha256(32) | chunk_idx(8) | nodes[0..131072](4,194,304)]`.
- Persisted via `O_EXCL` random `.tmp` -> `write_all` -> `sync_all` -> atomic replace + Unix parent-dir `fsync`. Every load verifies constant-time SHA-256, `(gvr, expected_root)`, `top_signature`, and local Merkle path **before** any SMC call; corrupted or stale files are evicted from RAM, unlinked from disk, and auto-rewarmed (max 1 retry/request, including piggyback deferral for co-batched items sharing the same corrupted file, 0 DPA strikes).
- Operators schedule proactive pre-warming ahead of tree/VRF boundaries via `tz-admin-cli warm --slot-id ...` (or opt-in `/api/v1/tz/warm/{slot_id}` with `MAX_WARM_TARGETS_PER_REQ = 16`, deduplication, and cancellation).

---

## 7. Hardware Matrix & Amendment 1 Benchmark Methodology

| Tier | Reference Hardware (Off-the-Shelf, 0 NDA) | Retail Price | Open Trust Root | Projected V4 `leanXMSS` Speed (Striped NEON) | Target Match |
|---|---|---:|---|---|---|
| **Tier 1: Entry CSM / Solo** | `STM32MP257F-DK` (2× A35 @ 1.5 GHz, 4 GB RAM, 8 GB eMMC 5.1, `512 KiB` RPMB) | **`~$103`** (`~$135` kit) | Mainline TF-A + OP-TEE, SAES HUK, BSEC Secure Boot | Single-sig **~150 ms**; **~25 sigs/slot** | **2.5×** official SBC target (`10 sigs/slot`), ~500+ vals |
| **Tier 2: Pro CSM / On-Prem** | `i.MX 8M Plus` SBC (`DEBIX Model A` / `phyBOARD-Pollux`, 4× A53 @ 1.8 GHz, `4 MiB` RPMB) | **`$146–$240`** | Mainline TF-A + OP-TEE (`CAAM`), HABv4 Secure Boot | Single-sig **~55 ms**; **~70 sigs/slot** | **7×** official SBC target, ~1,000–2,000+ vals |
| **Tier 3: Institutional Rack** | Multi-core Arm64 Server / x86 Host + `$146` i.MX8MP Signer | **`$146` add-on** / Server | Identical TA + RPMB firmware | Measured **`47.6 ms`** mean (6T AVX2) / **`64` sigs in `2.53 s`** (`24.8/s` sustained) on 6-core x86_64 | Scales to **`100+ sigs/slot`** on 8–16 core servers |

### Mandatory Amendment 1 Benchmark Metrics (Schema v2, `bench_amendment1`)
1. **Signing latency (trees ready)**: Mean / P50 / P95 / P99 (`1 / 2 / 4 / logical_cpus` threads, striped `CMD_DERIVE_R0` + `rayon` + `CMD_SIGN_BATCH`).
2. **First signature after reopen / cold reboot**: Host harness explicitly labels `in_process_reopen_cached_fs` (`66.7 ms` AVX2 mean incl. `11.29 ms` authenticated `.tzwt` SHA-256 + Merkle verify) contrasted against genuine cold QEMU ARMv8 OP-TEE reboot + REE wipe (`v4_mtls_qemu_report.json`: `1,602.6 ms` TCG).
3. **Throughput per 4 s attestation window**: `10/10`, `64/64`, and `128/128` genuinely warmed Attestation slots (`in_process_file_backed`), reporting exact integer `completed_within_4s` with **zero extrapolation of `>4s` batches**.
4. **Keygen + initial tree build + concurrent `smc_gate` pre-warm jitter**: Measures live `GroupCommitScheduler::sign_xmss` overlapping active 64-chunk `CMD_EXPORT_PUBLIC_LEAVES` (`~112 ms` AVX2 / `~130 ms` scalar chunks) through the shared `smc_gate`: **`220.9 ms`** mean / **`431.1 ms`** P99 AVX2 (`342.8 ms` mean / `1,035.5 ms` P99 scalar — `< 11%` / `< 26%` of Ethereum's 4,000 ms deadline).

---

## 8. Future Security & Consensus Escalation Seams

V4.1 separates Layer-2 anti-reuse from Layer-4 consensus rules to accommodate upcoming Ethereum and Lido evolutions without rewriting the RPMB core:
- **`PqConsensusMode::PqOrbit` Scope Note**: `PqConsensusMode::PqOrbit` is already exposed in `tz-signer-wire` as a Layer-4 fork-adapter seam and currently shares the `stride = 4` `SlotDuty` mapping with `PqGasper8530` pending finalization of Ethereum's PQ Orbit specification (`PR #12904`).
- **Pre-Mainnet `leanXMSS` Parameter Tweaks**: `scheme_id: u16` + variable `<= 8 KiB` wire buffers allow adding `0x0102` parameter sets without altering RPMB layouts.
- **Threshold / DVT Post-Quantum (`ObolNetwork/tlxmss`)**: Layer 2 (`XmssLeafLedger`) and A/B RPMB anti-reuse are decoupled from signing math.
- **Hardware Remote Attestation (TF-A DICE / OP-TEE HUK Quote)**: Additive read-only SMC command exposing signed TA ELF + fuse measurement without touching the signing path.
- **External Physical-Glitch Co-Counter (`Tropic01` / `NXP SE050`)**: `SecureStorage` trait cleanly supports a dual-write RPMB + I2C Secure Element PTA backend if threat models escalate to invasive lab fault injection.
- **Verifying Web3Signer Merkle Proofs (Nimbus-style)**: Additive check inside Layer 4 (`fork/`) without altering Layers 1–3.
