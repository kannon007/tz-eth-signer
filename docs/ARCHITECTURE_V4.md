# `tz-eth-signer` V4 Architecture Specification

> **Status**: Authoritative Architecture (Branch: `feat/v4-pq-architecture`)  
> **Target**: Lido LEGO RFP #12209 + [Amendment 1 (Post-Quantum `leanXMSS`)](https://research.lido.fi/t/12209/21)  
> **Supersedes**: Phase-0 BLS-only architecture (`v0.1.0-phase0`, quarantined in `legacy/v1-bls/` and scheduled for deletion)  
> **License**: Dual `MIT OR Apache-2.0`

---

## 1. Executive Summary & Core Design Philosophy

Ethereum's accelerated Post-Quantum Consensus roadmap (`EIP-8483` registration, `EIP-8530` PQ Gasper, `PR #12904` PQ Orbit, targeting H1 2027) replaces stateless BLS12-381 signatures with stateful hash-based **`leanXMSS`** signatures and **Merkle-tree RANDAO VRF** reveals.

Compared to BLS, `leanXMSS` introduces five hard physical constraints (verified directly against `leanEthereum/leanVM` `rev 283686575c4e81790591d2c6e3ed21c69c0e3bbe`):
1. **Catastrophic leaf reuse**: Reusing a single `leanXMSS` leaf enables total private-key forgery (not just slashing).
2. **Non-monotonic multi-domain leaf assignment**: `EIP-8530` assigns leaves across disjoint ranges (PoP registration, `target_epoch` attestations, `(slot, type)` duties, general-purpose exits/preregistrations, builder bids).
3. **Tree RAM & cold-boot physics**: One height-16 subtree is `2 MiB` and costs `13.89M` Keccak-256 permutations to build; upstream `LeanXmssExpandedSecretKey` caches `18 MiB/validator`, which exhausts OP-TEE `TZDRAM` (~47 MiB) and stalls cold restarts by 15–22 seconds per validator.
4. **Randomizer grinding cost**: WOTS+C (`w=2, v=58, ZERO_DIGITS=6, TARGET_SUM=106`) requires `~1.05M` Keccak-256 permutations per signature (P95 `~3.15M`), while OP-TEE user TAs (`S-EL0`) cannot spawn threads and mainline OP-TEE OS limits `CFG_NUM_THREADS=2..4`.
5. **Provisioning & governance quantum exposure**: Classical `X25519` key-import envelopes and `Ed25519`-only admin quorums are vulnerable to "Harvest-Now-Decrypt-Later" and CRQC admin forgery.

**V4 solves all five with a clean-slate Split-Trust Witness + Disjoint-Region RPMB microkernel:**
- **Trusted Secure World (`tz-signer-ta`, `#![no_std]`, `TA_FLAG_SINGLE_INSTANCE`)**: Holds only `32B` seeds (`< 64 KiB` stack scratch, **zero heap allocation during signing**, zero threads/locks). Enforces consensus-agnostic disjoint `u32` `LeafRegion` anti-reuse in hardware `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`) **before** releasing any signature. Per-signature Secure World CPU work is **322 Keccak permutations (`~0.17 ms` on Cortex-A35)**.
- **Untrusted Normal World (`tz-signer-http`, `std` Linux)**: Persists public `2 MiB` binary-heap Merkle trees on NVMe/eMMC (`0.4–4 ms` cold-reboot load), runs striped multi-core `rayon` randomizer grinding over EF's official `keccak256` SIMD kernels, and batches up to `64` requests into a single crash-atomic RPMB Group Commit.
- **Destructive Code Minimization via Mature Components**: Replaces ~11,000 lines of Phase-0 hand-rolled HTTP/JSON/CLI/wire code with battle-tested `MIT/Apache-2.0` crates (`leanEthereum/leanVM`, `axum`, `tokio-rustls`, `serde_json`, `postcard`, `clap`, `ureq`, `rayon`), shrinking the **entire dual-mode workspace from `16,668 LOC` to `~5,600 LOC` (-66%)** while keeping Secure World TCB minimal.

---

## 2. Hard Security Invariants

| ID | Invariant | Enforcement Mechanism |
| :--- | :--- | :--- |
| **I1** | **Zero `leanXMSS` Leaf Reuse** | Layer 2 (`XmssLeafLedger`) partitions `[0, 2^32)` into 4 pairwise-disjoint `LeafRegion`s (`SlidingBitmap` / `SequentialCursor`) persisted in `TEE_STORAGE_PRIVATE_RPMB` via crash-atomic single-sector `open+seek(0)+write()` **before** computing WOTS chain values. Even a bug in Layer 4 (`ForkPolicy`) cannot reuse a `LeafIndex: u32`. |
| **I2** | **Zero Secret Exfiltration & Quantum-Safe Control Plane** | Validator `bls_sk`, `xmss_seed`, and `vrf_seed` never leave Secure World in plaintext. Default key creation is In-TA `TEE_GenerateRandom`. External import/backup mixes a locally provisioned `/dev/tee0` 256-bit `pq_psk` into `HKDF(X25519 || pq_psk)` (immune to Harvest-Now-Decrypt-Later). M-of-N admin quorum supports Hybrid `Ed25519 + leanXMSS(leaf = admin_nonce)` reusing the same 35-line TA verifier. |
| **I3** | **Anti-Clock-Tampering, Anti-Rollback & Safe Failover** | `CFG_REE_FS=n`, `CFG_RPMB_FS=y`, `CFG_TA_VERSION_DB_RPMB=y`. Leaf selection never trusts Linux `CLOCK_REALTIME`. Each validator enforces an RPMB-persisted `EpochLease [min_epoch, max_epoch]` + intra-boot `CNTPCT_EL0` (`TEE_GetSystemTime`) slot-advancement burst guard (`<= 1 advanced slot / 10s` after a small initial boot allowance, permitting multiple distinct duties within the same slot), unifying clock-tampering bounds, automatic power-loss recovery, cold-board skip-ahead DR, and split-brain-proof Active-Standby handoff. |
| **I4** | **Immutable Network / Chain Isolation** | `(genesis_validators_root, chain_id, NetworkClass::Testnet | Mainnet)` is bound immutably in RPMB at initialization and authenticated as AEAD AAD on all encrypted backups. Testnet keys can never sign for or be imported into a Mainnet signer. |
| **I5** | **Anti-DPA Witness Ordering & Pre-Commit Verification** | Inside `CMD_SIGN_BATCH`, the TA verifies `top_signature` against `pk.merkle_root` **first** (touching zero secret material and issuing zero RPMB writes on failure), then verifies `bottom_path` (persisting a sticky **3-strike witness-failure fuse** to `swm_v4` on invalid `bottom_path` — locking the slot at 3 strikes until M-of-N `CMD_ADMIN` reset — to defeat reboot-and-retry DPA), and ONLY THEN commits RPMB and releases WOTS chain values. Invalid host caches never burn leaves. |
| **I6** | **Single-Instance TCB Minimalism** | `tz-signer-ta` runs `TA_FLAG_SINGLE_INSTANCE` (zero concurrent shared-state locks, zero `std`, zero `tokio`, zero `serde_json`, zero heap allocation during `leanXMSS` signing). Every SMC input is copied once out of Normal World shared memory before decoding (`<= 2 MiB` cap) and zeroized on drop. |

---

## 3. System Topology & Two-Step Zero-Lock Signing Flow

```text
  Stock / PQ CL Validator Clients (Lighthouse, Prysm, Nimbus, Teku, Lodestar)
                     |  HTTPS + Mutual TLS (HTTP/1.1 & HTTP/2)
+--------------------v---------------------------------------------------------+
|  UNTRUSTED NORMAL WORLD (Linux Multi-Core, GB RAM + NVMe/eMMC)               |
|                                                                              |
|  tz-signer-http (axum + tokio-rustls + serde_json + rayon)                   |
|   ├── Web3Signer v1.4.0 BLS API  +  PQ leanXMSS / VRF / EIP-8483 PoP API     |
|   ├── pq_witness.rs: Flat 2 MiB binary-heap Merkle trees on disk (no mmap)   |
|   │   + Chunked 1,024-leaf background pre-warmer (< 12 ms TA jitter)         |
|   └── GroupCommitScheduler (1..=64 items):                                   |
|       Step 1: Batch CMD_DERIVE_R0 (64 items = 30 us TA, 0 RPMB writes)       |
|       Step 2: Striped multi-core rayon least_trial (EF keccak256 SIMD)       |
|       Step 3: Single CMD_SIGN_BATCH (payloads + 1.7 KB witnesses + c_offset) |
+--------------------------------------|---------------------------------------+
                                       | OP-TEE SMC (postcard canonical frames)
==================== TrustZone Boundary (TZASC + TF-A BL31) ====================
                                       |
+--------------------------------------v---------------------------------------+
|  TRUSTED SECURE WORLD (OP-TEE 4.11+ S-EL0, #![no_std], SINGLE_INSTANCE)      |
|  CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y                       |
|                                                                              |
|  tz-signer-ta -> tz-signer-core (zero locks, zero heap in PQ sign)           |
|   ├── Layer 4: Fork Adapters (BlsGloas | Eip8483Pop | PqGasper | PqOrbit)    |
|   ├── Layer 3: Witness Pre-Verifier (top_sig -> 3-strike bottom_path / VRF)  |
|   │            + EpochLease [min, max] + intra-boot CNTPCT_EL0 burst guard   |
|   ├── Layer 2: Crash-Atomic Ledger (BLS EIP-3076 + 4-Region XmssLeafLedger)  |
|   │            -> Single-sector open+seek(0)+write() RPMB Group Commit       |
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
- `TWEAK_RANDOMIZER` (`7`) is domain-separated from `TWEAK_PRF` (`0`, used for `wots_secrets`), and the resulting `randomizer = base + c` is published in plaintext inside every signature; returning `base` leaks zero secret key bits.
- `base` depends on `(seed, leaf, message)`, so a compromised REE cannot predict `base` before selecting `message` (full eTCR randomization).
- Inside `CMD_SIGN_BATCH`, the TA recomputes `base` itself (1 Keccak perm) and enforces **`c_offset < 2^24`** (16.7M window, ~16 valid codewords on average -> at most 4 bits of codeword choice -> collision forgery remains `>= 2^124` classical / `>= 2^62` quantum Grover). Values in `2^24..u32::MAX` are rejected immediately; invalid `c_offset < 2^24` is rejected **before** RPMB commit without burning a leaf.
- For the `< 10^-7` probability tail where the least valid `c >= 2^24` (or in standalone test mode passing `c_offset == u32::MAX`), the TA transparently falls back to in-TA `least_trial`, guaranteeing **0% signing failure rate**.
- **Layer-1 (`top_sig`) Determinism Rule**: `CMD_DERIVE_R0` is strictly **layer-0 only**. Because `CMD_FINALIZE_TREE(Bottom)` is stateless (0 RPMB writes, replayable after cache wipe), it **NEVER** accepts an untrusted host `c_offset`; it always runs deterministic in-TA `least_trial` over the MAC-authenticated `bottom_root`, making layer-1 two-time WOTS key reuse mathematically impossible.
- **Striped Single-Sig Acceleration**: Even when `batch_size == 1`, `rayon` in REE searches disjoint 64-trial stripes across all cores in parallel and picks the minimum hitting `c`, cutting single-signature mean and P99 latency linearly with core count while producing signatures **bit-for-bit identical** to upstream `lean_xmss::sign()`.

---

## 4. Clean Workspace Structure & Dependency Policy

Total target production code across all crates: **`~5,600 LOC`** (down 66% from Phase-0's `16,668 LOC`), with every source file kept concise (`<= 450 LOC` target).

```text
crates/
├── tz-signer-wire/       (~650 LOC, #![no_std] + alloc)
│   └── postcard + serde canonical frames, command IDs, bounded decode limits,
│       scheme_id tags, BLS + PQ wire types (<= 8 KiB sig buffer)
├── tz-signer-core/       (~3,050 LOC, #![no_std] + alloc, forbid(unsafe_code))
│   ├── src/crypto/
│   │   ├── bls.rs        (blst 0.3.17 BLS12-381)
│   │   ├── xmss.rs       (zero-alloc leanXMSS WOTS+C, layer_root, derive_r0 over RustCrypto keccak)
│   │   ├── vrf.rs        (VRF secret PRF + leaf commitment + Merkle branch verify)
│   │   └── admin_auth.rs (Ed25519 + leanXMSS hybrid admin verify; X25519 + pq_psk HKDF AEAD)
│   ├── src/ledger/
│   │   ├── bls_eip3076.rs (ported 38/38 EIP-3076 minimal rules + FFG guard)
│   │   ├── xmss_region.rs (4-region disjoint LeafRegion allocator + 3-strike DPA fuse + 84B swm_v4)
│   │   └── storage.rs     (3-slot SecureStorage trait + EntropySource + MonotonicClock trait)
│   ├── src/fork/
│   │   ├── ssz_root/      (ported zero-dep #![no_std] 840/840 Phase0..Gloas SSZ Merkleizer)
│   │   ├── eip8483.rs     (PQ registration PoP digest + General region leaf consumption)
│   │   └── pq_consensus.rs (pluggable PQ Gasper EIP-8530 / PQ Orbit leaf-index mapper)
│   ├── src/vault.rs       (cold VaultState v4 codec + ValidatorSlotId dual-index directory)
│   ├── src/admin.rs       (M-of-N admin ceremony, keygen, import/backup, EpochLease update)
│   └── src/engine.rs      (< 350 LOC thin orchestrator)
├── tz-signer-ta/         (~300 LOC, #![no_std], OP-TEE 4.11 S-EL0)
│   └── SINGLE_INSTANCE entry, SHM copy-in, open+seek(0)+write() PrivateRpmb,
│       TEE_GenerateRandom, TEE_GetSystemTime (CNTPCT_EL0), UART1 public attestation log
├── tz-signer-http/       (~900 LOC, std Linux)
│   ├── src/server.rs      (axum + tokio-rustls mTLS, Web3Signer v1.4 + PQ endpoints, /metrics)
│   ├── src/api_types.rs   (serde + serde_json strongly typed request/response DTOs)
│   ├── src/pq_witness.rs  (2 MiB flat binary-heap Merkle cache, atomic disk save/load,
│   │                       1,024-leaf chunked background pre-warmer, rayon striped grinder)
│   ├── src/scheduler.rs   (GroupCommitScheduler: derive_r0 -> parallel grind -> sign_batch)
│   └── src/transport.rs   (libteec /dev/tee0 + loopback/in-process test transport)
├── tz-admin-cli/         (~700 LOC, std Linux)
│   └── clap (derive) CLI: init (incl. /dev/tee0 pq_psk), keygen, EIP-8483 PoP export,
│       EIP-2335 / encrypted backup import, M-of-N hybrid Ed25519+leanXMSS admin ceremony,
│       EpochLease & skip-ahead DR recovery
└── tz-signer-tests/      (Zero-mock real test & benchmark suite)
    └── 840/840 SSZ + 38/38 EIP-3076 + 81/81 BLS + upstream leanVM leanXMSS cross-verify
        + VRF + QEMU ARMv8 OP-TEE rollback/power-cut + 4 mandatory Amendment 1 benchmarks
```

### Strict Dependency Boundary (Permissive `MIT / Apache-2.0 / BSD` Only)
- **Allowed inside Secure World (`tz-signer-ta` / `tz-signer-core` / `tz-signer-wire`)**:
  - `optee-utee`, `blst`, **`keccak = "0.1.5"` (RustCrypto, `MIT OR Apache-2.0`, `#![no_std]`, 0 deps, pure safe Rust `keccak::f1600`, zero S-EL0 VFP/NEON requirement)**, `sha2`, `hkdf`, `chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, `serde` (`no_std`, `alloc`), `postcard` (`no_std`, `alloc`), `zeroize`, `subtle`.
  - **FORBIDDEN in Secure World**: `tokio`, `axum`, `serde_json`, `rayon`, `ethereum_ssz`/`tree_hash` (`std`-bound), `leanVM/keccak256` (`std`-only), any database crate, any `unsafe` outside `tz-signer-ta` FFI/singleton boundary.
- **Allowed in Normal World (`tz-signer-http` / `tz-admin-cli` / `tz-signer-tests`)**:
  - `tokio`, `axum`, `hyper`, `tokio-rustls`, `rustls`, `serde_json`, `hex`, `clap`, `ureq`, `rayon`, **`keccak256` (SIMD) & `lean_xmss` (pinned `leanEthereum/leanVM` `rev 28368657` for multi-core host grinding, verification & byte-for-byte parity tests)**.

---

## 5. Exact Data Layouts & RPMB Storage Design (`v4`)

State retains the crash-consistent **3-object `PrivateRpmb` split** (`open + seek(0) + write()` single-sector FAT flip, never `DataFlag::OVERWRITE` on live objects):

### 5.1 Cold Vault (`tz_signer_vault_v4` — written ONLY on `CMD_INIT` / `CMD_ADMIN`)
- `magic`: `b"TZV4"`, `version: u8 = 4`, self-delimiting length + trailing `SHA-256` integrity tag.
- **Immutable Chain Lock**: `genesis_validators_root: [u8; 32]`, `genesis_fork_version: [u8; 4]`, `chain_id: u64`, `network_class: NetworkClass` (`Testnet | Mainnet`).
- **Control Plane**: `admin_nonce: u64`, `admin_policy` (`M-of-N`, `1..=7`, each admin carries `ed25519_pk: [u8; 32]` + optional `xmss_pk: [u8; 32]`), `import_x25519_sk: [u8; 32]`, `pq_psk: [u8; 32]` (post-quantum symmetric import/backup mixing key).
- **Policy & Static Region Bounds**: `fee_recipient`, `max_gas_limit`, `allow_voluntary_exit`, `epoch_lease: EpochLease { min_epoch: u64, max_epoch: u64 }`, `region_bounds: [LeafRegionBounds; 4]` (validated pairwise disjoint `[start, end)` once on init/policy update).
- **Validator Secrets**: Indexed by `ValidatorSlotId(u16)`:
  - `scheme_id: u16` (`0x0001 = BLS`, `0x0101 = leanXMSS-keccak-h16x2-w2-t106`, `0x0201 = Dual BLS+leanXMSS`; `0x0102..` reserved for future PQ parameter sets)
  - `bls_sk: Option<[u8; 32]>`
  - `xmss_seed: Option<[u8; 32]>` + `xmss_pk: [u8; 32]` (`merkle_root: [u8; 16] || pp: [u8; 16]`; zero until one-time `Top` finalization or inline keygen)
  - `vrf_seed: Option<[u8; 32]>` + `vrf_chunks: [Option<(u64, [u8; 32])>; 2]` (active + next height-16 VRF chunk `(chunk_idx, vrf_root)` for zero-downtime 9.1-day rollover)

### 5.2 Append-Only Directory (`tz_signer_sdir_v4` — written ONLY on new validator slot)
Maps `ValidatorSlotId(u16)` to public lookup identities (`Option<Bytes48 bls_pk>`, `Option<Bytes32 xmss_pk>`, `Option<Bytes32 vrf_root>`), supporting O(1) lookups before and after the PQ fork transition (`EIP-8483` -> `EIP-8530`).

### 5.3 Hot Mutable Ledger (`tz_signer_swm_v4` — ONLY object written on `CMD_SIGN_BATCH`)
Fixed **`84 bytes` per validator slot** (`41B` header + `84B × N` + `32B` SHA-256 tag: 1 val = `157 B` / **2** RPMB frames; 48 vals = `4,105 B` / **18** RPMB frames measured live on QEMU OP-TEE 4.11.0 via `open+seek(0)+write()`; 128 vals = `10,825 B` / **44** RPMB frames):

| Offset | Size | Field | Semantics |
|---:|---:|---|---|
| `0` | `24 B` | `bls_source_epoch`, `bls_target_epoch`, `bls_block_slot` (`3 × u64`) | EIP-3076 minimal slashing protection + FFG surround-vote guard (shared across BLS and `PqGasper8530` attestations to prevent cross-leaf & cross-fork surround votes; `flags` bits distinguish `None` from genesis `0`) |
| `24` | `12 B` | `region_0_att`: `high_leaf: u32`, `bitmap: u64` | Attestation `LeafRegion` (64-leaf sliding window; `bitmap == 0` = empty, bit 0 = `high_leaf` used) |
| `36` | `20 B` | `region_1_slot`: `high_leaf: u32`, `bitmap: u128` | Slot+Type duties `LeafRegion` (128-leaf sliding window; `bitmap == 0` = empty, bit 0 = `high_leaf` used) |
| `56` | `4 B` | `region_2_gen_next: u32` | General-purpose `SequentialCursor` (leaf 0 = EIP-8483 PoP, exits, preregistrations) |
| `60` | `4 B` | `region_3_bid_next: u32` | Builder bid `SequentialCursor` (EIP-7732 multi-bid/slot) |
| `64` | `16 B` | `vrf_high_slot: u64`, `vrf_bitmap: u64` | VRF reveal watermark + 64-slot anti-re-reveal window (`vrf_bitmap == 0` = empty, bit 0 = `vrf_high_slot` used) |
| `80` | `4 B` | `flags: u16`, `witness_fail_strikes: u8`, `reserved: u8` | Tombstone bit, active-mode/BLS-presence bits, sticky RPMB-persisted **3-strike DPA lockout counter** (cleared only by M-of-N `CMD_ADMIN`) |
| **Total** | **`84 B`** | **Fixed per-validator hot record** | **100% consensus-fork-agnostic `LeafIndex: u32` protection** |

---

## 6. SMC Command Contract & Witness Cache Format

### 6.1 Canonical SMC Commands (`postcard` Framed)
| Command | Mutates RPMB? | Purpose |
|---|---|---|
| `CMD_INIT` | Vault/Sdir/Swm | One-time initialization: immutable chain lock, M-of-N admin set, `EpochLease`, `region_bounds`, optional local `/dev/tee0` `pq_psk`. |
| `CMD_GET_STATUS` | No | Public status, `admin_nonce`, `EpochLease`, active `scheme_id`, slot count, RPMB health. |
| `CMD_GET_PUBKEYS` | No | List active BLS + `leanXMSS` + VRF public keys. |
| `CMD_ADMIN` | Vault (+Sdir/Swm) | M-of-N authenticated (`Ed25519` or Hybrid `Ed25519 + leanXMSS(leaf=admin_nonce)`): `GenerateKey`, `ImportEncryptedKeys`, `DisableKey` (tombstone), `ExportEncryptedBackup`, `UpdateEpochLease`, `SkipAheadRecover`, `RotateAdminSet`, `SignEip8483Pop`, `SignPreSignedExit`. |
| `CMD_EXPORT_PUBLIC_LEAVES` | No | Stateless read-only export of **`<= 1,024` public leaf digests** (`16 KiB` XMSS / `32 KiB` VRF) for `(slot_id, kind = Top | Bottom(tree_idx < 65536) | Vrf(chunk_idx), start, count)`. Rejects tombstoned/DPA-locked slots. When `count == 1024 && start % 1024 == 0`, also returns the height-10 `chunk_root` and full 32B `chunk_mac = Keccak256("TZ-CHUNK-MAC-V4" || seed || gvr || slot_id_le || kind_tag || tree_idx_le || chunk_idx_le || chunk_root)` (keyed on `xmss_seed` for `Top`/`Bottom`, `vrf_seed` for `Vrf`). |
| `CMD_FINALIZE_TREE` | `Top`/`Vrf` Vault+Sdir (bounded); `Bottom`: **No** | Consumes 64 ordered `(chunk_root, chunk_mac)` pairs (`chunk_idx = 0..64`), verifies all 64 MACs in constant time, and folds the top 6 levels: **(a) `Top`**: one-time seal of `xmss_pk` into Vault+Sdir (idempotent 0-write no-op once sealed); **(b) `Bottom { tree_idx, top_path }`**: verifies `top_path` against `pk.merkle_root` first (under 3-strike DPA fuse), then runs **deterministic in-TA `least_trial`** (NEVER accepting host `c_offset`) to return the unique `1,200 B` `top_sig` with 0 RPMB writes; **(c) `Vrf { chunk_idx }`**: seals `(chunk_idx, vrf_root)` ONLY when `chunk_idx` intersects the admin-signed `EpochLease` and advances strictly monotonically (keeping active + next chunk in Vault). |
| `CMD_DERIVE_R0` | No | Batch stateless **layer-0 only** derivation of `base = Trunc16(Keccak(pp || TWEAK_RANDOMIZER || seed || msg))` for `1..=64` signing items (`~30 us` total). Rejects tombstoned, DPA-locked, or already-burned leaves. |
| `CMD_SIGN_BATCH` | **Swm ONLY** | Crash-atomic Group Commit (`1..=64` BLS / `leanXMSS` / `VRF` items): pre-verifies `top_sig` over `witness.bottom_root` (0 secrets) -> policy/lease/burst/`c_offset` range -> `LeafRegion` (+ FFG surround-vote check for `PqGasper8530` attestations) -> `bottom_path` / `VrfWitness` (with RPMB-persisted sticky 3-strike fuse, **before** running `resolve_layer0_randomizer`/`least_trial`) -> `c_offset < 2^24` codeword check -> **writes `swm_v4` once** -> computes & self-verifies signatures -> returns results. |

### 6.2 Height-16 Merkle-RANDAO VRF Specification (`vrf.rs`)
Each VRF chunk covers `65,536` slots (`~9.1` days) using 32-byte Keccak-256 digests with fixed-length domain separation:
- `vrf_secret = Keccak256("TZ-VRF-SECRET-V4" || vrf_seed || gvr || slot_le)`
- `vrf_leaf   = Keccak256("TZ-VRF-LEAF-V4"   || slot_le  || vrf_secret)`
- `vrf_node   = Keccak256("TZ-VRF-NODE-V4"   || level_u8 || global_idx_le || left || right)` (`level_u8` in `1..=16`, `global_idx = (chunk_idx * 65536 + local_leaf) >> level`)
- `vrf_output = Keccak256("TZ-VRF-OUTPUT-V4" || gvr      || slot_le || vrf_secret)`
- `VrfWitness { chunk_idx: u64, path: [[u8; 32]; 16] }`: TA checks `chunk_idx` matches a sealed Vault chunk, `EpochLease`, burst guard, and `VrfWindow` **before** deriving `vrf_secret`; verifies branch under the 3-strike DPA fuse before committing `swm_v4` and releasing `(vrf_secret, vrf_output)`.

### 6.3 Flat Binary-Heap Witness Cache (`tz-signer-http/src/pq_witness.rs`)
- Each height-16 XMSS subtree is a fixed **`2,098,360`-byte** binary file (zero DB, zero `unsafe mmap`):
  `[magic: 4B "TZWT" | tree_idx: u32 | top_sig: 1,200B | nodes[1..131072]: 2,097,152B]`.
- Internal tree build = 7-line bottom-up loop; Merkle auth path for leaf `k` = 1-line heap sibling index `((65536 + k) >> l) ^ 1`.
- Persisted via `write(.tmp) -> fsync() -> rename()`; cold-boot reload via single `fs::read()` takes **`0.4 ms` (NVMe) / `4 ms` (eMMC)**.
- VRF trees use identical chunked binary-heap files scoped to the active `EpochLease` window.

---

## 7. Hardware Matrix & Performance Targets (RFP #12209 + Amendment 1)

| Tier | Reference Hardware (Off-the-Shelf, 0 NDA) | Retail Price | Open Trust Root | Projected V4 `leanXMSS` Speed (Striped NEON) | Target Match |
|---|---|---:|---|---|---|
| **Tier 1: Entry CSM / Solo** | `STM32MP257F-DK` (2× A35 @ 1.5 GHz, 4 GB RAM, 8 GB eMMC 5.1, `512 KiB` RPMB) | **`~$103`** | Mainline TF-A + OP-TEE, SAES HUK, BSEC Secure Boot | Single-sig **~150 ms**; **~25 sigs/slot** | **2.5×** official SBC target (`10 sigs/slot`), ~500+ vals |
| **Tier 2: Pro CSM / On-Prem** | `i.MX 8M Plus` Industrial SBC (`DEBIX Model A` / `phyBOARD-Pollux`, 4× A53 @ 1.8 GHz, `4 MiB` RPMB) | **`~$146–$220`** | Mainline TF-A + OP-TEE (`CAAM`), HABv4 Secure Boot | Single-sig **~55 ms**; **~70 sigs/slot** | **7×** official SBC target, ~1,000–2,000+ vals |
| **Tier 3: Institutional Rack** | Multi-core Arm64 Server / Rack Host + `$146` i.MX8MP Signer | **`$146` add-on** / Server | Identical TA + RPMB firmware | Single-sig **~5–15 ms**; **200–1,000+ sigs/slot** | Exceeds **`100 sigs/slot`** server target |

*Explicitly excluded*: `$842–$1,036` NXP full EVKs (too expensive for community stakers), Raspberry Pi 5 (no eMMC RPMB or open HUK), consumer RK3588 boards (no open mainline OP-TEE hardware HUK driver), and `$79` MCU/hardware wallets (physically unable to hold `2 MiB` trees or grind `1.05M` Keccaks `< 1s`).

### Mandatory Amendment 1 Benchmark Metrics (All 4 Measured in CI & Silicon)
1. **Signing latency (trees ready)**: Mean / P50 / P95 / P99 (`CMD_DERIVE_R0` + `rayon` grind + `CMD_SIGN_BATCH`).
2. **First signature after cold reboot**: Full process + TA restart, loading cached `2 MiB` trees from disk (target `< 100–200 ms`, vs 15–22s uncached rebuild).
3. **Throughput per slot before attestation deadline (4s)**: Concurrent multi-validator load with Group Commit (`1..=64`).
4. **Keygen + initial tree build time** + **live signing jitter during background `1,024`-leaf pre-warming** (measured live: `~125 ms` scalar chunk export, `175 ms` mean / `600 ms` P99 live signing during pre-warming — `< 15%` of Ethereum's 4s attestation deadline).

---

## 8. Future Security Escalation Seams (Zero Dead Code Policy)

V4 intentionally contains **zero unused placeholder Traits or dead enum variants**. Instead, its structural orthogonality cleanly accommodates future Lido/Ethereum escalations without redesign:
- **Pre-Mainnet `leanXMSS` Parameter Tweaks**: `scheme_id: u16` + variable `<= 8 KiB` wire buffers allow adding `0x0102` parameter sets without touching RPMB/wire layouts.
- **Threshold / DVT Post-Quantum (`ObolNetwork/tlxmss`)**: Layer 2 (`XmssLeafLedger`) and RPMB anti-reuse are completely decoupled from signing math and reusable by a future threshold signing coordinator.
- **Hardware Remote Attestation (TF-A DICE / OP-TEE HUK Quote)**: Thin additive read-only SMC command exposing signed TA ELF + fuse/flag measurement without touching the signing path.
- **External Physical-Glitch Co-Counter (`Tropic01` / `NXP SE050`)**: `SecureStorage` trait in `tz-signer-core` cleanly supports a dual-write RPMB + I2C Secure Element PTA backend if threat models escalate to invasive lab fault injection.
- **Verifying Web3Signer Merkle Proofs (Nimbus-style)**: Additive check inside Layer 4 (`fork/`) without altering Layer 1–3.
