# Repository Engineering Rules (`feat/v4-pq-architecture`)

This file governs all AI agents and contributors working on the `feat/v4-pq-architecture` branch of `tz-eth-signer`.

## 1. Source of Truth
1. **Architecture**: [`docs/ARCHITECTURE_V4.md`](docs/ARCHITECTURE_V4.md) is the **sole authoritative architectural specification**.
2. **Execution Plan**: [`docs/AI_DEV_PLAN_V4.md`](docs/AI_DEV_PLAN_V4.md) defines the mandatory stage-by-stage build, verification, and legacy-deletion sequence.
3. **Quarantined Legacy Code**: Everything under [`legacy/v1-bls/`](legacy/v1-bls/DEPRECATED.md) is **DEPRECATED and scheduled for deletion**.
   - **NEVER** add features, patches, or PQ code inside `legacy/v1-bls/`.
   - **ONLY** reference `legacy/v1-bls/crates/tz-signer-core/src/ssz_root/` (`840/840` zero-dep `#![no_std]` SSZ), `slashing.rs` (EIP-3076 `38/38` rules), and `tz-signer-ta/src/main.rs` (single-sector `open+seek(0)+write()` RPMB commit) when porting verified logic into fresh `crates/`.

## 2. Hard Architectural Guardrails (Non-Negotiable)
1. **Strict Trust-Boundary Split**:
   - **Normal World (`tz-signer-http`, `tz-admin-cli`)**: Use mature `MIT / Apache-2.0` ecosystem crates (`axum`, `tokio-rustls`, `serde`, `serde_json`, `clap`, `ureq`, `rayon`, upstream `leanEthereum/leanVM` `lean_xmss` & `keccak256`). Never hand-roll HTTP/JSON/CLI parsers.
   - **Secure World (`tz-signer-ta`, `tz-signer-core`, `tz-signer-wire`)**: Must remain `#![no_std]`, single-instance (`TA_FLAG_SINGLE_INSTANCE`, zero lock/thread soup), zero heap allocation during `leanXMSS` signing, and minimal TCB (`blst`, upstream `#![no_std]` `keccak256`, `RustCrypto`, `postcard`, `zeroize`, `subtle` — **never** pull `tokio`, `serde_json`, `axum`, or `std`-only `tree_hash` into the TA).
2. **Zero Leaf Reuse Invariant**:
   - `leanXMSS` leaf uniqueness is enforced in Layer 2 (`XmssLeafLedger` disjoint `u32` `LeafRegion`s) inside `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`) **BEFORE** any WOTS chain value is computed or released.
   - Pre-commit witness verification MUST verify `top_signature` against `pk.merkle_root` first (without touching `seed`), enforce the 3-strike witness failure DPA fuse, and write-ahead commit RPMB before returning any signature.
3. **Zero Mocks & Real Cross-Verification**:
   - Never mock cryptographic signatures, SSZ roots, or RPMB rollback tests.
   - Every `leanXMSS` signature produced by our `#![no_std]` TA engine MUST cross-verify bit-for-bit against upstream `leanEthereum/leanVM` (`crates/lean_xmss`).
   - All security/rollback tests MUST execute against real OP-TEE 4.11.0 (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`) in QEMU ARMv8.
4. **Code Hygiene & File Budgets**:
   - Keep individual source files concise (`<= 450` lines target; split cleanly before crossing `500` lines).
   - Zero plaintext secrets, zero private keys, and zero personal machine paths in any file committed to Git.
   - All dependencies must remain strictly permissive (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `Zlib`, `Unicode-3.0`).
