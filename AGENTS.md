# Repository Engineering Rules (`feat/v4-pq-architecture`)

This file governs all AI agents and contributors working on the V4.1 dual-mode (`BLS12-381` + `leanXMSS` + `VRF`) codebase of `tz-eth-signer`.

## 1. Source of Truth
1. **Architecture**: [`docs/ARCHITECTURE_V4.md`](docs/ARCHITECTURE_V4.md) is the authoritative architectural specification.
2. **Execution Plan**: [`docs/AI_DEV_PLAN_V4.md`](docs/AI_DEV_PLAN_V4.md) tracks the verified build, test, and grant milestones.
3. **Threat Model & Operations**: [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) and [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md) define security boundaries and Day-0..Day-3 workflows.

## 2. Hard Architectural Guardrails
1. **Strict Trust-Boundary Split**:
   - **Normal World (`tz-signer-http`, `tz-admin-cli`)**: Use mature permissive (`MIT / Apache-2.0`) crates (`axum`, `tokio-rustls`, `serde`, `serde_json`, `clap`, `ureq`, `rayon`, pinned `leanEthereum/leanVM` `lean_xmss` & `keccak256`). Never hand-roll HTTP/JSON/CLI parsers. Authenticated `.tzwt` (`2,098,456 B`) and `.tzvr` (`4,194,412 B`) witness files must verify SHA-256 + local Merkle paths before every SMC call and self-heal on corruption.
   - **Secure World (`tz-signer-ta`, `tz-signer-core`, `tz-signer-wire`)**: Must remain `#![no_std]`, single-instance (`TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION | TA_FLAG_INSTANCE_KEEP_ALIVE`, zero threads/locks), zero heap allocation during `leanXMSS` signing, bounded `serde::Deserialize` `Vec` caps on all wire structs, and minimal TCB (`blst`, RustCrypto `#![no_std]` `keccak`, `sha2`, `hkdf`, `chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, `postcard`, `serde`, `zeroize`, `subtle` — never pull `tokio`, `serde_json`, `axum`, or `std`-only crates into the TA).
2. **Zero Leaf Reuse & Anti-Slashing Invariants**:
   - `leanXMSS` leaf uniqueness is enforced in Layer 2 (`XmssLeafLedger` 4 disjoint `u32` `LeafRegion`s) inside `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`) via A/B ping-pong RPMB objects (`*_a`/`*_b` + monotonic `gen`) **before** computing WOTS chain values.
   - `PqGasper8530` attestations share the 24-byte FFG `(source_epoch, target_epoch)` watermark and dual-mode `BlockProposal` shares `highest_block_slot` in `swm_v4`; BLS and PQ/VRF duties both enforce `EpochLease` and `IntraBootBurstGuard` (with capped sequential token bucket).
   - Pre-commit witness verification checks `expected_leaf_index` (`TaError::CursorMismatch`, 0 DPA strikes) and `top_signature` against `pk.merkle_root` first (zero secret access, zero RPMB writes), verifies `bottom_path` / `resolve_layer0_randomizer` / `verify_64_macs` (with dedicated `TZ-CHUNK-MAC-KEY-V4` subkey) under the RPMB-persisted sticky 3-strike DPA fuse, and commits `swm_v4` atomically before releasing any signature.
   - Hybrid PQ admin governance decouples monotonic per-signer XMSS leaves (`admin_xmss_last_leaves`) from `admin_nonce`, backed by an OS-locked (`.xmss-journal.lock`) crash-atomic CLI sibling `.xmss-journal.json` persisted before signing.
3. **Zero Mocks & Real Cross-Verification**:
   - Never mock cryptography, SSZ roots, or RPMB rollback tests; never use `#[ignore]` or `#[allow(dead_code)]` in production `src/`.
   - Every `leanXMSS` signature produced by `tz-signer-core` / `tz-signer-ta` must verify bit-for-bit against upstream `leanEthereum/leanVM` (`crates/lean_xmss` rev `283686575c4e81790591d2c6e3ed21c69c0e3bbe`).
   - All anti-rollback and cold-reboot claims must pass live in QEMU ARMv8 OP-TEE 4.11.0 (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`).
4. **Code Hygiene, MSRV & Licensing**:
   - Require Rust `>= 1.96` (pinned via `rust-version = "1.96"` in root `Cargo.toml`) and compile cleanly with `RUSTFLAGS="-D warnings"`.
   - Keep every source AND test file `<= 450` lines.
   - Zero plaintext secrets, private keys, or personal machine paths in Git.
   - All dependencies must remain strictly permissive (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `Zlib`, `Unicode-3.0`, `CDLA-Permissive-2.0`).
