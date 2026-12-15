# `tz-eth-signer` (V4 Dual-Mode: BLS12-381 + Post-Quantum `leanXMSS` + VRF)

**Open-source Rust Ethereum validator remote signer isolating `BLS12-381`, stateful Post-Quantum `leanXMSS`, and Merkle-RANDAO `VRF` secrets inside Arm TrustZone / OP-TEE 4.11+ Secure World backed exclusively by hardware eMMC 5.1 RPMB anti-rollback.**

![Rust no_std](https://img.shields.io/badge/Secure_World-no__std%20%2B%20forbid(unsafe)-DEA584?style=flat-square&logo=rust&logoColor=white)
![OP-TEE 4.11 RPMB](https://img.shields.io/badge/OP--TEE%204.11-PrivateRpmb%20Only-00A3FF?style=flat-square)
![leanXMSS Upstream Parity](https://img.shields.io/badge/leanXMSS-100%25%20leanVM%20Parity-2EA043?style=flat-square)
![Ethereum Spec Vectors](https://img.shields.io/badge/Specs-840%20SSZ%20%7C%2038%20EIP--3076%20%7C%2081%20BLS-2EA043?style=flat-square)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue?style=flat-square)

> **Docs**: [`docs/ARCHITECTURE_V4.md`](docs/ARCHITECTURE_V4.md) | [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md) | [`docs/AMENDMENT_1_ADDENDUM.md`](docs/AMENDMENT_1_ADDENDUM.md) | [`optee/README.md`](optee/README.md)

---

## Architecture

Normal World Linux (REE) handles mTLS networking, JSON DTOs, flat `2 MiB` binary-heap Merkle witness caching on disk, and striped multi-core `rayon` randomizer grinding over EF's `keccak256` SIMD kernels. Secure World (OP-TEE `S-EL0`, `#![no_std]`, `TA_FLAG_SINGLE_INSTANCE`) holds all `32B` seeds (`bls_sk`, `xmss_seed`, `vrf_seed`), enforces consensus-agnostic disjoint `u32` `LeafRegion` anti-reuse plus shared FFG surround-vote watermarks inside `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`), and commits `84 B/validator` (`tz_signer_swm_v4`) via crash-atomic single-sector `open+seek(0)+write()` before releasing any signature.

```text
Validator Clients (Lighthouse, Prysm, Nimbus, Teku, Lodestar / PQ CL Clients)
                    | HTTPS + rustls mTLS (HTTP/1.1 & HTTP/2)
+-------------------v----------------------------------------------------------+
| Normal World Linux REE (`tz-signer-http` + `tz-admin-cli`)                   |
| - axum + tokio-rustls mTLS (refuses plaintext non-loopback)                  |
| - Web3Signer v1.4.0 BLS (all 18 Phase0..Gloas types) + PQ XMSS / VRF / PoP   |
| - Flat 2,098,360 B binary-heap disk witness cache (zero mmap / zero SQLite)  |
| - GroupCommitScheduler (1..=64): CMD_DERIVE_R0 -> rayon SIMD -> SIGN_BATCH   |
+-----------------------------------|------------------------------------------+
                                    | OP-TEE SMC (canonical TZV4 postcard frames)
==================== TrustZone Boundary (TZASC + TF-A BL31) ====================
                                    |
+-----------------------------------v------------------------------------------+
| Secure World OP-TEE 4.11+ S-EL0 (`tz-signer-ta` -> `tz-signer-core`, no_std) |
| CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y, SINGLE_INSTANCE       |
| - Layer 4: Phase0..Gloas zero-dep SSZ, EIP-8483 PoP, PQ Gasper/Orbit policy  |
| - Layer 3: I5 witness order (top_sig 0-secret -> 3-strike bottom_path -> r0) |
|            + EpochLease [min, max] + hardware CNTPCT_EL0 burst guard         |
| - Layer 2: 4-region disjoint XmssLeafLedger + FFG + VRF (84 B/val swm_v4)    |
| - Layer 1: blst, RustCrypto keccak, Hybrid Ed25519+leanXMSS, X25519+pq_psk   |
+-----------------------------------|------------------------------------------+
                                    | HMAC-SHA256 authenticated frames
                          [ eMMC 5.1 RPMB Partition ]
```

---

## Verified Test, QEMU OP-TEE & Amendment 1 Benchmark Results

All results below are from real executions with zero mocks and zero skipped tests. Every `leanXMSS` signature cross-verifies bit-for-bit against pinned upstream [`leanEthereum/leanVM`](https://github.com/leanEthereum/leanVM) (`crates/lean_xmss`, rev `283686575c4e81790591d2c6e3ed21c69c0e3bbe`).

### 1. Official Spec, Upstream Parity & Adversarial Suites
- **Upstream `leanXMSS` Parity**: `100/100` random `(seed, leaf_index, message)` pairs across 4 seeds and 8 random bottom trees produce byte-for-byte identical `2,404 B` signatures to `lean_xmss::sign()` and pass `lean_xmss::verify()`.
- **Ethereum Consensus & Slashing Specs**: `840/840` `consensus-specs v1.7.0-beta.6` `ssz_static` (Phase0..Gloas) + `5/5` Gloas domain transitions, `38/38` `EIP-3076 v5.3.0` interchange cases (with 84 B `swm_v4` roundtrip), `81/81` `BLS12-381` (incl. Altair `eth_fast_aggregate_verify` & G1 checks), and `18/18` `remote-signing-api v1.4.0` types (`32` examples, `27` exact `signingRoot` matches).
- **Host mTLS, CLI & Adversarial Suites**: Live HTTP/1.1 & HTTP/2 `rustls` mTLS, cold-reboot disk cache reload, all 10 `tz-admin-cli` subcommands (incl. ERC-2335 v4 keystores & `HKDF(X25519 || pq_psk)` backup), Hybrid 2-of-3 `Ed25519 + leanXMSS(leaf=admin_nonce)`, PQ Gasper FFG surround-vote rejection, sticky 3-strike DPA lockout, and power-cut recovery.

### 2. Live QEMU ARMv8 OP-TEE 4.11.0 Verification (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`)
- **Deterministic AArch64 `.ta` ELF (`589 KiB`)**: Bit-for-bit identical across two clean Docker builds (`sha256: 5547526150986c42894c6f406474f72b70d32e28a532412cb9a512075310f675`).
- **48-Validator Group Commit (`tests/v4-results/v4_qemu_verify.json`)**: `18` RPMB frames (`write_counter: 1776 -> 1794`, `0` vault writes), sticky 3-strike DPA lockout surviving cold reboot & REE wipe, unlocked by 2-of-3 `ResetDpaLockout` with 0 leaf burn.
- **Full-Stack mTLS Cold-Reboot REE Wipe (`tests/v4-results/v4_mtls_qemu_report.json`)**: After wiping guest `/var/lib/tee` & `/data/tee` and cold-rebooting QEMU, all 4 replay/slashing classes returned **HTTP `412 Precondition Failed`** (`bls_double_vote=412`, `xmss_leaf_reuse=412`, `pq_ffg_surround_vote=412`, `vrf_re_reveal=412`); post-reboot advancing `leanXMSS` over mTLS completed in **`172.8 ms`** even under QEMU TCG from cached `2,098,360 B` disk trees.

### 3. Official 4-Metric Amendment 1 Benchmarks (`tests/v4-results/amendment1_benchmarks.json`)
Measured on a 6-core `x86_64` host (`opt-level=3`, 100% upstream `lean_xmss::verify()` pass):

| Metric | Native AVX2 (`LANES=4`, idle) | Baseline Scalar (`LANES=1`, concurrent QEMU) |
| :--- | :--- | :--- |
| **1. Signing Latency (trees ready, 6T)** | Mean **`29.3 ms`** / P50 **`16.5 ms`** / P95 `82.5 ms` / P99 `128.2 ms` *(1T mean `128.8 ms`; TA-only `1.80 ms`)* | Mean `182.2 ms` / P50 `118.4 ms` / P95 `542.9 ms` / P99 `726.3 ms` *(TA-only `2.34 ms`)* |
| **2. First Sig After Cold Reboot** | **`38.9 ms`** mean / `31.6 ms` P50 / `60.3 ms` P99 *(engine open `1.36 ms`, 2 MiB tree load `1.59 ms`)* | `198.8 ms` mean / `181.1 ms` P50 / `309.0 ms` P99 *(open `2.10 ms`, tree load `3.28 ms`)* |
| **3. Throughput / 4s Attestation Slot** | **`100`** (10 vals, 5 RPMB frames) / **`106`** (64 vals, 23 frames) / **`131 sigs/4s`** (128 vals, 44 frames, `0` vault writes) | `19` (10 vals) / `24` (64 vals) / `24 sigs/4s` (128 vals, `0` vault writes) |
| **4. Keygen + Initial Tree + Pre-Warm Jitter** | Total **`14.10 s`** (`GenerateKey` `5.4 ms`, `top_sig` `16.4 ms`); live sign during `1,024`-leaf pre-warm Mean **`38.4 ms`** / P99 **`144.5 ms`** | Total `16.55 s` (`top_sig` `5.8 ms`); live sign during pre-warm Mean `175.1 ms` / P99 `600.0 ms` |

---

## Workspace Layout

| Crate | Target | Role |
| :--- | :--- | :--- |
| `crates/tz-signer-wire` | `#![no_std]` (`forbid(unsafe)`) | Canonical `TZV4` `postcard` framing (8 SMC commands, `<= 2 MiB` bounded decode, Phase0..Gloas & PQ DTOs). |
| `crates/tz-signer-core` | `#![no_std]` (`forbid(unsafe)`) | Zero-alloc `leanXMSS` + Merkle-RANDAO VRF + `blst`, Hybrid `Ed25519+leanXMSS` admin, `HKDF(X25519\|\|pq_psk)`, 4-region `swm_v4` ledger, Phase0..Gloas SSZ. |
| `crates/tz-signer-ta` | `#![no_std]` (OP-TEE S-EL0) | Single-instance TA shim: SHM copy-in + zeroize, `PrivateRpmb` `open+seek(0)+write()`, `TEE_GenerateRandom`, `CNTPCT_EL0`, UART1 public attestation. |
| `crates/tz-signer-http` | `std` Linux | `axum` + `tokio-rustls` mTLS server, Web3Signer v1.4.0 + PQ endpoints, `2 MiB` flat binary-heap witness cache, `rayon` striped grinder, `GroupCommitScheduler`. |
| `crates/tz-admin-cli` | `std` Linux | `clap` M-of-N admin CLI (`--tee` `/dev/tee0` & mTLS `ureq`): `admin-keygen`, `init`, `keygen`, `export-pop`, `import` (ERC-2335), `backup`, `update-lease`, `skip-ahead-recover`, `presigned-exit`, `status`. |
| `crates/tz-signer-tests` | `std` Test/Bench | Zero-mock spec vector suites (`840` SSZ, `38` EIP-3076, `81` BLS, `18` API), PQ adversarial suite, and `bench_amendment1` harness. |

---

## Quick Start

```bash
# 1. Fetch & SHA-256 verify official Ethereum test vectors
python3 scripts/fetch_vectors.py

# 2. Verify no_std Secure World crates & run full workspace zero-mock test suite (Rust >= 1.96)
cargo check -p tz-signer-wire -p tz-signer-core --no-default-features
cargo test --workspace

# 3. Reproduce the 4-metric Amendment 1 benchmark JSON
RUSTFLAGS="-C target-cpu=native" cargo run --release -p tz-signer-tests --bin bench_amendment1

# 4. Cross-build deterministic AArch64 OP-TEE TA + run live QEMU ARMv8 verification (Linux/WSL2 + Docker)
bash optee/scripts/run_build_in_docker.sh
python3 -B optee/scripts/v4_qemu_verify.py
python3 -B optee/scripts/v4_mtls_qemu_smoke.py
```

Licensed under dual `MIT OR Apache-2.0` (`236/236` dependencies strictly permissive).
