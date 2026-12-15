# `tz-eth-signer` (V4.1 Dual-Mode: BLS12-381 + Post-Quantum `leanXMSS` + VRF)

**Open-source Rust Ethereum validator remote signer isolating `BLS12-381`, stateful Post-Quantum `leanXMSS`, and Merkle-RANDAO `VRF` secrets inside Arm TrustZone / OP-TEE 4.11+ Secure World backed exclusively by hardware eMMC 5.1 RPMB anti-rollback.**

![Rust no_std](https://img.shields.io/badge/Secure_World-no__std%20%2B%20forbid(unsafe)-DEA584?style=flat-square&logo=rust&logoColor=white)
![OP-TEE 4.11 RPMB](https://img.shields.io/badge/OP--TEE%204.11-PrivateRpmb%20A%2FB-00A3FF?style=flat-square)
![leanXMSS Upstream Parity](https://img.shields.io/badge/leanXMSS-100%25%20leanVM%20Parity-2EA043?style=flat-square)
![Ethereum Spec Vectors](https://img.shields.io/badge/Specs-840%20SSZ%20%7C%2038%20EIP--3076%20%7C%2081%20BLS-2EA043?style=flat-square)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue?style=flat-square)

<p align="center">
  <img src="docs/assets/demo_v4.gif" alt="tz-eth-signer V4.1 QEMU ARMv8 OP-TEE leanXMSS + A/B RPMB anti-rollback demo" width="100%" />
</p>

> **Docs**: [`docs/ARCHITECTURE_V4.md`](docs/ARCHITECTURE_V4.md) | [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) | [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md) | [`docs/AMENDMENT_1_ADDENDUM.md`](docs/AMENDMENT_1_ADDENDUM.md) | [`optee/README.md`](optee/README.md)

---

## Architecture

- **Normal World Linux REE (`tz-signer-http`, `tz-admin-cli`)**: Runs hardened `axum` + `tokio-rustls` mTLS networking (isolated pre-auth handshake pool, HTTP/1 & HTTP/2 limits, graceful shutdown drain), caches SHA-256 + local-Merkle-verified binary-heap trees on disk (`.tzwt` `2,098,456 B`, `.tzvr` `4,194,412 B`) with bounded corruption self-healing, grinds `leanXMSS` layer-0 randomizers across cores via EF's `keccak256` SIMD kernels, and batches up to `64` requests into one RPMB Group Commit.
- **Secure World OP-TEE `S-EL0` (`tz-signer-ta` -> `tz-signer-core`, `#![no_std]`, `KEEP_ALIVE`)**: Holds only `32 B` seeds (`bls_sk`, `xmss_seed`, `vrf_seed`) with zero heap allocation in `leanXMSS` signing (`~1.8 ms` TA work/sign), verifies witnesses under a sticky 3-strike DPA lockout, and enforces disjoint `u32` `LeafRegion` anti-reuse, shared FFG surround-vote/dual `BlockProposal` guards, `EpochLease`, and hardware `CNTPCT_EL0` burst limits.
- **Hardware Anti-Rollback (`TEE_STORAGE_PRIVATE_RPMB`, `CFG_REE_FS=n`)**: Commits `84 B/validator` (`tz_signer_swm_v4_{a,b}`) via crash-atomic **A/B ping-pong** envelopes (monotonic `gen` + SHA-256, `18` RPMB frames for 48 Dual validators) before releasing any signature.

```text
Validator Clients (Lighthouse, Prysm, Nimbus, Teku, Lodestar / PQ CL Clients)
                    | HTTPS + rustls mTLS (HTTP/1.1 & HTTP/2, isolated TLS pool)
+-------------------v----------------------------------------------------------+
| Normal World Linux REE (`tz-signer-http` + `tz-admin-cli`)                   |
| - axum + tokio-rustls mTLS (refuses plaintext non-loopback; graceful drain)  |
| - Web3Signer v1.4.0 BLS (18 Phase0..Gloas types) + draft PQ XMSS / VRF / PoP |
| - Authenticated .tzwt (2,098,456 B) / .tzvr (4,194,412 B) local-verified     |
|   binary-heap disk witness cache + bounded self-healing (0 mmap / 0 SQLite)  |
| - GroupCommitScheduler (1..=64): DERIVE_R0 -> rayon SIMD -> SIGN_BATCH       |
|   with expected_leaf_index cursor-skew retry & CLI .xmss-journal.json        |
+-----------------------------------|------------------------------------------+
                                    | OP-TEE SMC (bounded TZV4 postcard frames)
==================== TrustZone Boundary (TZASC + TF-A BL31) ====================
                                    |
+-----------------------------------v------------------------------------------+
| Secure World OP-TEE 4.11+ S-EL0 (`tz-signer-ta` -> `tz-signer-core`, no_std) |
| CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y, KEEP_ALIVE            |
| - Layer 4: Phase0..Gloas zero-dep SSZ, EIP-8483 PoP, PQ Gasper/Orbit policy  |
| - Layer 3: I5 order (expected_leaf -> top_sig 0-secret -> 3-strike bottom &  |
|            r0/chunk-MAC subkey) + BLS/PQ EpochLease + CNTPCT_EL0 burst guard |
| - Layer 2: 4-region XmssLeafLedger + FFG + VRF (84 B/val A/B swm_v4_{a,b})   |
| - Layer 1: blst, RustCrypto keccak, Hybrid Ed25519+leanXMSS, X25519+pq_psk   |
+-----------------------------------|------------------------------------------+
                                    | HMAC-SHA256 authenticated frames
                          [ eMMC 5.1 RPMB Partition ]
```

---

## Verified Test, QEMU OP-TEE & Amendment 1 Benchmark Results

All results below are from real executions with zero mocks and zero skipped tests (`0` `#[ignore]`). Every `leanXMSS` signature cross-verifies bit-for-bit against pinned upstream [`leanEthereum/leanVM`](https://github.com/leanEthereum/leanVM) (`crates/lean_xmss`, rev `283686575c4e81790591d2c6e3ed21c69c0e3bbe`).

### 1. Official Spec, Upstream Parity & Adversarial Suites
- **Upstream `leanXMSS` Parity**: `100/100` random `(seed, leaf_index, message)` pairs across 4 seeds and 8 random bottom trees produce byte-for-byte identical `2,404 B` signatures to `lean_xmss::sign()` and pass `lean_xmss::verify()`.
- **Ethereum Consensus & Slashing Specs**: `840/840` `consensus-specs v1.7.0-beta.6` `ssz_static` (Phase0..Gloas) + `5/5` Gloas domain transitions, `38/38` `EIP-3076 v5.3.0` interchange cases (with `84 B` `swm_v4` roundtrip), `81/81` `BLS12-381` (incl. Altair `eth_fast_aggregate_verify` & G1 checks), `2/2` official `ERC-2335` vectors (`pbkdf2` `c=262144` + `scrypt` `n=262144,r=8,p=1` with NFKD Unicode password), and `18/18` `remote-signing-api v1.4.0` types (`32` examples, `27` exact `signingRoot` matches).
- **V4.1 Security & Hardening Suites**: Live HTTP/1.1 & HTTP/2 `rustls` mTLS, pre-auth TLS flood isolation, transient `accept()` resilience & graceful shutdown drain, strict `--enable-metrics=false` enforcement, authenticated `.tzwt`/`.tzvr` tamper self-healing (incl. co-batched piggyback deferral, 0 DPA strikes), `expected_leaf_index` + `CursorMismatch` retry, decoupled monotonic admin XMSS leaf + OS-locked (`.xmss-journal.lock`) CLI `.xmss-journal.json`, `13` `tz-admin-cli` subcommands (incl. `warm`, `disable-key`, `reset-dpa-lockout`, `import --backup`), bounded `postcard` `Vec` decode caps, dedicated `TZ-CHUNK-MAC-KEY-V4` subkey, unified BLS + PQ/VRF `EpochLease` & `IntraBootBurstGuard` (with capped sequential token bucket), lazy & admin `r0_counts` pruning, sticky 3-strike DPA lockout, and crash-atomic A/B RPMB recovery (`51` zero-mock workspace tests).

### 2. Live QEMU ARMv8 OP-TEE 4.11.0 Verification (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`)
*(QEMU dev/sim environment uses `CFG_RPMB_TESTKEY=y` and `CFG_RPMB_WRITE_KEY=y`; production silicon MUST disable both and fuse Secure Boot before RPMB key programming.)*
- **Deterministic AArch64 `.ta` ELF (`621 KiB`, `635,128 B` stripped)**: Bit-for-bit identical across two clean Docker builds (`sha256: 57ccb4c0c200e928ea5bdbbab2f49553c5885959c1a4d67bc58517de27403040`, `TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION | TA_FLAG_INSTANCE_KEEP_ALIVE`, A/B ping-pong RPMB).
- **Direct `/dev/tee0` Verification (`tests/v4-results/v4_qemu_verify.json`)**:
  - `group48_bls_on_dual_swm_v4`: **48 BLS duties (1 BlockV2 + 47 attestations) across 48 Dual `swm_v4` slots** (`4,105 B` inner + `48 B` A/B envelope = `4,153 B`) -> **`18` RPMB frames** (`write_counter: 2008 -> 2026`, `3,569.1 ms` TCG, `0` vault writes).
  - `group4_xmss_on_dual_swm_v4`: **4 distinct Dual validators `leanXMSS` Group Commit** -> 4/4 upstream `lean_xmss::verify()` PASS, **`18` RPMB frames** (`2026 -> 2044`), **`343.0 ms` TA S-EL0 TCG** (`9,632.9 ms` QEMU NEON TCG grind).
  - Verified `TA_FLAG_INSTANCE_KEEP_ALIVE` intra-boot burst guard across sessions, A/B vault shrink+truncate surviving reboot (`vault=gen:57(A) sdir=gen:55(A) swm=gen:56(B)`), sticky 3-strike DPA lockout + `ResetDpaLockout`, `CursorMismatch` 0-strike rejection, and `ShortBuffer` pre-check (0 leaf burn).
- **Full-Stack mTLS Cold-Reboot REE Wipe (`tests/v4-results/v4_mtls_qemu_report.json`)**: After wiping guest `/var/lib/tee` & `/data/tee` and cold-rebooting QEMU, all 4 replay/slashing classes returned **HTTP `412 Precondition Failed`** (`bls_double_vote=412`, `xmss_leaf_reuse=412`, `pq_ffg_surround_vote=412`, `vrf_re_reveal=412`), `ENABLE_METRICS=0` returned `404` on Boot 2, A/B open recovered `vault=gen:4(B) sdir=gen:4(B) swm=gen:5(A)`, and post-reboot advancing `leanXMSS` over mTLS completed in **`1,602.6 ms`** TCG (`rpmb_delta=3`, `72 -> 75`) from cached authenticated `2,098,456 B` `.tzwt` files.

### 3. Official 4-Metric Amendment 1 Benchmarks (`tests/v4-results/amendment1_benchmarks.json`, Schema v2)
Measured on an **idle** 6-core `x86_64` host (`--release`, `in_process_file_backed` storage, 100% upstream `lean_xmss::verify()` pass, **ALL 10/64/128 Attestation slots genuinely warmed**, **ZERO `>4s` extrapolation**, and **TRUE concurrent `GroupCommitScheduler`/`smc_gate` Metric 4B**):

| Metric | Native AVX2 (`-C target-cpu=native`, idle) | Baseline Scalar (portable, idle) |
| :--- | :--- | :--- |
| **1. Signing Latency (trees ready, 6T)** | Mean **`47.6 ms`** / P50 **`30.3 ms`** / P95 `144.8 ms` / P99 `183.9 ms` *(1T mean `109.2 ms`; TA-only `1.84 ms`)* | Mean `123.9 ms` / P50 `80.8 ms` / P95 `395.9 ms` / P99 `452.7 ms` *(1T mean `394.5 ms`; TA-only `1.89 ms`)* |
| **2. First Sig (`in_process_reopen_cached_fs`)** | Mean **`66.7 ms`** / P50 `68.3 ms` / P99 `91.3 ms` *(open `4.24 ms`, authenticated `2,098,456 B` `.tzwt` load+SHA-256+Merkle verify `11.29 ms`; see QEMU report for real cold boot)* | Mean `146.0 ms` / P50 `138.4 ms` / P99 `224.1 ms` *(open `1.32 ms`, authenticated `.tzwt` load+verify `12.20 ms`)* |
| **3. Attestation Throughput (`<= 4.0 s`, ALL warmed)** | **10/10 (`b=10`)**: **`60`** in `3.34 s` (`17.3/s`, `5` frm formula)<br>**64/64 (`b=64`)**: **`64`** in `2.84 s` (`24.8/s`, `23` frm)<br>**128/128 (`b=64`)**: **`64`** in `2.53 s` (`22.7/s`, `44` frm, `0` vault writes) | **10/10 (`b=10`)**: **`20`** in `3.82 s` (`5.1/s`)<br>**64/64**: `b=64` `0` in 4s (`8.50 s`, `7.5/s`); `b=16` **`16`** in `2.28 s` (`6.3/s`)<br>**128/128**: `b=64` `0` in 4s (`9.10 s`, `7.0/s`); `b=16` **`16`** in `2.41 s` (`7.9/s`) |
| **4. Keygen + Tree + Concurrent `smc_gate` Pre-Warm** | Total **`14.96 s`** (`GenerateKey` `6.5 ms`, `top_sig` `4.8 ms`, chunk mean `111.7 ms`).<br>**Concurrent** live sign during pre-warm (`16/16` overlapped): Mean **`220.9 ms`** / P50 `193.4 ms` / P99 **`431.1 ms`** | Total `16.87 s` (`GenerateKey` `4.3 ms`, `top_sig` `5.7 ms`, chunk mean `129.8 ms`).<br>**Concurrent** live sign during pre-warm (`16/16` overlapped): Mean `342.8 ms` / P50 `281.3 ms` / P99 `1,035.5 ms` |

---

## Workspace Layout (`14,772` Prod Lines / `13,062` Prod SLOC; Every `.rs` File `<= 448` Lines)

| Crate | Target | Prod Lines (SLOC) | Role |
| :--- | :--- | ---: | :--- |
| `crates/tz-signer-wire` | `#![no_std]` (`forbid(unsafe)`) | `2,101` (`1,761`) | Canonical `TZV4` `postcard` framing (8 SMC cmds, `<= 2 MiB` bounded decode, per-`Vec` serde caps, Phase0..Gloas & PQ DTOs). |
| `crates/tz-signer-core` | `#![no_std]` (`forbid(unsafe)`) | `6,001` (`5,378`) | Zero-alloc `leanXMSS` + VRF + `blst`, Hybrid `Ed25519+leanXMSS` admin, `TZ-CHUNK-MAC-KEY-V4`, `HKDF(X25519\|\|pq_psk)`, 4-region `swm_v4`, BLS+PQ burst guard, Phase0..Gloas SSZ. |
| `crates/tz-signer-ta` | `#![no_std]` (OP-TEE S-EL0) | `1,053` (`852`) | `KEEP_ALIVE` single-instance TA shim: fallible `ZeroizingBuf` SHM copy-in, A/B ping-pong `PrivateRpmb`, `min_output_capacity` pre-check, `CNTPCT_EL0`, UART1 log. |
| `crates/tz-signer-http` | `std` Linux | `3,901` (`3,503`) | Hardened `axum` + `tokio-rustls` mTLS server, Web3Signer v1.4.0 + draft PQ endpoints, authenticated `.tzwt`/`.tzvr` cache + self-healing, `rayon` grinder, `GroupCommitScheduler`. |
| `crates/tz-admin-cli` | `std` Linux | `1,716` (`1,568`) | `clap` M-of-N admin CLI (13 subcommands incl. `warm`, `disable-key`, `reset-dpa-lockout`, `import --backup`) + OS-locked atomic `.xmss-journal.json`. |
| `crates/tz-signer-tests` | `std` Test/Bench | — | Zero-mock spec suites (`840` SSZ, `38` EIP-3076, `81` BLS, `18` API), split PQ adversarial suites, and Schema v2 `bench_amendment1` harness. |

---

## Quick Start

```bash
# 1. Fetch & SHA-256 verify official Ethereum test vectors
python3 scripts/fetch_vectors.py

# 2. Verify no_std Secure World crates & run full workspace zero-mock test suite (Rust >= 1.96)
RUSTFLAGS="-D warnings" cargo +1.96.0 check -p tz-signer-wire -p tz-signer-core --no-default-features
RUSTFLAGS="-D warnings" cargo +1.96.0 test --workspace

# 3. Reproduce the exact Schema v2 4-metric Amendment 1 benchmark JSON (idle CPU recommended)
RUSTFLAGS="-C target-cpu=native" cargo +1.96.0 run --release -p tz-signer-tests --bin bench_amendment1 -- \
  --profile native_avx2 --out tests/v4-results/amendment1_benchmarks.json
cargo +1.96.0 run --release -p tz-signer-tests --bin bench_amendment1 -- \
  --profile baseline_scalar --merge tests/v4-results/amendment1_benchmarks.json

# 4. Cross-build deterministic AArch64 OP-TEE TA + run live QEMU ARMv8 verification (Linux/WSL2 + Docker)
bash optee/scripts/run_build_in_docker.sh
python3 -B optee/scripts/v4_qemu_verify.py
python3 -B optee/scripts/v4_mtls_qemu_smoke.py
```

Licensed under dual `MIT OR Apache-2.0` (`239` external / `244` total workspace crates + `76` TA crates, 100% strictly permissive).
