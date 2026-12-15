# LEGO Grant Re-Application Addendum: `tz-eth-signer` V4 (RFP #12209 Amendment 1 — Post-Quantum `leanXMSS` + VRF)

- **Forum Thread**: [Topic #12304](https://research.lido.fi/t/lego-grant-proposal-tz-eth-signer-an-arm-trustzone-op-tee-emmc-rpmb-ethereum-validator-signer/12304) | **RFP**: [LEGO RFP #12209 + Amendment 1](https://research.lido.fi/t/12209/21)
- **Applicant**: `kannon007` (`https://github.com/kannon007`, author of `lido-csm-mcp`)
- **Repository / Branch**: `https://github.com/kannon007/tz-eth-signer` (`feat/v4-pq-architecture`)
- **License**: Dual `MIT OR Apache-2.0` (`236/236` dependencies strictly permissive, zero copyleft)
- **Updated Boulder Ask**: **`$46,000-$48,000 USD`** *(placeholder within `$50k` Boulder ceiling; finalize exact figure with applicant before posting)*

---

## 1. What Changed for Amendment 1

Following Amendment 1, we rebuilt `tz-eth-signer` from a clean slate into a **dual-mode (`BLS12-381` + stateful `leanXMSS` + Merkle-RANDAO `VRF`)** TrustZone architecture without compromising Secure World TCB minimalism:

1. **Split-Trust Witness + Disjoint-Region RPMB Microkernel**:
   - **Secure World (`tz-signer-ta`, `#![no_std]`, `TA_FLAG_SINGLE_INSTANCE`, `CFG_RPMB_FS=y`, `CFG_REE_FS=n`)**: Stores only `32 B` seeds (`0` heap allocations in `leanXMSS` signing, pure safe RustCrypto `keccak` with zero S-EL0 VFP/NEON risk). Enforces 4 pairwise-disjoint `u32` `LeafRegion`s (`Attestation` 64-leaf bitmap, `SlotDuty` 128-leaf bitmap, `General` cursor, `BuilderBid` cursor) + shared 24 B FFG surround-vote guard + 64-slot VRF anti-re-reveal window in a fixed **`84 B/validator`** `tz_signer_swm_v4` record before releasing any signature.
   - **Normal World (`tz-signer-http`, `axum` + `tokio-rustls` + `rayon`)**: Stores height-16 Merkle trees as flat **`2,098,360 B`** binary-heap files on disk (zero `unsafe mmap`, zero SQLite) for `~1.6 ms` cold-boot reload, runs striped multi-core `rayon` randomizer grinding over EF's pinned `leanEthereum/leanVM` `keccak256` SIMD kernels (`rev 283686575c4e81790591d2c6e3ed21c69c0e3bbe`), and batches up to `64` requests into one crash-atomic RPMB Group Commit.
2. **Cryptographic & Anti-DPA Hardening**:
   - `CMD_EXPORT_PUBLIC_LEAVES` (`1,024`-leaf chunks with 32 B `chunk_mac`) + `CMD_FINALIZE_TREE` (`Bottom` runs deterministic in-TA `least_trial` with **no host `c_offset`**, making layer-1 two-time WOTS reuse mathematically impossible even after disk wipe).
   - Strict Invariant I5 pre-commit order: `c_offset` range (`< 2^24 || u32::MAX`) -> `top_sig` vs `pk.merkle_root` (0 secrets, 0 RPMB writes) -> `bottom_path` (RPMB-persisted sticky **3-strike DPA lockout** surviving reboots) -> randomizer verify -> single-sector `open+seek(0)+write()` `swm_v4` commit -> sign & self-verify.
   - Quantum-safe control plane: M-of-N Hybrid `Ed25519 + leanXMSS(leaf=admin_nonce)` admin quorums + `HKDF(X25519 || pq_psk)` AEAD key import/backup + immutable `(gvr, chain_id, NetworkClass)` isolation + `EpochLease [min, max]` + hardware `CNTPCT_EL0` (`TEE_GetSystemTime`) slot-advancement burst guard.
   - Full `EIP-8483` PoP registration (`SignEip8483Pop`, consuming `General` leaf 0) and full backward compatibility with all 18 Phase0..Gloas Web3Signer v1.4.0 BLS signing types.

---

## 2. Official 4-Metric Amendment 1 Benchmark Table (100% Real, Upstream-Verified)

All `leanXMSS` signatures are verified bit-for-bit against upstream `leanEthereum/leanVM` (`crates/lean_xmss` rev `28368657`). Raw JSON artifacts live in [`tests/v4-results/amendment1_benchmarks.json`](../tests/v4-results/amendment1_benchmarks.json), [`tests/v4-results/v4_qemu_verify.json`](../tests/v4-results/v4_qemu_verify.json), and [`tests/v4-results/v4_mtls_qemu_report.json`](../tests/v4-results/v4_mtls_qemu_report.json).

| Amendment 1 Metric | Measured Host Native AVX2 (`x86_64`, 6 cores, `LANES=4`, idle) | Measured Host Baseline (`x86_64`, 6 cores, `LANES=1`, concurrent QEMU) | Measured Live QEMU ARMv8 OP-TEE 4.11.0 (TCG, 2 vCPUs) |
| :--- | :--- | :--- | :--- |
| **1. Signing Latency (trees ready)** | **6T**: Mean **`29.3 ms`** / P50 **`16.5 ms`** / P95 `82.5 ms` / P99 `128.2 ms`<br>**4T**: Mean `46.1 ms` / P50 `36.6 ms` / P99 `161.4 ms`<br>**1T**: Mean `128.8 ms` / P50 `113.1 ms` *(TA-only: `1.80 ms`)* | **6T**: Mean `182.2 ms` / P50 `118.4 ms` / P99 `726.3 ms`<br>**1T**: Mean `429.6 ms` *(TA-only: `2.34 ms`)* | Mixed BLS+XMSS+VRF TA batch: `380.7 ms` *(TCG)*; single mTLS `leanXMSS`: `172.8 ms` (Boot 2) / `2,467.9 ms` (Boot 1) |
| **2. First Signature After Cold Reboot** | Mean **`38.9 ms`** / P50 `31.6 ms` / P99 `60.3 ms` *(5 restarts; `open()` `1.36 ms`, `2,098,360 B` tree load **`1.59 ms`** = **8,860× faster** than rebuild)* | Mean `198.8 ms` / P50 `181.1 ms` / P99 `309.0 ms` *(tree load `3.28 ms`)* | **`172.8 ms`** first advancing mTLS `leanXMSS` sig after cold QEMU reboot + REE wipe (loaded cached `2 MiB` tree) |
| **3. Throughput per 4s Slot (Group Commit)** | **10 vals (`batch=10`)**: **`100 sigs/4s`** (`5` RPMB frames)<br>**64 vals (`batch=64`)**: **`106 sigs/4s`** (`23` frames)<br>**128 vals (`batch=64`)**: **`131 sigs/4s`** (`10,825 B` `swm_v4`, `44` frames, **`0` vault writes**) | **10 vals**: `19 sigs/4s`<br>**64 vals**: `24 sigs/4s`<br>**128 vals**: `24 sigs/4s` (`0` vault writes) | **48 Dual vals Group Commit**: **`18` RPMB frames** (`write_counter: 1776 -> 1794`, `0` vault writes, `2.90 s` TCG) |
| **4. Keygen + Initial Tree Build + Pre-Warm Jitter** | Total **`14.10 s`** (`GenerateKey` `5.4 ms`, Top 64 chunks `7.34 s`, Bottom 64 chunks `6.64 s`, in-TA `top_sig` `16.4 ms`, disk save `3.5 ms`).<br>Live signing during `1,024`-leaf pre-warming: Mean **`38.4 ms`** / P50 `32.2 ms` / P99 **`144.5 ms`** | Total `16.55 s` (`top_sig` `5.8 ms`).<br>Live signing during pre-warming: Mean `175.1 ms` / P99 `600.0 ms` | Full mTLS `keygen + warm Top + Bottom + VRF` inside QEMU TCG: `173.0 s` |

### Additional Verified Evidence Today
- **Spec Parity**: `100/100` random `(seed, leaf, msg)` upstream `lean_xmss` byte-for-byte parity, `840/840` `consensus-specs v1.7.0-beta.6` `ssz_static` (Phase0..Gloas), `38/38` `EIP-3076 v5.3.0`, `81/81` `BLS12-381`, `18/18` `remote-signing-api v1.4.0`.
- **Live QEMU OP-TEE Cold-Reboot Anti-Rollback**: Wiped `/var/lib/tee` & `/data/tee` and cold-rebooted QEMU -> `bls_double_vote=412`, `xmss_leaf_reuse=412`, `pq_ffg_surround_vote=412`, `vrf_re_reveal=412`; sticky 3-strike DPA lockout survived reboot; deterministic stripped AArch64 TA ELF (`589 KiB`, `sha256: 5547526150986c42894c6f406474f72b70d32e28a532412cb9a512075310f675`).

---

## 3. Target Off-the-Shelf Hardware Matrix (Zero NDA)

| Tier | Reference Hardware | Retail BOM | Open Trust Root | Projected V4 `leanXMSS` (Striped NEON) | Amendment 1 Target Match |
| :--- | :--- | ---: | :--- | :--- | :--- |
| **Tier 1: Entry CSM / Solo** | `STM32MP257F-DK` (2× A35 @ 1.5 GHz, 4 GB RAM, 8 GB eMMC 5.1, `512 KiB` RPMB) | `~$103` (`~$135` kit) | Mainline TF-A + OP-TEE, SAES HUK, BSEC OTP Secure Boot | `~150 ms` single-sig; `~25 sigs/4s slot` | **2.5×** SBC target (`10 sigs/slot`), ~500+ vals |
| **Tier 2: Pro CSM / On-Prem** | `i.MX 8M Plus` SBC (`DEBIX Model A` / `phyBOARD-Pollux`, 4× A53 @ 1.8 GHz, `4 MiB` RPMB) | `$146-$220` | Mainline TF-A + OP-TEE (`CAAM`), HABv4 Secure Boot | `~55 ms` single-sig; `~70 sigs/4s slot` | **7×** SBC target, ~1,000-2,000+ vals |
| **Tier 3: Institutional Rack** | Multi-core Arm64 Server / x86 Host + `$146` i.MX8MP Signer | `$146` add-on / Server | Identical TA + RPMB firmware | Measured `29 ms` mean / **`131 sigs/4s`** on 6-core x86_64 | Exceeds **`100 sigs/slot`** server target |

*(Physical silicon measurements on fused `STM32MP257F-DK` and `i.MX 8M Plus` boards will replace all projected SBC figures in Milestone 1/2.)*

---

## 4. Revised Milestone Schedule & Boulder Grant Budget

| Milestone | Payout | Scope & Verifiable Acceptance Gate |
| :--- | :---: | :--- |
| **M1: Physical Silicon Bring-Up & Fused RPMB** | 25% | Procure 2× `STM32MP257F-DK`, 2× `i.MX 8M Plus` SBC, 1× `FRDM-IMX93` (`~$1,200` BOM); permanently fuse Secure Boot (BSEC / HABv4 CLOSED) **before** RPMB key programming (`CFG_RPMB_TESTKEY=n`, `CFG_RPMB_WRITE_KEY=n`, `RPMB_EMU=0`); publish reproducible images + physical power-cut & eMMC wipe rollback proofs. |
| **M2: Physical 4-Metric Benchmarks, 3 PQ CLs & 30-Day Public PQ Testnet** | 50% | Publish physical silicon 4-metric Amendment 1 benchmarks (`STM32MP257F-DK` & `i.MX 8M Plus`), integrate **3 PQ validator clients** (public patches or upstream PQ `remote-signing-api`), and complete a continuous **30-day live `leanXMSS` + VRF run** on a public Ethereum PQ testnet with `0` leaf reuse and `0` slashings. |
| **M3: 9-Month PQ Spec Tracking & Maintenance** *(18-month commitment)* | 25% | Track `EIP-8483` / `EIP-8530` / PQ Orbit spec updates via thin Layer-4 `fork/` adapter releases, OP-TEE / `blst` / `rustls` CVE patching, lab CI, and Lido Curated / CSM operator onboarding. |

**Payout Address (Ethereum Mainnet)**: `0x74a9e321BDC47a2FC4750161C06a77D5b8086a63`
