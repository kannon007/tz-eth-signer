# LEGO Grant Re-Application Addendum: `tz-eth-signer` V4.1 (RFP #12209 Amendment 1 — Post-Quantum `leanXMSS` + VRF)

- **Forum Thread**: [Topic #12304](https://research.lido.fi/t/lego-grant-proposal-tz-eth-signer-an-arm-trustzone-op-tee-emmc-rpmb-ethereum-validator-signer/12304) | **RFP**: [LEGO RFP #12209 + Amendment 1](https://research.lido.fi/t/12209/21)
- **Applicant**: `kannon007` (`https://github.com/kannon007`, author of `lido-csm-mcp`)
- **Repository / Branch**: `https://github.com/kannon007/tz-eth-signer` (`feat/v4-pq-architecture`)
- **License**: Dual `MIT OR Apache-2.0` (`239` external / `244` total workspace crates + `76` TA crates, 100% strictly permissive, zero copyleft)
- **Proposed Boulder Grant Ask**: **`$48,000 USD`** *(proposed itemized ask within `$50k` Boulder ceiling; adjustable with LEGO Council before posting)*

---

## 1. What Changed for Amendment 1 (V4.1 Architecture)

Following Amendment 1, we rebuilt `tz-eth-signer` from a clean slate into a **dual-mode (`BLS12-381` + stateful `leanXMSS` + Merkle-RANDAO `VRF`)** TrustZone architecture (`14,772` production lines / `13,062` SLOC; every source and test file `<= 448` lines) without compromising Secure World TCB minimalism:

1. **Split-Trust Witness + Crash-Atomic A/B Ping-Pong RPMB Microkernel**:
   - **Secure World (`tz-signer-ta`, `#![no_std]`, `TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION | TA_FLAG_INSTANCE_KEEP_ALIVE`, `CFG_RPMB_FS=y`, `CFG_REE_FS=n`)**: Stores only `32 B` seeds (`0` heap allocations in `leanXMSS` signing, pure safe RustCrypto `keccak`, bounded `postcard` `Vec` caps, fallible `try_reserve_exact` `ZeroizingBuf` SHM copy-in, and command-specific `p1_out` capacity pre-checks before RPMB mutation). Enforces 4 pairwise-disjoint `u32` `LeafRegion`s + shared 24 B FFG surround-vote & dual `BlockProposal` watermarks + 64-slot VRF anti-re-reveal window in a fixed **`84 B/validator`** `tz_signer_swm_v4_{a,b}` record persisted via **6-object A/B ping-pong** envelopes (`48 B` `"TZAB"` + monotonic `gen` + SHA-256, `1.5 MiB` cap) before releasing any signature.
   - **Normal World (`tz-signer-http`, `axum` + `tokio-rustls` + `rayon`)**: Stores height-16 Merkle trees as authenticated binary-heap disk files (`.tzwt` **`2,098,456 B`**, `.tzvr` **`4,194,412 B`** with 100 B `[magic|gvr|expected_root|sha256]` header), verifies SHA-256 + local Merkle paths before every SMC call with bounded self-healing on corruption (0 DPA strikes), isolates pre-auth TLS handshakes (`128` slots, `3 s` timeout) from authenticated connections (`256`) with `15 s` graceful shutdown drain, runs striped multi-core `rayon` randomizer grinding over EF's pinned `leanEthereum/leanVM` `keccak256` SIMD kernels (`rev 283686575c4e81790591d2c6e3ed21c69c0e3bbe`), and batches up to `64` requests into one crash-atomic RPMB Group Commit with `expected_leaf_index` cursor-skew retry.
2. **Cryptographic & Anti-DPA Hardening**:
   - `CMD_EXPORT_PUBLIC_LEAVES` (`1,024`-leaf chunks with dedicated `TZ-CHUNK-MAC-KEY-V4` subkey MACs; VRF bounded by `EpochLease`) + `CMD_FINALIZE_TREE` (`Bottom` runs deterministic in-TA `least_trial` with **no host `c_offset`**, making layer-1 two-time WOTS reuse mathematically impossible even after disk wipe). `CMD_DERIVE_R0` enforces `EpochLease` and a per-boot `<= 4`/leaf cap.
   - Strict Invariant I5 pre-commit order: `expected_leaf_index` (`CursorMismatch`, 0 strikes) -> `c_offset` range -> `top_sig` vs `pk.merkle_root` (0 secrets, 0 RPMB writes) -> `bottom_path` & `resolve_layer0_randomizer` (RPMB-persisted sticky **3-strike DPA lockout** surviving reboots, without burning the leaf) -> A/B `swm_v4` commit -> sign & self-verify.
   - Quantum-safe control plane: M-of-N Hybrid `Ed25519 + leanXMSS` admin quorums with **decoupled monotonic admin leaves** (`admin_xmss_last_leaves`) + OS-locked (`.xmss-journal.lock`) crash-atomic CLI sibling `.xmss-journal.json`, `HKDF(X25519 || pq_psk)` AEAD key import/backup (refusing remote `--pq-psk` on `init`), immutable `(gvr, chain_id, NetworkClass)` lock, unified **BLS + PQ/VRF `EpochLease [min, max]` & `KEEP_ALIVE` hardware `CNTPCT_EL0` burst guard** (with capped sequential token bucket), and lazy/admin `r0_counts` pruning.
   - Full `EIP-8483` PoP registration (`SignEip8483Pop`, General leaf 0) and full backward compatibility with all 18 Phase0..Gloas Web3Signer v1.4.0 BLS signing types.

---

## 2. Official 4-Metric Amendment 1 Benchmark Table (100% Real, Idle-CPU, Upstream-Verified)

All `leanXMSS` signatures are verified bit-for-bit against upstream `leanEthereum/leanVM` (`crates/lean_xmss` rev `28368657`). Raw JSON artifacts live in [`tests/v4-results/amendment1_benchmarks.json`](../tests/v4-results/amendment1_benchmarks.json) (Schema v2, reproducible directly via `bench_amendment1 --profile ... --merge ...`), [`tests/v4-results/v4_qemu_verify.json`](../tests/v4-results/v4_qemu_verify.json), and [`tests/v4-results/v4_mtls_qemu_report.json`](../tests/v4-results/v4_mtls_qemu_report.json).

> **QEMU Dev-Flag Disclosure**: Live QEMU ARMv8 OP-TEE 4.11.0 runs below use `CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y` on an isolated persistent virtual RPMB volume with QEMU-only dev flags `CFG_RPMB_TESTKEY=y` and `CFG_RPMB_WRITE_KEY=y` (emulators lack fused SoC HUKs). Physical silicon deliverables in Milestone 1 MUST disable both (`CFG_RPMB_TESTKEY=n`, `CFG_RPMB_WRITE_KEY=n`, `RPMB_EMU=0`), use offline/HSM `TA_SIGN_KEY`, and permanently fuse Secure Boot (BSEC / HABv4 CLOSED) **before** programming the eMMC RPMB OTP key.

| Amendment 1 Metric | Host Native AVX2 (`x86_64`, 6 cores, idle, `in_process_file_backed`) | Host Baseline Scalar (`x86_64`, 6 cores, idle, `in_process_file_backed`) | Live QEMU ARMv8 OP-TEE 4.11.0 (TCG, 2 vCPUs, A/B `PrivateRpmb`) |
| :--- | :--- | :--- | :--- |
| **1. Signing Latency (trees ready)** | **6T**: Mean **`47.6 ms`** / P50 **`30.3 ms`** / P95 `144.8 ms` / P99 `183.9 ms`<br>**4T**: Mean `63.5 ms` / P50 `41.6 ms` / P99 `202.3 ms`<br>**1T**: Mean `109.2 ms` *(TA-only: `1.84 ms`)* | **6T**: Mean `123.9 ms` / P50 `80.8 ms` / P95 `395.9 ms` / P99 `452.7 ms`<br>**4T**: Mean `171.0 ms`<br>**1T**: Mean `394.5 ms` *(TA-only: `1.89 ms`)* | Mixed BLS+XMSS+VRF TA batch: `574.0 ms` *(TCG)*; single mTLS `leanXMSS`: `593.8 ms` (Boot 1) / `1,602.6 ms` (Boot 2) |
| **2. First Signature After Reopen / Cold Reboot** | **`in_process_reopen_cached_fs`** *(not a full OS/TA cold boot)*: Mean **`66.7 ms`** / P50 `68.3 ms` / P99 `91.3 ms` *(5 runs; `open()` `4.24 ms`, authenticated `2,098,456 B` `.tzwt` load+SHA-256+Merkle verify `11.29 ms`)* | **`in_process_reopen_cached_fs`**: Mean `146.0 ms` / P50 `138.4 ms` / P99 `224.1 ms` *(open `1.32 ms`, authenticated `.tzwt` load+verify `12.20 ms`)* | **Genuine Cold QEMU Reboot + REE Wipe**: **`1,602.6 ms`** first advancing mTLS `leanXMSS` sig over TCG (`rpmb_delta=3`, loaded cached `2,098,456 B` `.tzwt`) |
| **3. Attestation Throughput (`<= 4.0 s`, ZERO `>4s` extrapolation)** | **ALL 10/64/128 slots warmed (`Attestation`)**:<br>**10/10 (`b=10`)**: **`60`** in `3.34 s` (`17.3/s`, `5` frm formula)<br>**64/64 (`b=64`)**: **`64`** in `2.84 s` (`24.8/s`, `23` frm)<br>**128/128 (`b=64`)**: **`64`** in `2.53 s` (`22.7/s`, `44` frm, `0` vault writes) | **ALL 10/64/128 slots warmed (`Attestation`)**:<br>**10/10 (`b=10`)**: **`20`** in `3.82 s` (`5.1/s`)<br>**64/64**: `b=64` `0` in 4s (`8.50 s`, `7.5/s`); `b=16` **`16`** in `2.28 s` (`6.3/s`)<br>**128/128**: `b=64` `0` in 4s (`9.10 s`, `7.0/s`); `b=16` **`16`** in `2.41 s` (`7.9/s`) | **`group48_bls_on_dual_swm_v4`**: 48 BLS duties (1 BlockV2 + 47 attestations) across 48 Dual `swm_v4` slots -> **`18` RPMB frames** (`3,569.1 ms` TCG, `0` vault writes).<br>**`group4_xmss_on_dual_swm_v4`**: **4 distinct Dual vals `leanXMSS` Group Commit** -> 4/4 upstream verified, **`18` RPMB frames**, **`343.0 ms` TA S-EL0 TCG** (`9.63 s` TCG grind) |
| **4. Keygen + Tree Build + True Concurrent Pre-Warm Jitter** | Total **`14.96 s`** (`GenerateKey` `6.5 ms`, Top `7.73 s`, Bottom `7.15 s`, `top_sig` `4.8 ms`, disk save `13.1 ms`; chunk mean `111.7 ms`).<br>**True concurrent** `GroupCommitScheduler`/`smc_gate` (`16/16` overlapped): Mean **`220.9 ms`** / P50 `193.4 ms` / P99 **`431.1 ms`** | Total `16.87 s` (`GenerateKey` `4.3 ms`, `top_sig` `5.7 ms`, chunk mean `129.8 ms`).<br>**True concurrent** `smc_gate` (`16/16` overlapped): Mean `342.8 ms` / P50 `281.3 ms` / P99 `1,035.5 ms` | Full mTLS `keygen + warm Top + Bottom + VRF` inside QEMU TCG: `171.56 s` (`top_max_chunk_ms=1,796.5 ms`, `bot0_max_chunk_ms=2,124.8 ms`) |

### Additional Verified Evidence Today
- **Spec Parity**: `100/100` random `(seed, leaf, msg)` upstream `lean_xmss` parity, `840/840` `consensus-specs v1.7.0-beta.6` `ssz_static` (Phase0..Gloas), `38/38` `EIP-3076 v5.3.0`, `81/81` `BLS12-381`, `2/2` official `ERC-2335` (`pbkdf2` + `scrypt` NFKD Unicode), `18/18` `remote-signing-api v1.4.0`.
- **Live QEMU OP-TEE A/B RPMB & Cold-Reboot Anti-Rollback**: Wiped `/var/lib/tee` & `/data/tee` and cold-rebooted QEMU -> HTTP `412` on `bls_double_vote`, `xmss_leaf_reuse`, `pq_ffg_surround_vote`, and `vrf_re_reveal`; verified A/B vault shrink+truncate persistence, `KEEP_ALIVE` burst guard, `CursorMismatch` 0-strike, `ShortBuffer` 0-burn, sticky 3-strike DPA lockout + `ResetDpaLockout`, `ENABLE_METRICS=0` `404`, and deterministic stripped AArch64 TA ELF (`621 KiB`, `635,128 B`, `sha256: 57ccb4c0c200e928ea5bdbbab2f49553c5885959c1a4d67bc58517de27403040`).

---

## 3. Target Off-the-Shelf Hardware Matrix & Mandatory RFP Disclosures

| Tier | Reference Hardware | Retail BOM | Open Trust Root | Projected V4 `leanXMSS` (Striped NEON) | Amendment 1 Target Match |
| :--- | :--- | ---: | :--- | :--- | :--- |
| **Tier 1: Entry CSM / Solo** | `STM32MP257F-DK` (2× A35 @ 1.5 GHz, 4 GB RAM, 8 GB eMMC 5.1, `512 KiB` RPMB) | `~$103` (`~$135` kit) | Mainline TF-A + OP-TEE, SAES HUK, BSEC OTP Secure Boot | `~150 ms` single-sig; `~25 sigs/4s slot` | **2.5×** SBC target (`10 sigs/slot`), ~500+ vals |
| **Tier 2: Pro CSM / On-Prem** | `i.MX 8M Plus` SBC (`DEBIX Model A` / `phyBOARD-Pollux`, 4× A53 @ 1.8 GHz, `4 MiB` RPMB) | `$146–$240` | Mainline TF-A + OP-TEE (`CAAM`), HABv4 Secure Boot | `~55 ms` single-sig; `~70 sigs/4s slot` | **7×** SBC target, ~1,000–2,000+ vals |
| **Tier 3: Institutional Rack** | Multi-core Arm64 Server / x86 Host + `$146` i.MX8MP Signer | `$146` add-on / Server | Identical TA + RPMB firmware | Measured `47.6 ms` mean (6T AVX2) / `64` sigs in `2.53 s` (`24.8/s` sustained) on 6-core x86_64 | Scales to **`100+ sigs/slot`** on 8–16 core servers |

*(Physical silicon measurements on fused `STM32MP257F-DK` and `i.MX 8M Plus` boards will replace all projected SBC figures in Milestone 1/2.)*

### Mandatory Disclosures (RFP #12209 Appendix & Amendment 1)
1. **Closed Vendor Firmware & Host Signing Tools (RFP Req #1)**:
   - **`STM32MP257F-DK`**: SoC Mask BootROM, Synopsys DDR training blob (`lpddr4_pmu_train.bin`, `stm32-ddr-phy-binary` in BL2), eMMC 5.1 controller FW, and free host `STM32_SigningTool` (no NDA; Wi-Fi/BT firmware excluded).
   - **`i.MX 8M Plus`**: SoC Mask BootROM, 4 Synopsys LPDDR4 training blobs (`lpddr4_pmu_train_{1d,2d}_{imem,dmem}.bin` in SPL pre-TrustZone), eMMC 5.1 controller FW, and host `IMX_CST_TOOL_NEW` (EULA; HDMI/DP/SDMA firmware excluded).
2. **Draft Post-Quantum HTTP Routes (`/api/v1/pq/*`)**: While BLS signing implements the finalized `ethereum/remote-signing-api v1.4.0` specification (`18/18` types), the Post-Quantum HTTP routes (`/api/v1/pq/publicKeys`, `/api/v1/pq/sign/{pubkey}`, `/api/v1/pq/vrf/{pubkey}`, `/api/v1/pq/pop`) are **draft endpoints** pending upstream Ethereum PQ `remote-signing-api` standardization. Milestone 2/3 tracks and conforms to the finalized upstream PQ specification as it lands across CL teams.
3. **Support Requested from Lido NOM / LEGO**:
   - Testnet validator stake on the target public Ethereum PQ testnet (and/or Hoodi dual-mode testbed) for the Milestone 2 continuous 30-day multi-client run;
   - Early feedback from 1–2 Lido Curated or CSM operators co-testing physical boards, `tz-admin-cli` M-of-N hybrid ceremonies (`.xmss-journal.json`), and pre-signed exits.
4. **18-Month Maintenance Commitment**: Full **18-month maintenance commitment** from the first production release — the first 9 months are covered by Milestone 3 below (quarterly signed releases tracking `EIP-8483` / `EIP-8530` / PQ Orbit spec updates via Layer-4 `fork/` adapters, OP-TEE / TF-A / `blst` / `rustls` CVE patching, lab CI, and Curated/CSM onboarding), and the project is eligible for yearly renewal if a Lido Curated operator runs it on mainnet by month 9.

---

## 4. Revised Milestone Schedule & Itemized Boulder Grant Budget (`$48,000 USD` Proposed)

| Milestone | Payout | Itemized Allocation & Verifiable Acceptance Gate |
| :--- | :---: | :--- |
| **M1: Physical Silicon Bring-Up & Fused RPMB** | 25% (`$12,000`) | Hardware lab BOM (`~$1,200`: 2× `STM32MP257F-DK`, 2× `i.MX 8M Plus` SBC, 1× `FRDM-IMX93`, USB-Ethernet/UART/shipping) + bring-up engineering (`$10,800`). Permanently fuse Secure Boot (BSEC / HABv4 CLOSED) **before** RPMB key programming (`CFG_RPMB_TESTKEY=n`, `CFG_RPMB_WRITE_KEY=n`, `RPMB_EMU=0`, offline `TA_SIGN_KEY`); publish reproducible images + physical power-cut & eMMC user-partition wipe rollback proofs. |
| **M2: Physical 4-Metric Benchmarks, 3 PQ CLs & 30-Day Public PQ Testnet** | 50% (`$24,000`) | Physical silicon 4-metric Amendment 1 benchmarks (`STM32MP257F-DK` & `i.MX 8M Plus`, replacing all projections), **3 PQ validator clients** integrated (public patches or upstream PQ `remote-signing-api`), Nimbus Verifying Web3Signer `BLOCK_V2` Merkle proofs + remaining CLI admin wrappers, 7-day Curated review, and a continuous **30-day live `leanXMSS` + VRF run** on a public Ethereum PQ testnet with `0` leaf reuse and `0` slashings. |
| **M3: 9-Month PQ Spec Tracking & Maintenance** *(18-month commitment)* | 25% (`$12,000`, 3× `$4,000`) | Quarterly signed releases tracking `EIP-8483` / `EIP-8530` / PQ Orbit updates via thin Layer-4 `fork/` adapters, OP-TEE / `blst` / `rustls` CVE patching, physical lab CI, and Lido Curated / CSM operator onboarding (full 18-month commitment from first release). |

**Payout Address (Ethereum Mainnet)**: `0x74a9e321BDC47a2FC4750161C06a77D5b8086a63`
