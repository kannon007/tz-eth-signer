# LEGO Grant Re-Application Addendum: `tz-eth-signer` V4.1 (RFP #12209 Amendment 1 — Post-Quantum `leanXMSS` + VRF)

- **Forum Thread**: [Topic #12304](https://research.lido.fi/t/lego-grant-proposal-tz-eth-signer-an-arm-trustzone-op-tee-emmc-rpmb-ethereum-validator-signer/12304) · **RFP**: [LEGO RFP #12209 + Amendment 1](https://research.lido.fi/t/12209/21)
- **Repository / Release**: [`https://github.com/kannon007/tz-eth-signer`](https://github.com/kannon007/tz-eth-signer) (`main` / `v0.2.0-pq`; original BLS Phase-0 preserved at `v0.1.0-phase0`)
- **License**: Dual `MIT OR Apache-2.0` (`239` external / `244` total workspace crates + `76` TA crates, 100% permissive)
- **Revised Ask**: **`$44,000 USD`** *(+$11,000 over our original `$33,000` BLS proposal; includes `$1,200` lab hardware BOM; `$6,000` below the `$50k` Boulder cap)*

**TL;DR:**
- We rebuilt `tz-eth-signer` from a clean slate into a **dual-mode (`BLS12-381` + `leanXMSS` + Merkle-RANDAO `VRF`)** Arm TrustZone / OP-TEE + eMMC RPMB signer (`51/51` zero-mock tests, `100/100` byte-identical upstream `leanEthereum/leanVM` parity).
- **Live QEMU ARMv8 OP-TEE 4.11.0 (`CFG_REE_FS=n`)** proves zero leaf reuse across cold reboots and full `/var/lib/tee` + `/data/tee` wipes (HTTP `412` on BLS double-vote, `leanXMSS` leaf reuse, PQ FFG surround-vote, and VRF replay), with crash-atomic **A/B ping-pong RPMB** (`18` frames/commit for 48 Dual slots).
- **Idle-CPU 4-metric benchmarks (6-core AVX2)**: `47.6 ms` mean signing (`1.84 ms` TA-only), `66.7 ms` reopen + verified tree load, `64/64` warmed attestations committed in `2.53–2.84 s`, and `220.9 ms` mean live signing under true concurrent pre-warming.

![tz-eth-signer V4.1 QEMU ARMv8 OP-TEE leanXMSS + A/B RPMB anti-rollback demo](https://raw.githubusercontent.com/kannon007/tz-eth-signer/main/docs/assets/demo_v4.gif)

---

## 1. What Changed for Amendment 1 (V4.1 Design)

Arm Cortex-A + TrustZone + eMMC RPMB (`$103–$240` off-the-shelf boards) hits the exact sweet spot for `leanXMSS`: GB-scale Linux RAM/storage for Merkle trees and SIMD grinding, paired with hardware-isolated Secure World seeds and monotonic RPMB anti-rollback. Full spec: [`docs/ARCHITECTURE_V4.md`](../ARCHITECTURE_V4.md).

1. **Zero Leaf Reuse Under Compromised `root` (Crash-Atomic A/B `PrivateRpmb`)**:
   - The `#![no_std]` OP-TEE TA (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y`, `KEEP_ALIVE`) commits `84 B/validator` across 4 consensus-agnostic disjoint `u32` `LeafRegion`s + shared FFG surround-vote & dual `BlockProposal` guards + a 64-slot VRF window via **A/B ping-pong** RPMB envelopes (monotonic generation + SHA-256) **before** releasing any signature.
   - Host wall-clock time is never trusted: unified BLS + PQ/VRF `EpochLease [min, max]` bounds and hardware `CNTPCT_EL0` burst limits block clock tampering, future-leaf/VRF draining, and session-reopen resets.
2. **Fast Signing & Instant Cold Restarts Without TZDRAM OOM (Split-Trust Witness)**:
   - Secure World holds only `32 B` seeds (zero heap allocation during `leanXMSS` signing, `~1.8 ms` TA CPU/sign), scaling to `1,000+` validators inside standard `47 MiB` TZDRAM.
   - Untrusted Linux (`axum` + `tokio-rustls` + `rayon`) persists height-16 Merkle trees as SHA-256 + local-Merkle-verified flat files (`.tzwt` / `.tzvr`) with automatic corruption self-healing, grinds layer-0 randomizers via EF's `keccak256` SIMD kernels, and batches up to `64` items into one RPMB Group Commit.
   - Layer-1 `top_sig` issuance verifies 64 chunk MACs and runs deterministic in-TA `least_trial` with **no host `c_offset`** — making layer-1 WOTS reuse impossible even after disk wipe. Invalid witnesses trip a reboot-persistent **3-strike DPA lockout** without burning leaves.
3. **Quantum-Safe Key Lifecycle & Governance**:
   - Default In-TA `TEE_GenerateRandom` keygen (seeds never cross the host); encrypted import/backup mixes a local `/dev/tee0` 256-bit `pq_psk` into `HKDF(X25519 || pq_psk)` against Harvest-Now-Decrypt-Later; M-of-N Hybrid `Ed25519 + leanXMSS` admin quorums use decoupled monotonic admin leaves + OS-locked CLI `.xmss-journal.json` (zero admin leaf reuse on retries); immutable `(gvr, chain_id, NetworkClass)` keeps testnet keys off mainnet; `EIP-8483` PoP consumes General leaf `0` so tracking starts at PoP.
4. **Dual-Mode BLS + `leanXMSS` Parameter & Fork Agility**:
   - Retains all `18/18` `remote-signing-api v1.4.0` BLS types (Phase0..Gloas) alongside a pluggable Layer-4 adapter for **PQ Gasper (`EIP-8530`)** or **PQ Orbit (`PR #12904`)**.
   - Today's build verifies bit-for-bit against `leanEthereum/leanVM rev 28368657` (`v0.11.1`, 2-layer h16×2, `2,404 B` sig). Because vault slots and wire envelopes are versioned by `scheme_id: u16` with `<= 8 KiB` bounded buffers, tracking newer `leanVM` parameter revisions (such as single-tree/sparse-range `1,556 B` in `rev 2af6d8f` / `py-lean-pq 0.22`) requires only a new parameter module without changing A/B RPMB or the Split-Trust Witness design.

---

## 2. Official 4-Metric Amendment 1 Benchmarks (Real Runs, Idle CPU, Upstream-Verified)

Raw reproducible JSON artifacts: [`amendment1_benchmarks.json`](../../tests/v4-results/amendment1_benchmarks.json) (Schema v2), [`v4_qemu_verify.json`](../../tests/v4-results/v4_qemu_verify.json), [`v4_mtls_qemu_report.json`](../../tests/v4-results/v4_mtls_qemu_report.json).

> **QEMU Dev-Flag Disclosure**: Live QEMU ARMv8 OP-TEE 4.11.0 runs below use `CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y` on a persistent virtual RPMB volume with emulator-only flags `CFG_RPMB_TESTKEY=y` and `CFG_RPMB_WRITE_KEY=y`. Milestone 1 physical silicon disables both (`n`, `RPMB_EMU=0`), uses an offline `TA_SIGN_KEY`, and fuses Secure Boot (BSEC / HABv4 CLOSED) **before** programming the eMMC RPMB OTP key.

| Amendment 1 Metric | Host Native AVX2 (`x86_64`, 6 cores, idle, `in_process_file_backed`) | Host Baseline Scalar (`x86_64`, 6 cores, idle, `in_process_file_backed`) | Live QEMU ARMv8 OP-TEE 4.11.0 (TCG, 2 vCPUs, A/B `PrivateRpmb`) |
| :--- | :--- | :--- | :--- |
| **1. Signing Latency (trees ready)** | **6T**: Mean **`47.6 ms`** / P50 **`30.3 ms`** / P95 `144.8 ms` / P99 `183.9 ms`<br>**4T**: `63.5 ms` / **1T**: `109.2 ms` *(TA-only: `1.84 ms`)* | **6T**: Mean `123.9 ms` / P50 `80.8 ms` / P99 `452.7 ms`<br>**4T**: `171.0 ms` / **1T**: `394.5 ms` *(TA-only: `1.89 ms`)* | Mixed BLS+XMSS+VRF TA batch: `574.0 ms` *(TCG)*; single mTLS `leanXMSS`: `593.8 ms` (Boot 1) / `1,602.6 ms` (Boot 2) |
| **2. First Signature After Reopen / Cold Reboot** | **`in_process_reopen_cached_fs`** *(in-process reopen, not full OS boot)*: Mean **`66.7 ms`** / P99 `91.3 ms` *(open `4.24 ms`, auth `.tzwt` load+verify `11.29 ms`)* | **`in_process_reopen_cached_fs`**: Mean `146.0 ms` / P99 `224.1 ms` *(open `1.32 ms`, auth `.tzwt` load+verify `12.20 ms`)* | **Genuine Cold QEMU Reboot + REE Wipe**: **`1,602.6 ms`** first advancing mTLS `leanXMSS` sig over TCG (`rpmb_delta=3`, cached `.tzwt`) |
| **3. Attestation Throughput (`<= 4.0 s`, ZERO `>4s` extrapolation)** | **ALL 10/64/128 slots warmed**:<br>**10/10 (`b=10`)**: **`60`** in `3.34 s` (`17.3/s`, `5` frm formula)<br>**64/64 (`b=64`)**: **`64`** in `2.84 s` (`24.8/s`, `23` frm)<br>**128/128 (`b=64`)**: **`64`** in `2.53 s` (`22.7/s`, `44` frm, `0` vault writes) | **ALL 10/64/128 slots warmed**:<br>**10/10 (`b=10`)**: **`20`** in `3.82 s` (`5.1/s`)<br>**64/64**: `b=16` **`16`** in `2.28 s` (`b=64`: `8.50 s`)<br>**128/128**: `b=16` **`16`** in `2.41 s` (`b=64`: `9.10 s`) | **`group48_bls_on_dual_swm_v4`**: 48 BLS duties across 48 Dual `swm_v4` slots -> **`18` RPMB frames** (`3,569.1 ms` TCG, `0` vault writes).<br>**`group4_xmss_on_dual_swm_v4`**: **4 Dual vals `leanXMSS` Group Commit** -> 4/4 upstream verified, **`18` RPMB frames**, **`343.0 ms` TA TCG** |
| **4. Keygen + Tree Build + True Concurrent Pre-Warm Jitter** | Total **`14.96 s`** (`GenerateKey` `6.5 ms`, `top_sig` `4.8 ms`, chunk mean `111.7 ms`).<br>**True concurrent** `smc_gate` (`16/16` overlapped): Mean **`220.9 ms`** / P50 `193.4 ms` / P99 **`431.1 ms`** | Total `16.87 s` (`top_sig` `5.7 ms`, chunk mean `129.8 ms`).<br>**True concurrent** `smc_gate` (`16/16` overlapped): Mean `342.8 ms` / P99 `1,035.5 ms` | Full mTLS `keygen + warm Top + Bottom + VRF` inside QEMU TCG: `171.56 s` |

**Verified Spec & Deterministic Build Evidence**: `100/100` upstream `lean_xmss` parity, `840/840` `consensus-specs v1.7.0-beta.6` `ssz_static`, `38/38` `EIP-3076 v5.3.0`, `81/81` `BLS12-381`, `2/2` official `ERC-2335` (`pbkdf2` + `scrypt` NFKD), `18/18` `remote-signing-api v1.4.0`; deterministic stripped AArch64 TA ELF (`621 KiB` `.ta`, `635,128 B` ELF, `sha256: 57ccb4c0c200e928ea5bdbbab2f49553c5885959c1a4d67bc58517de27403040`).

---

## 3. Target Off-the-Shelf Hardware Matrix & Mandatory Disclosures

| Tier | Reference Hardware | Retail BOM | Open Trust Root | Projected V4 `leanXMSS` (Striped NEON) | Amendment 1 Fit |
| :--- | :--- | ---: | :--- | :--- | :--- |
| **Tier 1: Entry CSM / Solo** | `STM32MP257F-DK` (2× A35 @ 1.5 GHz, 4 GB RAM, 8 GB eMMC 5.1, `512 KiB` RPMB) | `~$103` (`~$135` kit) | Mainline TF-A + OP-TEE, SAES HUK, BSEC Secure Boot | `~150 ms` single-sig; `~25 sigs/4s slot` | **2.5×** SBC target (`10 sigs/slot`), ~500+ vals |
| **Tier 2: Pro CSM / On-Prem** | `i.MX 8M Plus` SBC (`DEBIX Model A` / `phyBOARD-Pollux`, 4× A53 @ 1.8 GHz, `4 MiB` RPMB) | `$146–$240` | Mainline TF-A + OP-TEE (`CAAM`), HABv4 Secure Boot | `~55 ms` single-sig; `~70 sigs/4s slot` | **7×** SBC target, ~1,000–2,000+ vals |
| **Tier 3: Institutional Rack** | Multi-core Arm64 / x86 Host + `$146` i.MX8MP Signer | `$146` add-on / Server | Identical TA + RPMB firmware | Measured `47.6 ms` mean (6T AVX2) / `64` sigs in `2.53 s` (`24.8/s`) on 6 cores | Scales to **`100+ sigs/slot`** on 8–16 cores |

*(Physical silicon measurements on fused `STM32MP257F-DK` and `i.MX 8M Plus` boards replace all projected SBC figures in M1/M2.)*

**Mandatory RFP Disclosures**:
1. **Closed Vendor Firmware & Host Tools (RFP Req #1)**: `STM32MP257F-DK` uses SoC Mask BootROM, Synopsys DDR blob `lpddr4_pmu_train.bin` (`stm32-ddr-phy-binary`, BL2), eMMC 5.1 controller FW, and free host `STM32_SigningTool` (no NDA; Wi-Fi/BT excluded). `i.MX 8M Plus` uses SoC Mask BootROM, 4 Synopsys LPDDR4 blobs (`lpddr4_pmu_train_{1d,2d}_{imem,dmem}.bin`, SPL pre-TrustZone), eMMC 5.1 controller FW, and host `IMX_CST_TOOL_NEW` (EULA; HDMI/DP/SDMA excluded).
2. **Draft PQ HTTP Routes**: BLS implements finalized `remote-signing-api v1.4.0` (`18/18` types); `/api/v1/pq/*` routes are draft endpoints pending upstream Ethereum PQ `remote-signing-api` standardization and will align with the finalized spec in M2/M3.
3. **Support Requested from Lido NOM / LEGO**: Testnet stake on the target public Ethereum PQ testnet for the 30-day multi-client M2 run, plus 1–2 Curated/CSM operators to co-test physical boards, hybrid M-of-N ceremonies, and pre-signed exits.
4. **18-Month Maintenance Commitment**: Full 18-month maintenance from first production release (first 9 months funded by M3; eligible for yearly renewal if a Lido Curated operator runs it on mainnet by month 9).

---

## 4. Revised Milestone Schedule & Itemized Budget (`$44,000 USD`)

| Milestone | Payout | Timeline | Itemized Scope & Verifiable Acceptance Gate |
| :--- | :---: | :---: | :--- |
| **M1: Approval, Lab BOM & Fused Silicon Bring-Up** | 25% (`$11,000`) | Weeks 1–4 | Hardware lab BOM (`~$1,200`: 2× `STM32MP257F-DK`, 2× `i.MX 8M Plus` SBC, 1× `FRDM-IMX93`, adapters/shipping) + bring-up engineering (`$9,800`). Permanently fuse Secure Boot (BSEC / HABv4 CLOSED) **before** RPMB key programming (`CFG_RPMB_TESTKEY=n`, `CFG_RPMB_WRITE_KEY=n`, `RPMB_EMU=0`, offline `TA_SIGN_KEY`); publish reproducible images + physical power-cut & eMMC user-partition wipe rollback proofs. |
| **M2: Physical 4-Metric Benchmarks, 3 PQ CLs & 30-Day Public PQ Testnet** | 50% (`$22,000`) | Weeks 5–12 *(tracks public PQ testnet availability)* | Physical silicon 4-metric Amendment 1 benchmarks (`STM32MP257F-DK` & `i.MX 8M Plus`), align `scheme_id` with finalized `leanVM` consensus parameters, integrate **3 PQ validator clients** (public patches or upstream PQ `remote-signing-api`), Nimbus Verifying Web3Signer `BLOCK_V2` Merkle proofs + remaining CLI admin wrappers, 7-day Curated review, and a continuous **30-day live `leanXMSS` + VRF run** on a public Ethereum PQ testnet with `0` leaf reuse and `0` slashings. |
| **M3: 9-Month PQ Spec Tracking & Maintenance** *(18-mo commitment)* | 25% (`$11,000`, 3× `$3,667`) | Months 1–9 post-M2 | Quarterly signed releases tracking `EIP-8483` / `EIP-8530` / PQ Orbit updates via thin Layer-4 `fork/` adapters, OP-TEE / `blst` / `rustls` CVE patching, physical lab CI, and Curated/CSM operator onboarding. |

**Payout Address (Ethereum Mainnet)**: `0x74a9e321BDC47a2FC4750161C06a77D5b8086a63`
