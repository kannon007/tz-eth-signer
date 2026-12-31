# LEGO Grant Proposal: `tz-eth-signer`, an Arm TrustZone / OP-TEE + eMMC RPMB Ethereum validator signer

> [!WARNING]
> **SUPERSEDED BY AMENDMENT 1 (Phase-0 BLS-Only Proposal)**: Following [Lido RFP #12209 Amendment 1](https://research.lido.fi/t/12209/21), BLS-only proposals are on hold until re-applied with `leanXMSS` + VRF post-quantum consensus support. This file preserves the submitted Phase-0 baseline (`v0.1.0-phase0`). For the clean-slate V4 architecture & re-application roadmap, see **[`docs/ARCHITECTURE_V4.md`](../ARCHITECTURE_V4.md)** and **[`docs/archive/AI_DEV_PLAN_V4.md`](AI_DEV_PLAN_V4.md)**.

- **Program**: Lido LEGO Boulder Grant ([RFP #12209](https://research.lido.fi/t/12209)) · **Forum Post**: [Topic #12304](https://research.lido.fi/t/lego-grant-proposal-tz-eth-signer-an-arm-trustzone-op-tee-emmc-rpmb-ethereum-validator-signer/12304)
- **Ask**: `$33,000 USD` in stablecoins (incl. `$1,200` lab BOM; `25% / 50% / 25%`)
- **30-Day Hoodi Target**: ~10 weeks after approval (Weeks 1–5 physical silicon bring-up + 7-day Curated review; Weeks 6–10 continuous 30-day Hoodi run)
- **License & Maintenance**: Dual `MIT OR Apache-2.0` (105 workspace + 65 TA crates, 100% permissive, zero `tee-signer` reuse); **18-month maintenance commitment** from first release (first 9 months covered by this grant, eligible for yearly renewal if a Curated operator runs it on mainnet by month 9)

## Summary

`tz-eth-signer` is an open-source Rust Ethereum validator remote signer for 64-bit Arm Cortex-A boards running OP-TEE and eMMC 5.1 RPMB storage. BLS12-381 keys, SSZ signing roots, EIP-3076 minimal slashing protection, and locked policies run inside a `#![no_std]` OP-TEE TA (S-EL0); Linux REE only terminates mTLS HTTP and passes canonical binary frames over SMC.

Other RFP #12209 proposals cover server x86 TEEs (`$2k–$10k+`, needing external consensus/vTPM against VM snapshots) or MCUs / hardware wallets (`$70–$150`, ~1–64 validators, 32-bit speed). Industrial 64-bit Arm boards (`$103–$240`) fill the open middle tier: eMMC 5.1 RPMB binds HMAC-SHA256 anti-rollback to a fused SoC HUK, and AArch64 `blst` signs in ~1–2 ms for 128–1,024+ validators (solo, Lido CSM, and on-prem Curated nodes). Phase-0 runs reproducibly on QEMU ARMv8 + OP-TEE 4.11.0; this grant funds physical silicon bring-up on two Arm boards, a 30-day multi-client Hoodi run with Lido NOM stake, and 9 months of maintenance.

![tz-eth-signer QEMU OP-TEE anti-rollback demo](https://raw.githubusercontent.com/kannon007/tz-eth-signer/main/docs/assets/demo.gif)

## Architecture

```text
Stock CL Validator Clients --[HTTPS + mTLS]-->
[Linux REE] tz-signer-http (rustls mTLS, Group Commit 1..=64) | tz-admin-cli --tee (/dev/tee0)
   | SMC (canonical binary only; no JSON in TEE)
===v==== TrustZone (TZASC + TF-A BL31) ====
[OP-TEE 4.11.0 S-EL0] CFG_RPMB_FS=y, CFG_REE_FS=n, CFG_TA_VERSION_DB_RPMB=y
  tz-signer-ta (#![no_std], single-instance):
    SHM copy-in -> decode (<=2 MiB) -> M-of-N Ed25519 -> streaming SSZ (18 types)
    -> locked policy -> EIP-3076 slashing + tombstones -> atomic RPMB -> blst sign
   | HMAC-SHA256 frames
[eMMC 5.1 RPMB] OTP key bound to fused SoC HUK + monotonic write_counter
```

State splits into three RPMB objects (`vault_v2` cold keys, `sdir_v2` pubkeys, `swm_v2` 25 B/validator watermarks) updated via single-sector in-place writes (`open + seek(0) + write()`), avoiding OP-TEE `DataFlag::OVERWRITE`'s delete-before-rename crash window. Threat model: [`docs/THREAT-MODEL.md`][tm].

## What Is Working Today (Phase-0)

| Area | Verified Phase-0 Result | Reference |
| :--- | :--- | :--- |
| Spec & unit suites | `38/38` EIP-3076, `81/81` BLS12-381, `840/840` `consensus-specs v1.7.0-beta.6` `ssz_static` (Phase0..Gloas), `2/2` ERC-2335 (`scrypt`+`pbkdf2`), `18/18` `remote-signing-api v1.4.0`; `74/74` host + `17/17` `no_std` tests | `cargo test --workspace --locked` |
| Anti-rollback (QEMU) | Wiped guest `/data/tee` + `/var/lib/tee`, cold-rebooted QEMU: `4/4` replayed block / surround-vote attempts rejected HTTP `412` | [`rollback_tamper.json`][rb] |
| 128-val Group Commit | `14.0` RPMB frames/commit (`42` optimal vs. `11,136` mono), `768/768` `blst`-verified sigs, `0` secret bytes rewritten; `~0.25–0.50 s/slot` projected on physical A35/A53 | [`bench_comparison_128.json`][bc] |
| Live 3-CL Electra devnet | Stock Lighthouse `v8.3.3` (direct PKCS#12 mTLS), Prysm `v7.4.0` + Nimbus `v26.12.0` (loopback mTLS proxies) on `geth v1.17.11` + `prysm v7.4.0` (12 keys): `15/18` blocks, `6` attestations (`2/2/2`), `512/512` sync, `0` slashed, `PrivateRpmb: 154 -> 229` | [`3cl_live_proof.json`][cl] |
| Operator & builds | Native `rustls` mTLS (non-loopback refuses plaintext), `/metrics`, M-of-N Ed25519 (`1..=7`), `SignPreSignedExit` (EIP-7044 Capella-pinned), `tz-admin-cli` (`/dev/tee0` + mTLS + ERC-2335 + `inspect-bundle`), offline deterministic AArch64 Docker builds (`SOURCE_DATE_EPOCH=1700000000`) | [`docs/OPERATOR_GUIDE.md`][og] |

Devnet notes: Mainnet preset puts 512 sync-committee seats on 12 validators (>500 BLS ops/slot on 2-vCPU QEMU TCG), causing 3 missed blocks in 18 slots with 100% sync participation and 0 slashings (6 attestations match `18/32` epoch schedule). Prysm VC and Nimbus VC lack upstream client-cert mTLS flags, so the devnet uses loopback mTLS proxies (like production Envoy/nginx sidecars).

## Hardware Targets and Closed Firmware (RFP Req #1)

Datasheet review ruled out `STM32MP135F-DK` and `STM32MP157C-DK2` (microSD-only, 0 B RPMB, 32-bit) and $630–$840 NXP EVKs. `NXP FRDM-IMX93` (~$110, 4 MiB RPMB) is secondary only because EdgeLock Enclave adds closed runtime firmware (`mx93a1-ahab-container.img`). Milestone 2 targets two primary 64-bit boards:

| Board | SoC / RAM | eMMC RPMB & Ceiling | HUK & Secure Boot | BOM | Target |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `STM32MP257F-DK` (MB1605) | Dual A35 @ 1.5 GHz, 4 GB | 8 GB eMMC 5.1, `512 KiB` RPMB (`<=1,024` keys / `<=2,048` records under CoW) | Mainline OP-TEE, SAES DHUK, BSEC OTP PKH, free `STM32_SigningTool` (no NDA) | ~$103 (~$135 kit) | Solo & CSM (Wi-Fi/BT disabled) |
| `PHYTEC phyBOARD-Pollux` (`i.MX 8M Plus`) / `Toradex Verdin iMX8MP` | Quad A53 @ 1.8 GHz, 2–6 GB | 8–32 GB eMMC 5.1, `4 MiB` RPMB (`1,024` keys / `4,096` records, >6x headroom) | Mainline OP-TEE (`CFG_NXP_CAAM=y`), HABv4 OCOTP SRK, `IMX_CST_TOOL_NEW` (EULA). Fuse HABv4 CLOSED before OTP RPMB. | ~$150–$240 / ~$300–$450 | Institutional & Curated |

Closed vendor firmware and host tools:
- **`STM32MP257F-DK`**: Mask BootROM, Synopsys DDR blob `lpddr4_pmu_train.bin` (`stm32-ddr-phy-binary`, BL2), eMMC 5.1 controller FW, host `STM32_SigningTool` (Wi-Fi/BT FW excluded).
- **`i.MX 8M Plus`**: Mask BootROM, 4 Synopsys LPDDR4 blobs (`lpddr4_pmu_train_{1d,2d}_{imem,dmem}.bin`, SPL pre-TrustZone), eMMC 5.1 controller FW, host `IMX_CST_TOOL_NEW` (HDMI/DP/SDMA FW excluded).

## Appendix Exceptions and Scope Boundaries

Explicit exceptions and honest boundaries against the RFP #12209 Appendix:
- **Physical silicon vs. Phase-0 emulator (re: Post #16)**: Phase-0 currently runs on QEMU ARMv8 + OP-TEE 4.11.0 with dev flags (`CFG_RPMB_TESTKEY=y`, `CFG_RPMB_WRITE_KEY=y`) on a host-backed virtual RPMB file, not yet on fused physical boards. Milestone 2 locks down fused SoC HUK, `CFG_RPMB_TESTKEY=n`, `CFG_RPMB_WRITE_KEY=n`, `RPMB_EMU=0`, and an offline RSA-4096 `TA_SIGN_KEY`. We are open to gating initial payout on a physical `STM32MP257F-DK` signing demo if LEGO prefers, and we welcome 1–2 Lido CSM or Curated operators to co-test physical boards on Hoodi during M2.
- **Local `BLOCK_V2` `fee_recipient`**: `remote-signing-api v1.4.0` sends only a 112-byte `BeaconBlockHeader` for Bellatrix–Gloas `BLOCK_V2`, so the TA cannot inspect `fee_recipient` inside local non-builder `body_root`. Locked `fee_recipient` / `max_gas_limit` enforce MEV-Boost `VALIDATOR_REGISTRATION` and Gloas ePBS today; M2 adds S-EL0 Nimbus `Verifying Web3Signer` (`proofs`) verification into `body_root`.
- **Safety vs. liveness under host `root`**: Key isolation and anti-slashing hold under Linux `root` compromise. Liveness does not: host `root` controls power/network and can advance watermarks into `412` rejections (inactivity leak, never slashing). Native mTLS blocks LAN peers.
- **Dead-board DR & physical attacks**: TA-generated keys (`GenerateKey`) cannot be cloned; operators avoid lockup via pre-signed EIP-7044 exits (`SignPreSignedExit`, Validator Ejector compatible) or EIP-7002. Operators using `ImportEncryptedKey` + cold backup must follow the single-active-instance / eMMC destruction rules in [`docs/THREAT-MODEL.md`][tm]. Invasive decapping and voltage glitching are out of scope. No third-party audit has been performed yet; external audit collaboration in M2 is welcome.

## Milestones and Budget (`$33,000`)

| Milestone | Payout | Timeline | Deliverables |
| :--- | :---: | :---: | :--- |
| **M1: Approval & Lab** | 25% (`$8,250`, incl. `$1,200` BOM) | On Approval | Public `v0.1.0-phase0` tag; procure 2x `STM32MP257F-DK` (~$280), 2x `phyBOARD-Pollux` (~$600), 1x `FRDM-IMX93` (~$120 cross-check), USB-Ethernet adapters & shipping (~$200) so one unit per primary board can be permanently fused CLOSED + RPMB-locked. |
| **M2: Physical Silicon & Hoodi** | 50% (`$16,500`) | Weeks 1–10 | 1. Reproducible hardened images for `STM32MP257F-DK` and `phyBOARD-Pollux` (fused Secure Boot, `CFG_RPMB_TESTKEY=n`, `CFG_RPMB_WRITE_KEY=n`, `RPMB_EMU=0`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y`, offline `TA_SIGN_KEY`, pinned DDR blob SHA-256s).<br>2. Power-cut tests, eMMC user-partition rollback rejection, 128–1,024-val Cortex-A benchmarks, S-EL0 Nimbus `Verifying Web3Signer` (`proofs`).<br>3. 7-day Curated review + 30-day Hoodi run across >= 3 stock CLs over mTLS with Lido NOM stake, 0 slashings, public duty logs, and runbooks. |
| **M3: Maintenance & Hard Forks** | 25% (`$8,250`, 3x `$2,750`) | Months 1–9 post-M2 *(18-mo commitment)* | Quarterly signed releases for Fulu / Gloas / Heze forks, OP-TEE / TF-A / `blst` / `rustls` CVE patches, lab CI, and CSM/Curated onboarding. Full **18-month maintenance commitment** from first release (first 9 months covered by grant; eligible for yearly renewal if a Curated operator runs it on mainnet by month 9). |

**Support requested from Lido NOM / LEGO**: (1) Hoodi testnet stake for M2 (128+ validators across Lighthouse, Prysm, and Nimbus/Teku/Lodestar); (2) Curated/CSM feedback on `tz-admin-cli` M-of-N ceremonies and Validator Ejector exits.

## Applicant

- **Applicant**: `kannon007` ([`https://github.com/kannon007`](https://github.com/kannon007))
- **Background**: Independent Web3 systems engineer; author of [`lido-csm-mcp`](https://github.com/kannon007/lido-csm-mcp) (`v0.3.1` on PyPI, zero-custody MCP & CLI for Lido `0x01`/`0x02` CSM v3 operators).
- **Repository**: [`https://github.com/kannon007/tz-eth-signer`](https://github.com/kannon007/tz-eth-signer) (`v0.1.0-phase0`)
- **Payout Address**: `0x74a9e321BDC47a2FC4750161C06a77D5b8086a63` (Ethereum Mainnet)
- **Repo Docs**: [`README.md`][rm] · [`docs/THREAT-MODEL.md`][tm] · [`docs/OPERATOR_GUIDE.md`][og] · [`optee/README.md`][op] · [`devnet/README.md`][dn]

[rm]: https://github.com/kannon007/tz-eth-signer/blob/main/README.md
[tm]: https://github.com/kannon007/tz-eth-signer/blob/main/docs/THREAT-MODEL.md
[og]: https://github.com/kannon007/tz-eth-signer/blob/main/docs/OPERATOR_GUIDE.md
[op]: https://github.com/kannon007/tz-eth-signer/blob/main/optee/README.md
[dn]: https://github.com/kannon007/tz-eth-signer/blob/main/devnet/README.md
[rb]: https://github.com/kannon007/tz-eth-signer/blob/main/tests/qemu-results/rollback_tamper.json
[bc]: https://github.com/kannon007/tz-eth-signer/blob/main/tests/qemu-results/bench_comparison_128.json
[cl]: https://github.com/kannon007/tz-eth-signer/blob/main/tests/3cl-results/3cl_live_proof.json
