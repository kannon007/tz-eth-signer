# `tz-eth-signer` (`v0.6.0`)

Hardware-isolated Ethereum validator remote signer built for **Arm TrustZone + OP-TEE OS + eMMC RPMB** (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`), providing a production **BLS12-381 Web3Signer v1.4.0** engine by default and an opt-in **V5 Clean-Slate Post-Quantum** engine (`leanXMSS` v0.25/`bindings-v0.26.0` + `leanVRF` + native `#13059` EIP-8559 hardware-bound handover).

## Architecture (Two Clean Engines, Zero Legacy V4 PQ)

1. **Production BLS V4.1 (Default, `TA_FEATURES=""`)**:
   - `#![no_std]` OP-TEE TA (`tz-signer-ta` + `tz-signer-core`, `blst 0.3.17`), 6-object crash-atomic A/B RPMB (`SWM_V4_RECORD_SIZE = 84 B`, `TZV4` on-disk layout compatible), EIP-3076 slashing protection, `EpochLease` + hardware `CNTPCT_EL0` burst guard, M-of-N Ed25519 governance, ERC-2335 keystore import (`HKDF(X25519 || pq_psk)`), and dual-tier mTLS `tz-signer-http` (`--bind` vs `--admin-bind`, all 18 Phase0..Gloas Web3Signer v1.4.0 duties).
   - **G1 strict isolation**: default builds have **0 dependency reachability** to `tz-v5`, `lean_xmss_v25`, or `keccak256_v25`, **0 Git dependencies**, and `tz_v5::production_pq_enabled()` stays `false` (G6).
2. **V5 Clean-Slate PQ (`--features experimental-suites,v25-dev-unlocked`, Verification Only)**:
   - 48-slot multi-object RPMB (`BootSeal`, `Vault_v5`, `SDir_v5`, `SwmTableV5` `4,105 B`, `Cold_v5`, `FreezeBundleRecordV5` `TZF2`, `ManifestV5`, single crash-atomic `AnchorV5` = `19` RPMB frames/commit), bidirectional F4 mutual exclusion vs V4 disks, `TZ-SIGNER-ADMIN-V6` hardware-bound hybrid PQ governance, `ERC-8517` SLIP-0010 derivation, 12/29 `EIP-8483` dual domains + `leanVRF` + Lido `LIP-46`, Izar 6 consensus duties (`compute_signing_root || [0;8]`), unified single/multi-slot `#13059` EIP-8559 target-board-bound freeze + `0`-write F3 re-export, and `544 B` `.tzw5` / `1,004 B` `.tzvr5` offline witness pipeline.
   - Live AArch64 OP-TEE `4.11.0` S-EL0 footprint (`12 MiB` heap / `256 KiB` stack): **`13,144 B`** resident heap, **`118,188 B`** peak heap, **`50,544 B`** peak stack, **`19`** RPMB frames/hot commit.

## Honest Capability & Verification Boundaries

| Capability | Verified Today (`QEMU ARMv8 OP-TEE 4.11.0`, `RPMB_EMU=1`) | Physical Silicon Target (`STM32MP257F-DK` / `i.MX 8M Plus`, `RPMB_EMU=0`) |
|---|---|---|
| **Production BLS V4.1 (`TA_FEATURES=""`)** | Host tests + CI + deterministic AArch64 `:ro` dual build + live QEMU BLS signing & F4 exclusion | Milestone 1: fused Secure Boot, SoC HUK, `CFG_RPMB_TESTKEY=n`, offline `TA_SIGN_KEY` |
| **V5 PQ (`leanXMSS` + `leanVRF` + `#13059`)** | Full host suite (`298/298`) + **8/8** TLA+/TLC formal checks + 4 interop verifiers + live QEMU Phases `1a..3g` | Milestone 1 hardware bring-up + G6 network parameter freeze (`production_pq_enabled()` stays `false`) |
| **`b = 32` (`2^32`) Streaming Ceremony** | Live QEMU subchunks `0..=4` + cold reboot resume + premature promote refusal; tail-4095/promote/22-node `upper_path`/`u32::MAX` verified zero-mock on identical `SignerEngine`/HTTP/CLI | Full on-board endurance & multi-week ceremony run on physical eMMC RPMB |
| **Hardware Key & TA Signing Policy** | Reference builds dev-signed with `default_ta.pem` (**never deploy**); `REQUIRE_PROD_TA_SIGN_KEY=1` enforced (`exit 2`) | Mandatory offline/HSM `TA_SIGN_KEY` + hardware-fused RPMB OTP key |
| **Layer B CL Container (`ChainSafe/lodestar` `orb-devnet-2`)** | **Upstream-blocked for live direct connect**: upstream `ChainSafe/lodestar` `orb-devnet-2` has not yet merged the `40 B` `leanXMSS` / `PQ_VRF_PROOF` remote-signer adapter patch. Core Layer A interop is verified across 3 independent upstream references by `scripts/verify_izar_cl_interop.py`. | Live container integration unlocks once upstream merges 40 B `leanXMSS` + `PQ_VRF_PROOF` remote-signer support |
| **`IntraBootBurstGuard` Volatility** | State resides solely in Secure World RAM; cold reboot / power loss clears the token bucket and re-anchors to RPMB-persisted `persisted_hi.max(lease_min_slot)` (allowing up to `spe` slots of catch-up per boot; no cross-reboot rate persistence). Anti-slashing floor remains enforced by RPMB watermarks and `EpochLease`. | Identical RAM-only burst-guard semantics on silicon; anti-slashing safety stays anchored in hardware eMMC RPMB |

## Workspace Layout

| Crate / Directory | Role | Trust World |
|---|---|---|
| `crates/tz-signer-ta` | OP-TEE S-EL0 `#![no_std]` TA (`TA_FLAG_SINGLE_INSTANCE \| KEEP_ALIVE`, `PrivateRpmb`) | Secure World |
| `crates/tz-signer-core` | `#![no_std]` BLS V4.1 + feature-gated V5 Clean-Slate engine, SSZ, EIP-3076, ERC-8517, EIP-8483/8559 | Secure World |
| `crates/tz-signer-wire` | `#![no_std]` panic-free bounded `postcard` SMC protocol (`0x0001..=0x0017`) | Shared Wire |
| `crates/tz-v5`, `lean_xmss_v25`, `keccak256_v25` | Standalone `#![no_std]` V5 policy/journal + pinned `bindings-v0.26.0` `leanXMSS` (opt-in only) | Secure World |
| `crates/tz-signer-http`, `crates/tz-admin-cli` | Dual-tier mTLS Web3Signer daemon (`--bind` / `--admin-bind`), `.tzw5`/`.tzvr5` cache, hybrid PQ admin CLI | Normal World |
| `formal/`, `optee/` | TLA+/TLC formal safety models (`8/8`) and QEMU ARMv8 OP-TEE `4.11.0` build & live acceptance harness | Verification |

## 5-Minute Quickstart

Requires **Rust `1.96.0`** (`rust-version = "1.96"`, **0 Git dependencies**).

```bash
# 1. Check G1 isolation, zero-secret/path waivers, markdown links & anti-resurrection rules
python3 ./scripts/audit.py --audit --toolchain 1.96.0

# 2. Run full host test matrix across default, experimental-suites & v25-dev-unlocked (-D warnings)
python3 ./scripts/audit.py --gate --toolchain 1.96.0

# 3. Run TLA+/TLC formal verification (2 positive models + 6 planted-fault negative controls)
bash ./formal/check.sh

# 4. Run isolated live QEMU ARMv8 OP-TEE 4.11.0 acceptance (Phases 1a..3g + bidirectional F4, Docker required)
CONTAINER_NAME=arm-tz-accept WORK_ROOT=/tmp/tz-accept \
  bash ./optee/scripts/verify_v5_p0_qemu.sh \
  --isolated-rpmb /tmp/tz-accept/rpmb/rpmb_state.bin --allow-reset-isolated
```

## One-Line Interop Verifiers (EIP-8483 / LIP-46 / EIP-8559 / Izar CL / Lodestar)

```bash
# 1. EIP-8483 12/29 predeploy calldata + Lido LIP-46 (31/31 vectors) + pinned leafcheck 0.6.0
python3 ./scripts/verify_eip8483_lip46_leafcheck.py

# 2. Native ethereum/EIPs#13059 EIP-8559 Draft v6 + optee-rpmb-v5 attestation & negative matrix
python3 ./scripts/verify_eip8559_ext.py

# 3. Izar 6 consensus duties + Web3Signer/Lodestar remote signing API + leanVRF interop
python3 ./scripts/verify_izar_cl_interop.py

# 4. Lodestar / Orb pq-devnet-2 integration harness dry-run
bash ./optee/scripts/lodestar_orb_devnet2_harness.sh --dry-run
```

## Reproducible AArch64 Reference Build (`v0.6.0`, `TA_FEATURES=""`, Dev-Signed — Do NOT Deploy)

Built twice consecutively in isolated Option-B `:ro` Docker workspaces (`TA_VERSION=1`, `SOURCE_DATE_EPOCH=1700000000`, `0` network fetches, `0` G1/dead-symbol hits in `strings`/`readelf -aW`/logs, `diff_bytes_outside_sig == 0`, `REQUIRE_PROD_TA_SIGN_KEY=1` enforced with `exit 2`); full command and SHDR/ELF verification in [`audit/v5_validation_report.md`](audit/v5_validation_report.md) §5:

| Artifact (`TA_FEATURES=""`, `HARNESS_FEATURES=""`) | Size (B) | Reproducible SHA-256 |
|---|---:|---|
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (SHDR `digest`) | `546,168` (`545,584` ELF) | `e7ad721a1bddc433e3bda08c9a4a5a18cd48a632037279374fc36eb13735b22c` |
| `ta/7a519e32-1220-49f0-a831-012209abcdef.ta` (stripped ELF) | `545,584` | `27ce2ee49211d42e412f709505ad60a4209fba63dd76e26c669e0b73f9e520dd` |
| `bin/tz-qemu-harness` | `660,304` | `4c90555e626689f7f2c8686511663c2658b114f9b90f397de0704cef9db23c71` |
| `bin/tz-signer-http` | `4,796,816` | `a121c831f3140c762d1dbd133d047bd6c691c6827cc1734a5434a812620ed3cf` |
| `bin/tz-admin-cli` | `3,348,288` | `12cc83a0547d09e0de85f54f7f5deb39de772dd7dca4f34c342219c16881571d` |

## Documentation Map

- **Architecture**: [`docs/ARCHITECTURE_V5.md`](docs/ARCHITECTURE_V5.md) (V5 Clean-Slate PQ) · [`docs/ARCHITECTURE_V4.md`](docs/ARCHITECTURE_V4.md) (Production BLS V4.1) · [`docs/V5_V25_MIGRATION.md`](docs/V5_V25_MIGRATION.md)
- **Operations & Security**: [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md) · [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) · [`optee/README.md`](optee/README.md)
- **Verification & Formal Proofs**: [`audit/v5_validation_report.md`](audit/v5_validation_report.md) · [`audit/v5_gap_report.md`](audit/v5_gap_report.md) · [`formal/README.md`](formal/README.md) (historical V4/V5 plans & pre-remediation archives remain available at git tag `v0.6.0`)

## License

Dual-licensed under [`MIT`](LICENSE-MIT) or [`Apache-2.0`](LICENSE-APACHE) at your option. All workspace and TA dependencies are strictly permissive (`MIT`, `Apache-2.0`, `BSD`, `ISC`, `Zlib`, `Unicode-3.0`, `CDLA-Permissive-2.0`).
