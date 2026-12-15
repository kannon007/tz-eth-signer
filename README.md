# tz-eth-signer

> [!WARNING]
> **DEPRECATED ARCHITECTURE NOTICE (`feat/v4-pq-architecture` branch)**: This Phase-0 BLS-only README and all legacy crates under `legacy/v1-bls/` are **DEPRECATED and scheduled for deletion** upon V4 parity cutover in response to [Lido RFP #12209 Amendment 1 (Post-Quantum `leanXMSS`)](https://research.lido.fi/t/12209/21).
>
> All new development MUST follow:
> - **[V4 Clean-Slate Architecture (`docs/ARCHITECTURE_V4.md`)](docs/ARCHITECTURE_V4.md)**
> - **[V4 AI Development Plan (`docs/AI_DEV_PLAN_V4.md`)](docs/AI_DEV_PLAN_V4.md)**

**Open-source Arm TrustZone / OP-TEE Ethereum validator remote signer isolating BLS12-381 keys, SSZ signing-root computation, and EIP-3076 slashing protection inside Secure World with hardware RPMB anti-rollback.**

![Rust no_std](https://img.shields.io/badge/rust-no__std%20%2B%20forbid(unsafe)-DEA584?style=flat-square&logo=rust&logoColor=white)
![OP-TEE + RPMB](https://img.shields.io/badge/OP--TEE%204.11-PrivateRpmb%20Only-00A3FF?style=flat-square)
![EIP-3076 38/38](https://img.shields.io/badge/EIP--3076-38%2F38%20pass-2EA043?style=flat-square)
![3-CL Tested](https://img.shields.io/badge/3--CL%20Devnet-Lighthouse%20%7C%20Prysm%20%7C%20Nimbus-2EA043?style=flat-square)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue?style=flat-square)

<p align="center">
  <img src="docs/assets/demo.gif" alt="tz-eth-signer QEMU ARMv8 OP-TEE anti-rollback demo" width="100%" />
</p>

> Deploying on a validator host? See the **[Operator Guide](docs/OPERATOR_GUIDE.md)** for mTLS PKI setup, `systemd`, Lighthouse / Prysm / Nimbus / Teku / Lodestar configs, and Day-3 disaster recovery.
> Evaluating for Lido LEGO RFP #12209? See the **[Grant Proposal](docs/GRANT_PROPOSAL_12209.md)** and **[Threat Model](docs/THREAT-MODEL.md)**.

---

## Architecture

Normal World Linux (REE) handles networking and JSON parsing; Secure World (OP-TEE S-EL0) holds all signing keys, computes SSZ signing roots from raw unhashed fields, enforces locked policy and EIP-3076 minimal slashing protection, and commits watermarks to eMMC RPMB before releasing any BLS signature.

```text
Normal World (Untrusted Linux REE)           Secure World (OP-TEE S-EL0 / S-EL1)
====================================         ============================================
[Consensus Validator Clients]                [tz-signer-ta] (#![no_std], SINGLE_INSTANCE)
  Lighthouse / Prysm / Nimbus /                - Atomic SHM copy-in (anti-TOCTOU)
  Teku / Lodestar                              - Binary wire decode (zero JSON in TEE)
  |  HTTPS + rustls mTLS                       - M-of-N Ed25519 + monotonic nonce admin
  v  remote-signing-api v1.4.0                 - X25519 + ChaCha20-Poly1305 key import
[tz-signer-http]    [tz-admin-cli --tee]       - Streaming SSZ (all 18 v1.4.0 types,
  - rustls mTLS       - admin-keygen (0600)      Phase0..Gloas, EIP-7044 Capella pin)
  - Group Commit      - Air-gapped M-of-N      - EIP-3076 minimal rules + tombstones
    (1..=64 batch)    - ERC-2335 decryption    - 3-object PrivateRpmb split (CFG_REE_FS=n):
  - /metrics          - Direct /dev/tee0           * tz_signer_vault_v2 (cold keys/meta)
  - libteec           - libteec                    * tz_signer_sdir_v2  (append-only dir)
  |                     |                          * tz_signer_swm_v2   (hot 25B/val)
  +------ SMC (Secure Monitor Call) ---------> - blst 0.3.17 Eth2 POP BLS12-381 sign
```

### Design Highlights

- **No blind signing**: Normal World sends raw unhashed SSZ fields over a canonical binary wire protocol (`TZS1`). `tz-signer-ta` computes `signing_root` internally across all 18 `remote-signing-api` v1.4.0 types (Phase0 through Gloas ePBS); an optional host `signingRoot` is checked in constant time solely to catch tampering.
- **RPMB-only anti-rollback**: OP-TEE is compiled with `CFG_RPMB_FS=y`, `CFG_REE_FS=n`, and `CFG_TA_VERSION_DB_RPMB=y`. Wiping or rolling back Linux storage cannot reset slashing watermarks or downgrade the TA.
- **Split-object Group Commit**: Hot signing paths write only `tz_signer_swm_v2` (25 bytes per validator, zero secret key churn) via crash-atomic in-place writes and batch up to 64 concurrent signing requests into a single RPMB transaction.
- **Encrypted key import & M-of-N admin**: Keys are generated inside Secure World via `TEE_GenerateRandom` or sealed offline via X25519 + HKDF-SHA256 + ChaCha20-Poly1305 (including ERC-2335 `scrypt`/`pbkdf2` keystores). Policy changes, key management, and offline `SignPreSignedExit` require M-of-N Ed25519 signatures (`1 <= M <= N <= 7`) over `/dev/tee0` with HTTP admin disabled by default.
- **Production observability**: `tz-signer-http` supports native `rustls` mutual TLS, fine-grained secret-free `403`/`412` error diagnostics, and an optional read-only `--enable-metrics` flag exposing Prometheus `GET /metrics` and `GET /api/v1/tz/stats` without enabling write admin endpoints.

### Workspace Layout

| Path | Role |
| :--- | :--- |
| `crates/tz-signer-wire` | `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency binary wire protocol (`TZS1`) for all 18 v1.4.0 payloads and M-of-N admin envelopes. |
| `crates/tz-signer-core` | `#![no_std]`, `#![forbid(unsafe_code)]` signing engine: `blst`, AEAD key import, streaming SSZ (Phase0..Gloas), EIP-3076 minimal slashing DB, and locked policy. |
| `crates/tz-signer-ta` | Standalone AArch64 `#![no_std]` OP-TEE TA (`optee-utee`, `PrivateRpmb` only, Secure World UART1 attestation). |
| `crates/tz-signer-http` | Normal World Web3Signer v1.4.0 HTTP/HTTPS daemon (`rustls` mTLS, Group Commit scheduler, Prometheus `/metrics`, `optee-teec`). |
| `crates/tz-admin-cli` | Standalone `#![forbid(unsafe_code)]` offline M-of-N ceremony CLI (`admin-keygen`, `inspect-bundle`, ERC-2335, EIP-3076 JSON, `SignPreSignedExit`, mTLS & `--tee`). |
| `crates/tz-signer-tests` | Zero-mock official Ethereum vector suites and adversarial security tests. |
| `optee/` | Reproducible Docker build for OP-TEE OS 4.11.0, persistent virtual RPMB patch, and QEMU ARMv8 scripts. |
| `devnet/` | Local Electra PoS devnet (`geth` + `prysm-beacon-chain` + Lighthouse, Prysm, and Nimbus VCs over QEMU OP-TEE). |
| `scripts/` | `fetch_vectors.py` (SHA-256 verified upstream test vectors) and `e2e_qemu_verify.py` (QEMU E2E & 128-validator benchmark). |

---

## Quick Start

### 1. Clone and Fetch Official Test Vectors

Extracted upstream vector directories are `.gitignore`d (keeping `test-vectors/MANIFEST.json` and the 16 KiB ERC-2335 vectors in Git). Fetch and SHA-256-verify them once on a fresh clone:

```bash
git clone https://github.com/kannon007/tz-eth-signer.git
cd tz-eth-signer
python3 scripts/fetch_vectors.py
# Re-verify cached vectors later without re-downloading:
# python3 scripts/fetch_vectors.py --verify
```

### 2. Run Host Format, Lint, `no_std`, and Unit/Spec Tests

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p tz-signer-wire -p tz-signer-core --no-default-features --all-targets --locked -- -D warnings
cargo test -p tz-signer-wire -p tz-signer-core --no-default-features --locked
cargo test --workspace --locked
```

### 3. Build OP-TEE + Run QEMU ARMv8 Verification & 3-CL Devnet

Requires Docker (Linux or WSL2). See [`optee/README.md`](optee/README.md) and [`devnet/README.md`](devnet/README.md) for details:

```bash
# Build OP-TEE OS 4.11.0 (RPMB-only), signed TA, tz-signer-http, and AArch64 tz-admin-cli (--features optee)
bash optee/scripts/run_build_in_docker.sh

# Smoke test: mTLS + /dev/tee0 2-of-3 ceremony + cold-reboot REE wipe rollback proof
python3 optee/scripts/phase0_smoke_test.py

# Full live QEMU compliance, migration, mTLS, rollback tamper & 128-validator benchmark
python3 scripts/e2e_qemu_verify.py --help

# Local Electra PoS devnet with stock Lighthouse, Prysm, and Nimbus VCs over mTLS
python3 devnet/run_3cl_devnet.py
```

---

## Verified Phase-0 Results

All host tests, QEMU ARMv8 OP-TEE tests, and 3-CL devnet runs execute against real cryptography (`blst`), real OP-TEE 4.11.0 (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`), and unmodified upstream validator clients (zero mocks).

| Suite / Benchmark | Result | Details |
| :--- | :---: | :--- |
| Host workspace (`cargo test --workspace --locked`) | **74/74 PASS** | `tz-signer-wire` (5), `tz-signer-core` (12, `no_std` + `std`), `tz-signer-http` (17), `tz-admin-cli` (12), `tz-signer-tests` (28) |
| `eth-clients/slashing-protection-interchange-tests` | **38/38 PASS** | EIP-3076 v5.3.0 minimal rules, `contains_slashable_data`, split `sdir`+`swm` codec |
| `ethereum/ercs` ERC-2335 official keystores | **2/2 PASS** | `scrypt` (N=262144) & `pbkdf2` (c=262144) w/ Unicode NFKD -> AEAD TA import |
| `ethereum/bls12-381-tests` v0.1.2 + Altair | **81/81 PASS** | Signer-relevant Eth2 POP sign/verify/aggregate/subgroup vectors (29 beacon-node G2/batch vectors excluded) |
| `ethereum/consensus-specs` v1.7.0-beta.6 `ssz_static` | **840/840 PASS** | Mainnet signing containers across Phase0, Altair, Bellatrix, Capella, Deneb, Electra, Fulu, Gloas |
| QEMU ARMv8 `remote-signing-api` v1.4.0 E2E | **18/18 types** | 22/22 `blst` verified, mTLS + `/metrics` 200 + admin routes 404, 2-of-3 `/dev/tee0` ceremony, cold-reboot REE wipe -> 4/4 `HTTP 412` (`write_counter 127 -> 128`, `131` post-verify) |
| QEMU 128-validator benchmark (`tests/qemu-results/bench_comparison_128.json`) | **768/768 BLS** | Exact **14.0 RPMB frames/commit** (0 secret bytes written): Group Commit (`MAX_BATCH_SIZE=64`) achieves **42 frames / 3 commits** peak slot (**42.67x** vs split single-commit, **265.1x** vs monolithic single-commit), **20.21x** 3-slot mean RPMB reduction (`88.67` vs `1,792.0` frames/slot), and **7.56x** wall-clock speedup (`4.91s` vs `37.10s` under TCG) |
| Live 3-CL Electra PoS devnet (`tests/3cl-results/3cl_live_proof.json`) | **15/18 blocks** | 12 validators on `geth v1.17.11` + `prysm-beacon-chain v7.4.0`: **Lighthouse `v8.3.3`** (6 blocks, 2 attestations, native PKCS#12 mTLS), **Prysm `v7.4.0`** (1 block, 2 attestations, `7,002` proxied mTLS reqs, 0 errors), **Nimbus `v26.12.0`** (8 blocks, 2 attestations, `4,659` proxied mTLS reqs, 0 errors); `512/512` sync, `active=12`, `slashed=0`, `RPMB 154 -> 229` |

Notes on emulated Phase-0 numbers:
- Wall-clock latencies above run under QEMU ARMv8 TCG software emulation; the hardware-independent physical invariant is **14.0 RPMB frames/commit**. Target Phase-1 silicon is **STM32MP257F-DK** (~$103, 512 KiB RPMB, `<= 1,024` keys) and **PHYTEC phyBOARD-Pollux / Toradex Verdin iMX8M Plus** (4 MiB RPMB, `4,096` records; HABv4 fused closed before RPMB provisioning).
- In the 3-CL devnet, `18s/slot` TCG cadence and 3 missed slots reflect host CPU load from 12 validators filling all 512 sync-committee seats under software emulation (`0` signer errors). Six on-chain attestations (`2/2/2`) match Mainnet `SLOTS_PER_EPOCH=32` committee math over slots `1..18`. Prysm VC and Nimbus VC lack native client-cert mTLS flags upstream, so they connect through a loopback HTTP/1.1 keep-alive mTLS sidecar while Lighthouse uses native PKCS#12 mTLS directly.

---

## Documentation

- [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md): Production deployment, mTLS PKI, `systemd`, 5 CL client configs, `/metrics` alerts, and Day-3 migration / DR playbooks.
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): Trust boundaries, anti-rollback analysis, 3-object RPMB layout, verified 64-bit eMMC-RPMB hardware matrix, and closed vendor blob inventory.
- [docs/GRANT_PROPOSAL_12209.md](docs/GRANT_PROPOSAL_12209.md): Lido LEGO RFP #12209 Phase-1 hardware grant proposal.
- [optee/README.md](optee/README.md): Reproducible Docker/QEMU ARMv8 OP-TEE build instructions and binary SHA-256 digests.
- [devnet/README.md](devnet/README.md): Local 3-CL Electra PoS devnet runner and architecture notes.

## License

Dual-licensed under [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option. All 105 workspace crates and 65 TA crates use permissive licenses (zero GPL/LGPL/AGPL/MPL).
