# `tz-eth-signer` V4 Operator Guide

Practical Day-0 through Day-3 runbook for deploying and operating the V4 dual-mode (`BLS12-381` + `leanXMSS` + `VRF`) TrustZone validator remote signer.

## 1. Prerequisites & Build

- **Host / CI**: Rust `>= 1.96.0` (required by upstream `leanEthereum/leanVM` `keccak256` / `lean_xmss` `edition = "2024"` + `cfg_select!`).
- **OP-TEE AArch64 Cross-Build & QEMU**: Docker (Linux or WSL2), see [`optee/README.md`](../optee/README.md).

```bash
# Fetch & SHA-256 verify official Ethereum test vectors
python3 scripts/fetch_vectors.py

# Build release host binaries (use RUSTFLAGS="-C target-cpu=native" for AVX2/NEON SIMD grinding)
RUSTFLAGS="-C target-cpu=native" cargo build --workspace --release

# Cross-build deterministic AArch64 TA + tz-signer-http + tz-admin-cli inside Docker
bash optee/scripts/run_build_in_docker.sh
```

---

## 2. Day-0: Mutual TLS PKI & Admin Key Ceremony

1. **Generate Mutual TLS PKI** (ECDSA P-256 CA, server cert with SAN matching signer IP/DNS, and per-CL client cert). `tz-signer-http` refuses to bind non-loopback addresses without `--tls-cert`, `--tls-key`, and `--tls-client-ca`.
2. **Generate Offline M-of-N Hybrid Admin Keys** (2-of-3 recommended; `--pq` generates both Ed25519 and `leanXMSS` admin keys with `0600` atomic file permissions):

```bash
tz-admin-cli admin-keygen --out ./admin0.json --pq
tz-admin-cli admin-keygen --out ./admin1.json --pq
tz-admin-cli admin-keygen --out ./admin2.json --pq
```

3. **Generate Local 256-bit `pq_psk`** (stored offline with your admin ceremony backup; never pass raw secrets as CLI arguments - always use `env:VAR` or `file:/path`):

```bash
openssl rand -hex 32 > /run/secrets/tz_pq_psk && chmod 0600 /run/secrets/tz_pq_psk
```

4. **Initialize Secure World Vault over Local `/dev/tee0`** (locks `genesis_validators_root`, `chain_id`, `network`, M-of-N admin quorum, `EpochLease`, and `pq_psk` permanently in `PrivateRpmb`):

```bash
tz-admin-cli init \
  --tee \
  --gvr 0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95 \
  --gfv 0x00000000 \
  --chain-id 1 \
  --network mainnet \
  --preset mainnet \
  --threshold 2 \
  --admin-key <admin0_ed25519_pk>:<admin0_xmss_pk> \
  --admin-key <admin1_ed25519_pk>:<admin1_xmss_pk> \
  --admin-key <admin2_ed25519_pk>:<admin2_xmss_pk> \
  --min-epoch 0 --max-epoch 20000 \
  --fee-recipient 0xYourLockedFeeRecipientAddress \
  --max-gas-limit 36000000 \
  --capella-fork-version 0x03000000 \
  --pq-psk file:/run/secrets/tz_pq_psk
```

Verify the printed `admin_set_hash` and `import_x25519_pk` against the out-of-band Secure World **UART1** log line `[tz-signer-ta] CMD_INIT OK ...` before funding validators.

*(Hoodi testnet constants: `gvr=0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f`, `gfv=0x10000910`, `capella=0x40000910`, `--network testnet`, `--chain-id 560048`.)*

---

## 3. Day-1: Validator Provisioning, Pre-Warming & Daemon Startup

### Option A: In-TA Keygen + Immediate Tree Warm (Recommended)
Generates BLS12-381 + `leanXMSS` + VRF seeds via hardware `TEE_GenerateRandom` and writes flat `2,098,360 B` binary-heap witness caches atomically to `--warm-cache-dir`:

```bash
tz-admin-cli keygen \
  --tee \
  --scheme dual \
  --with-vrf \
  --warm-cache-dir /var/lib/tz-signer/witness-cache \
  --warm-bottom-tree 0 \
  --warm-bottom-tree 1 \
  --warm-bottom-tree 16384 \
  --warm-vrf-chunk 0 \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```

### Option B: Encrypted ERC-2335 / Seed Import (`HKDF(X25519 || pq_psk)`)
```bash
tz-admin-cli import \
  --tee \
  --keystore ./keystore-m_12381_3600_0_0_0.json \
  --password file:/run/secrets/ks_pass \
  --pq-psk file:/run/secrets/tz_pq_psk \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```

### Export EIP-8483 Registration PoP Calldata
```bash
tz-admin-cli export-pop \
  --tee \
  --slot-id 0 \
  --cache-dir /var/lib/tz-signer/witness-cache \
  --out ./pop_slot0.json \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```

### Run Hardened `tz-signer-http` Service
HTTP admin endpoints are **disabled by default** (`--enable-admin-http=false`). Run `tz-signer-http` under a dedicated `systemd` service with mTLS enabled:

```bash
tz-signer-http \
  --bind 10.0.0.10:9000 \
  --cache-dir /var/lib/tz-signer/witness-cache \
  --tls-cert /etc/tz-signer/tls/server.crt \
  --tls-key /etc/tz-signer/tls/server.key \
  --tls-client-ca /etc/tz-signer/tls/ca.crt \
  --enable-metrics
```

### HTTP Endpoints
- **BLS Web3Signer v1.4.0**: `GET /upcheck`, `GET /api/v1/eth2/publicKeys`, `POST /api/v1/eth2/sign/{pubkey}` (all 18 Phase0..Gloas types; compatible with Lighthouse, Prysm, Nimbus, Teku, Lodestar).
- **Post-Quantum `leanXMSS` / VRF / PoP**: `GET /api/v1/pq/publicKeys`, `POST /api/v1/pq/sign/{xmss_pubkey}`, `POST /api/v1/pq/vrf/{xmss_pubkey}`, `POST /api/v1/pq/pop` (strictly restricted to `SignEip8483Pop` envelopes).
- **Prometheus Telemetry**: `GET /metrics` (`tz_signer_bls_signed_total`, `tz_signer_xmss_signed_total`, `tz_signer_vrf_revealed_total`, `tz_signer_batches_committed_total`, `tz_signer_witness_mem_hits_total`, `tz_signer_witness_cold_loads_total`, `tz_signer_ta_errors_total`).

---

## 4. Day-2 & Day-3: Monitoring, Lease Renewal & Disaster Recovery

### HTTP Status Code Triage
| Status | Cause | Operator Action |
| :--- | :--- | :--- |
| **`412 Precondition Failed`** | `SlashingViolation` (BLS or PQ Gasper FFG surround/double vote), `LeafReuseViolation`, `VrfReplayViolation`, `LeaseViolation`, `BurstRateExceeded`, `ValidatorLockedDpa`, or `ValidatorDisabled`. | **Do not override blindly.** Inspect `tz-admin-cli status --tee` to distinguish expired `EpochLease` (`update-lease`), DPA lockout (`skip-ahead-recover --reset-dpa-strikes`), or duplicate CL client conflict. |
| **`403 Forbidden`** | `PolicyViolation` (`fee_recipient`, `max_gas_limit`, `allow_voluntary_exit`, GVR mismatch) or `UnauthorizedAdmin`. | Verify CL fee recipient / gas limit config matches locked vault policy. |
| **`503 Service Unavailable`** | Missing flat witness tree file on host disk (`WitnessCache`). | Re-warm the missing bottom tree or VRF chunk (zero RPMB writes for bottom trees; `top_sig` is deterministically re-derived). |

### Routine `EpochLease` Renewal
Renew `EpochLease` ahead of `max_epoch` via M-of-N `/dev/tee0` ceremony:
```bash
tz-admin-cli update-lease \
  --tee \
  --min-epoch 15000 --max-epoch 35000 \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```

### Pre-Signed Voluntary Exit (Validator Ejector Compatible)
```bash
tz-admin-cli presigned-exit \
  --tee \
  --slot-id 0 --epoch 300000 --validator-index 123456 \
  --prev-fork-version 0x05000000 --curr-fork-version 0x06000000 --fork-epoch 269568 \
  --cache-dir /var/lib/tz-signer/witness-cache \
  --out ./exit_slot0.json \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```

### Cold-Board Failover (`SkipAheadRecover`)
1. Power down and physically decommission or tombstone the failed board so two devices can never sign overlapping epochs.
2. Restore the encrypted backup (`tz-admin-cli backup` / `import`) onto the standby board using the offline `pq_psk`.
3. Advance `EpochLease` and all 4 region leaf floors + VRF slot floor strictly past the failed board's last possible slot (plus safety margin):
```bash
tz-admin-cli skip-ahead-recover \
  --tee \
  --slot-id 0 \
  --min-epoch 20100 --max-epoch 40000 \
  --min-att-leaf 85636 \
  --min-slot-leaf 1076314624 \
  --min-vrf-slot 643200 \
  --reset-dpa-strikes \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```
4. Re-warm the active bottom trees and VRF chunk into `--cache-dir`, then start `tz-signer-http`.
