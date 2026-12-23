# `tz-eth-signer` V4.1 Operator Guide

Practical Day-0 through Day-3 runbook for deploying and operating the V4.1 dual-mode (`BLS12-381` + `leanXMSS` + `VRF`) TrustZone validator remote signer.

## 1. Prerequisites & Build

- **Host / CI**: Rust `>= 1.96.0` (pinned via `rust-version = "1.96"` in root `Cargo.toml`, required by upstream `leanEthereum/leanVM` `keccak256` / `lean_xmss` `edition = "2024"` + `cfg_select!`).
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
2. **Generate Offline M-of-N Hybrid Admin Keys** (2-of-3 recommended; `--pq` generates both Ed25519 and `leanXMSS` admin keys with `0600` crash-atomic file permissions):

```bash
tz-admin-cli admin-keygen --out ./admin0.json --pq
tz-admin-cli admin-keygen --out ./admin1.json --pq
tz-admin-cli admin-keygen --out ./admin2.json --pq
```

> **Admin XMSS Leaf Journal (`.xmss-journal.json` + `.xmss-journal.lock`)**: Whenever a hybrid PQ admin signs a `CMD_ADMIN` envelope, `tz-admin-cli` acquires an exclusive OS file lock on sibling `<keyfile>.xmss-journal.lock` (mode `0600`) around the entire read -> validate -> reserve -> atomic replace (`O_EXCL` + `fsync` + parent-dir `fsync`, mode `0600`) of `<keyfile>.xmss-journal.json` **before** computing the `leanXMSS` signature, advancing the leaf strictly monotonically via `max(journal.next_leaf, status.admin_xmss_last_leaves[idx] + 1)`. Because admin XMSS leaf indices are decoupled from `admin_nonce` and serialized via the OS lock, concurrent, failed, or retried ceremonies **never reuse a one-time WOTS+C leaf**. Never clone an `admin*.json` keyfile across two machines without preserving its `.xmss-journal.json` journal.

3. **Generate Local 256-bit `pq_psk`** (stored offline with your admin ceremony backup; plaintext secret CLI flags are forbidden — always pass mode `0600` files via `--*-file` or pipe via `--*-stdin`):

```bash
openssl rand -hex 32 > /run/secrets/tz_pq_psk && chmod 0600 /run/secrets/tz_pq_psk
```

4. **Initialize Secure World Vault over Local `/dev/tee0`** (locks `genesis_validators_root`, `chain_id`, `network`, M-of-N admin quorum, `EpochLease`, and `pq_psk` permanently in `PrivateRpmb`; `tz-admin-cli init --pq-psk-file`/`--pq-psk-stdin` refuses remote HTTP transport unless `--tee` is used):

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
  --pq-psk-file /run/secrets/tz_pq_psk
```

Verify the printed `admin_set_hash` and `import_x25519_pk` against the out-of-band Secure World **UART1** log line `[tz-signer-ta] CMD_INIT OK ...` before funding validators.

*(Hoodi testnet constants: `gvr=0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f`, `gfv=0x10000910`, `capella=0x40000910`, `--network testnet`, `--chain-id 560048`.)*

---

## 3. Day-1: Validator Provisioning, Pre-Warming & Daemon Startup

### Option A: In-TA Keygen + Immediate Authenticated Tree Warm (Recommended)
Generates BLS12-381 + `leanXMSS` + VRF seeds via hardware `TEE_GenerateRandom` and writes authenticated binary-heap witness caches (`.tzwt` `2,098,456 B`, `.tzvr` `4,194,412 B` with `[magic|gvr|expected_root|sha256]` header) atomically to `--warm-cache-dir`. Use `--with-vrf=false` if creating a BLS-only or non-VRF validator (`--with-vrf`, `--with-vrf=true`, and `--with-vrf=false` are all supported):

```bash
tz-admin-cli keygen \
  --tee \
  --scheme dual \
  --with-vrf=true \
  --warm-cache-dir /var/lib/tz-signer/witness-cache \
  --warm-bottom-tree 0 \
  --warm-bottom-tree 1 \
  --warm-bottom-tree 16384 \
  --warm-vrf-chunk 0 \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```

### Option B: Encrypted ERC-2335 Keystore / Seed Import (`HKDF(X25519 || pq_psk)`)
Supports both official ERC-2335 v4 KDFs (`pbkdf2` and `scrypt` with NFKD Unicode password normalization), raw PQ/Dual seed bundles, or full encrypted vault backup restore (`--backup`):

```bash
tz-admin-cli import \
  --tee \
  --keystore ./keystore-m_12381_3600_0_0_0.json \
  --password-file /run/secrets/ks_pass \
  --pq-psk-file /run/secrets/tz_pq_psk \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```

### Pre-Warm / Verify Witness Trees for Existing Validator Slots (`warm`)
`tz-signer-http` does **not** run an automatic background pre-warming daemon; operators schedule periodic pre-warming ahead of bottom-tree (65,536 leaves) or 9.1-day VRF chunk boundaries using `tz-admin-cli warm` (which verifies disk SHA-256 + TA root bindings rather than `.exists()`, and repairs any missing or corrupted file):

```bash
tz-admin-cli warm \
  --tee \
  --slot-id 0 \
  --cache-dir /var/lib/tz-signer/witness-cache \
  --bottom-tree 2 \
  --vrf-chunk 1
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
HTTP admin endpoints are **disabled by default** (`--enable-admin-http=false`); Prometheus metrics default to enabled (`--enable-metrics=true`, disable explicitly with `--enable-metrics=false`). All boolean flags accept bare `--flag`, `--flag=true`, and `--flag=false`. Run `tz-signer-http` under a dedicated `systemd` service with mTLS enabled:

```bash
tz-signer-http \
  --bind 10.0.0.10:9000 \
  --cache-dir /var/lib/tz-signer/witness-cache \
  --tls-cert /etc/tz-signer/tls/server.crt \
  --tls-key /etc/tz-signer/tls/server.key \
  --tls-client-ca /etc/tz-signer/tls/ca.crt \
  --enable-admin-http=false \
  --enable-metrics=true
```

**Network Hardening Defaults**: Pre-auth TLS handshakes are isolated behind a dedicated semaphore (`max_tls_handshakes = 128`, `3 s` timeout) separate from authenticated connections (`max_conns = 256`), transient `listener.accept()` socket/FD errors recover cleanly without killing the daemon, HTTP/1 enforces `10 s` header-read and `120 s` idle timeouts, HTTP/2 caps `max_concurrent_streams = 64` with keepalive (`30 s` / `10 s`), `--enable-metrics=false` strictly returns `404` on `/metrics` regardless of `--enable-admin-http`, and `Ctrl-C`/`SIGTERM` triggers a deterministic `15 s` graceful connection drain so committed RPMB signatures are never dropped in flight.

### HTTP Endpoints
- **BLS Web3Signer v1.4.0**: `GET /upcheck` (`200 OK`, or `503` if scheduler stopped), `GET /api/v1/eth2/publicKeys`, `POST /api/v1/eth2/sign/{pubkey}` (all 18 Phase0..Gloas types; compatible with Lighthouse, Prysm, Nimbus, Teku, Lodestar).
- **Post-Quantum `leanXMSS` / VRF / PoP *(Draft — pending Ethereum PQ `remote-signing-api` standardization)***: `GET /api/v1/pq/publicKeys`, `POST /api/v1/pq/sign/{xmss_pubkey}`, `POST /api/v1/pq/vrf/{xmss_pubkey}`, `POST /api/v1/pq/pop` (strictly restricted to `SignEip8483Pop` envelopes).
- **Prometheus Telemetry (`GET /metrics`, 9 counters)**:
  - `tz_signer_bls_signed_total`
  - `tz_signer_xmss_signed_total`
  - `tz_signer_vrf_revealed_total`
  - `tz_signer_batches_committed_total`
  - `tz_signer_batch_items_total`
  - `tz_signer_grind_micros_total`
  - `tz_signer_witness_mem_hits_total`
  - `tz_signer_witness_cold_loads_total`
  - `tz_signer_ta_errors_total`

---

## 4. Day-2 & Day-3: Monitoring, Lease Renewal, Lockout Recovery & Disaster Recovery

### Complete `tz-admin-cli` Subcommand Reference (`13` Subcommands)
`admin-keygen`, `init`, `keygen`, `warm`, `disable-key`, `reset-dpa-lockout`, `export-pop`, `import` (ERC-2335, raw PQ/Dual bundle, or `--backup` restore), `backup`, `update-lease`, `skip-ahead-recover`, `presigned-exit`, `status`. *(Note: `RotateAdminSet`, `UpdatePolicy`, `ImportSlashingInterchange`, and `ExportSlashingInterchange` exist in `tz-signer-core`/`tz-signer-wire` `AdminAction` and are exercised via programmatic `CMD_ADMIN` envelopes; dedicated CLI wrappers are planned for M2.)*

### HTTP Status Code Triage (`ta_error_http_status`)
| Status | Exact Causes | Operator Action |
| :--- | :--- | :--- |
| **`412 Precondition Failed`** | `SlashingViolation` (BLS or PQ Gasper FFG surround/double vote or dual `BlockProposal` regression), `LeafReuseViolation`, `VrfReplayViolation`. | **Never override blindly.** Indicates a genuine slashing/replay attempt or duplicate CL client conflict. Inspect CL logs and `tz-admin-cli status --tee`. |
| **`403 Forbidden`** | `PolicyViolation` (`fee_recipient`, `max_gas_limit`, `allow_voluntary_exit`, `allow_builder_request_auth`, GVR/slot-epoch mismatch), `LeaseViolation`, `BurstRateExceeded`, `ValidatorDisabled`, `ValidatorLockedDpa`, `ValidatorHandoverLocked`, `UnauthorizedAdmin`. | Inspect `tz-admin-cli status --tee` (or `v25-status --tee` for V5) to distinguish expired `EpochLease` (run `update-lease`), 3-strike DPA lockout (run `reset-dpa-lockout`), `HandoverLocked` imported V5 slot (complete `v25-import-eip8559 --require-tombstone` or dead-board `v25-emergency-recover`), tombstoned slot, or CL policy config mismatch. |
| **`409 Conflict`** | `CursorMismatch` (exhausted scheduler cursor-skew retries; `0` DPA strikes) or `AlreadyInitialized`. | Safe to retry the request if a concurrent `CMD_ADMIN` cursor advance occurred. |
| **`400 Bad Request`** | `InvalidFrame`, `InvalidWitness`, `InvalidScheme`, `InvalidAdminNonce`, `BatchLimitExceeded`, malformed JSON/hex, or `signingRoot` mismatch. | Check client payload format; corrupt local `.tzwt`/`.tzvr` files are evicted and self-healed automatically (max 1 retry/request) before reaching the TA. |
| **`404 Not Found`** | `UnknownValidator`. | Confirm pubkey via `GET /api/v1/eth2/publicKeys` or `GET /api/v1/pq/publicKeys`. |
| **`503 Service Unavailable`** | Missing witness tree file (`WitnessCache`), `ValidatorPendingRoot`, `NotInitialized`, or closed scheduler (`/upcheck`). | Pre-warm the missing bottom tree or VRF chunk via `tz-admin-cli warm --tee --slot-id <N> --cache-dir ...` (zero RPMB writes for bottom trees; `top_sig` is deterministically re-derived). |
| **`500 Internal Server Error`** | `InvalidSignature` (TA internal self-verification fault), `StorageError` (RPMB failure), `CryptoError`, `CapacityExceeded`, or `/dev/tee0` transport error. | Halt signing on the host and inspect UART1 / `dmesg` / eMMC RPMB health immediately. |

### Routine `EpochLease` Renewal
```bash
tz-admin-cli update-lease \
  --tee \
  --min-epoch 15000 --max-epoch 35000 \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```

### Reset Sticky 3-Strike DPA Lockout or Tombstone a Compromised Slot
```bash
# Clear sticky 3-strike DPA witness-failure lockout (leaf was never burned)
tz-admin-cli reset-dpa-lockout \
  --tee --slot-id 0 \
  --signer 0:file:./admin0.json --signer 1:file:./admin1.json

# Permanently tombstone a validator slot in RPMB (irreversible; prevents re-import)
tz-admin-cli disable-key \
  --tee --slot-id 0 \
  --signer 0:file:./admin0.json --signer 1:file:./admin1.json
```

### Pre-Signed Voluntary Exit (Validator Ejector / PQ Compatible)
If TA policy has `capella_fork_version = None`, pass `--prev-fork-version` and `--curr-fork-version` explicitly. `--out` supports BLS-only, XMSS-only, and Dual schemes:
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

### Cold-Board Failover (`backup` -> `import --backup` -> `skip-ahead-recover` -> `warm`)
1. Power down and physically decommission or tombstone the failed board so two devices can never sign overlapping epochs.
2. Restore the encrypted backup (`HKDF(X25519 || pq_psk)`) onto the standby board initialized with the same `(gvr, chain_id, network)`:
```bash
tz-admin-cli import \
  --tee \
  --backup ./vault_backup.json \
  --backup-x25519-sk-file /run/secrets/backup_x25519_sk \
  --backup-pq-psk-file /run/secrets/old_tz_pq_psk \
  --pq-psk-file /run/secrets/new_tz_pq_psk \
  --signer 0:file:./admin0.json \
  --signer 1:file:./admin1.json
```
3. Advance `EpochLease` and all 4 region leaf floors (validated against `status.region_bounds` — pass **absolute** leaf indices, not relative epochs/slots) + VRF slot floor strictly past the failed board's last possible slot plus safety margin:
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
*(Warning: `skip-ahead-recover` updates the vault-wide `EpochLease` for all slots and does not advance BLS EIP-3076 watermarks; import EIP-3076 interchange data before resuming BLS duties.)*
4. Re-warm the active bottom trees and VRF chunk with `tz-admin-cli warm --tee --slot-id 0 --cache-dir /var/lib/tz-signer/witness-cache --bottom-tree ... --vrf-chunk ...`, then start `tz-signer-http`.

---

## 5. Experimental V5 (`v0.5.0-rc.2`) Device-Attested Handover & Emergency Recovery

> Applies only to isolated non-default verification builds (`--features experimental-suites,v25-dev-unlocked`). Default production builds (`TA_FEATURES=""`) remain strictly BLS-only, and `V5_DATA_VERSION = 6` fails closed on legacy `v0.5.0-rc.1` (`v5`) RPMB disks (clean re-init required).

### Complete V5 `tz-admin-cli` Subcommands (`14` Subcommands)
`v25-status`, `v25-pubkeys`, `v25-init`, `v25-generate`, `v25-promote`, `v25-register`, `v25-sign-pop`, `v25-disable`, `v25-reset-dpa`, `v25-rotate-policy`, `v25-export-eip8559`, `v25-import-eip8559`, `v25-import-validator`, `v25-emergency-recover`.

### Planned Board A -> Board B Handover (Zero Split-Brain Tombstone Proof)
1. **Verify board identities**: Run `tz-admin-cli v25-status --tee` on both boards and record Board A's `device_attest_pk` and Board B's `import_x25519_pk` + `has_import_pq_psk`. Each board generates a unique hardware-RNG Ed25519 `DeviceAttestKey` during `BootSeal S2` (`v25-init` accepts optional mode-`0600` `--pq-psk-file` or `--pq-psk-stdin`).
2. **Atomically freeze & export from Board A**:
   - **Single-active-slot whole-board freeze boundary (P1-2)**: Because `--freeze-for-handover` revokes the entire Board A RPMB anchor (`F3(RevokedTombstone)`), hardware and CLI both enforce that the target `--slot-id` is the **sole remaining active (non-tombstoned) slot** on Board A. If other active slots exist, explicitly disable them first with `tz-admin-cli v25-disable --tee --slot-id <other_slot> --signer 0:file:./admin0.json --signer 1:file:./admin1.json` (exporting their disabled non-frozen history beforehand if needed; multi-slot atomic freeze bundles are deferred to `v0.6`).
   - **Mandatory `--out` & crash-safe persistence (P1-3)**: `--freeze-for-handover` requires `--out <path>` and pre-checks output writability before invoking the SMC, writes atomically with mode `0600` + `fsync` + parent-dir `fsync`, and emits a framed raw JSON fallback to `stderr` if post-freeze disk persistence fails so the revocation receipt is never lost.
   - **Non-frozen export & Builder rules (P1-6)**: Active-slot non-frozen export is refused by hardware (`PolicyViolation`); non-frozen export is permitted only on disabled (`tombstoned`) slots. Builder slots (`role == Builder`) cannot sign `BlockProposal` or `Attestation` and must always export/import empty `signed_blocks: []` and `signed_attestations: []`.
   ```bash
   tz-admin-cli v25-export-eip8559 \
     --tee --slot-id 0 --freeze-for-handover \
     --out ./handover_slot0_v6.json \
     --signer 0:file:./admin0.json --signer 1:file:./admin1.json
   ```
   Board A persists permanent `AnchorV5(gen == 0, ANCHOR_FLAG_REVOKED)` and locks itself into `F3(RevokedTombstone)` **before** signing the 64-byte `DeviceAttest` Ed25519 `handover_attestation_sig`. The emitted file uses canonical EIP-8559 Draft v6 JSON `{metadata, data[]}` (`interchange_format_version: "6"`, zero `closed_intervals` key) validated by `leafcheck.py`.
3. **Provision replacement Board B (starts unconditionally `HandoverLocked`)**:
   - **Step 3a — Import encrypted validator seed (`v25-import-validator`)**: Pruned slots (`--log-lifetime 0..=16`) provision immediately into `HandoverLocked`; production `--log-lifetime 32` slots initialize a streaming ceremony and must complete Steps 3b and 3c before unlocking.
     ```bash
     tz-admin-cli v25-import-validator \
       --tee --slot-id 0 --log-lifetime 32 --mode orbit --role validator \
       --expected-source-device-pk 0x<board_a_device_attest_pk> \
       --xmss-seed-file /run/secrets/validator_xmss_seed \
       --pq-psk-file /run/secrets/tz_v5_pq_psk \
       --signer 0:file:./admin0.json --signer 1:file:./admin1.json
     ```
   - **Step 3b — Production `b = 32` ceremony & `.tzw5` witness cache**: For `--log-lifetime 32`, run `optee/scripts/run_v25_ceremony_supervisor.sh` across chunks `0..4095` until `finalized == true` and verify the `544 B` `.tzw5` witness cache completes cleanly. (Skip Step 3b/3c for pruned `0..=16` test slots.)
   - **Step 3c — Promote finalized `b = 32` ceremony into `HandoverLocked`**:
     ```bash
     tz-admin-cli v25-promote \
       --tee --slot-id 0 \
       --signer 0:file:./admin0.json --signer 1:file:./admin1.json
     ```
     Run `tz-admin-cli v25-status --tee` and confirm Slot 0 is promoted in `HandoverLocked` state with pinned `expected_source_device_pk`. Until unlocked, Board B refuses all 5 signing/export entrypoints (`CMD_SIGN_V25`, `CMD_SIGN_BATCH_V25`, BLS sign, `SignEip8483Pop`, `CMD_EIP8559_EXPORT_V25`) with `TaError::ValidatorHandoverLocked` (HTTP `403`).
4. **Verify tombstone & unlock Board B (`UnlockedByTombstone`)**:
   ```bash
   tz-admin-cli v25-import-eip8559 \
     --tee --slot-id 0 --file ./handover_slot0_v6.json \
     --expected-source-device-pk 0x<board_a_device_attest_pk> \
     --require-tombstone \
     --signer 0:file:./admin0.json --signer 1:file:./admin1.json
   ```
   Legacy `rc.1` flat JSON files, unfrozen files, tampered receipts, or mismatched `source_device_pk` fail closed with `0` RPMB writes.
5. **Verify `.tzw5` witness cache & start `tz-signer-http`**:
   - Before starting `tz-signer-http`, confirm the `544 B` `.tzw5` witness cache for `--log-lifetime 32` slots is in place and healthy in `--cache-dir` (corrupt files are auto-evicted locally with `0` SMC / `0` DPA strikes, but missing files return HTTP `503`).
   - If you ever merge an EIP-8559 history into an **already-unlocked active slot** (for example, auditing or re-importing history on a live board), stop `tz-signer-http` first and pass `--confirm-signer-stopped` (plus `--allow-unfrozen-merge` when importing a non-frozen file).

### Dead-Board Disaster Recovery (No Source Tombstone Available)
Only when Board A is physically destroyed and permanently unrecoverable, unlock a `HandoverLocked` slot via the independent M-of-N emergency channel (`UnlockedByEmergencySkip`; never unlocks tombstoned or 3-strike DPA-locked slots):

- For production `b = 32` slots, complete Steps 3a (`v25-import-validator`) -> 3b (`run_v25_ceremony_supervisor.sh`) -> 3c (`v25-promote`) first so the slot is promoted in `HandoverLocked` state before running `v25-emergency-recover`.
- **Monotonic `EpochLease` & per-slot burst reset (P1-4)**: `new_lease` (`--min-epoch`, `--max-epoch`) MUST be strictly non-decreasing against the board's current global `epoch_lease` (`min_epoch >= cur.min_epoch && max_epoch >= cur.max_epoch`), and recovery resets the intra-boot burst guard **only** for the recovered `--slot-id` (preserving burst anchors on all other active slots).

```bash
tz-admin-cli v25-emergency-recover \
  --tee --slot-id 0 \
  --skip-range 0:1023 \
  --min-epoch 20100 --max-epoch 40000 \
  --min-block-slot 643200 --min-source-epoch 20098 --min-target-epoch 20099 \
  --confirm-dead-board-no-tombstone \
  --signer 0:file:./admin0.json --signer 1:file:./admin1.json
```
