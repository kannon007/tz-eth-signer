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
  --min-epoch 20100 --max-epoch 40100 \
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

## 5. Experimental V5 (`v0.6.0-dev` M1+M2) Target-Board-Bound `#13059` Handover, `leanVRF` & Offline `.tzw5` Pipeline

> Applies only to isolated non-default verification builds (`--features experimental-suites,v25-dev-unlocked`). Default production builds (`TA_FEATURES=""`) remain strictly BLS-only, and `V5_DATA_VERSION = 8` (`V25_CEREMONY_VERSION = 7`) fails closed on legacy `v5/v6/v7` RPMB disks (clean re-init required).

### Complete V5 `tz-admin-cli` Subcommands (`16` Subcommands)
`v25-status`, `v25-pubkeys`, `v25-init`, `v25-generate`, `v25-finalize-tree`, `v25-build-witness`, `v25-promote`, `v25-register`, `v25-sign-pop`, `v25-disable`, `v25-reset-dpa`, `v25-rotate-policy`, `v25-export-eip8559`, `v25-import-eip8559`, `v25-import-validator`, `v25-emergency-recover`.

### Planned Board A -> Board B Handover (Target-Board-Bound Zero Split-Brain Tombstone Proof)
1. **Pre-initialize replacement Board B & capture its hardware status JSON (`./board_b_status.json`)**:
   - On a brand-new empty replacement Board B, **first run `tz-admin-cli v25-init --tee ...` through `P5Sealed`** using an **independent admin key set** (distinct from Board A — see Cross-Board Governance Boundary below) to seal `VaultV5`, generate Board B's unique hardware-RNG Ed25519 `DeviceAttestKey` (during `BootSeal S2`) and `import_x25519_sk` (plus optional mode-`0600` `--pq-psk-file` or `--pq-psk-stdin`), and establish Board B's initial `epoch_lease` (default `--min-epoch 0 --max-epoch 100000`).
   - **Recommended (P0-2 typo-proof guard)**: Capture Board B's live status directly to a file on Board B (`tz-admin-cli v25-status --tee > ./board_b_status.json`) and transfer `./board_b_status.json` to the Board A operator workstation. Also run `tz-admin-cli v25-status --tee` on Board A to record `boot_state`, Board A's `device_attest_pk` (`<pk_A>`), Board B's `device_attest_pk` (`<pk_B>`), `import_x25519_pk`, `has_import_pq_psk`, and per-slot `handover_state` / `tombstoned`. *(Note: `v25-status --tee` does **not** return `epoch_lease`; record Board B's current `epoch_lease` lower bounds from your `v25-init` provisioning log — defaults `--min-epoch 0 --max-epoch 100000` — and any subsequent `v25-rotate-policy` ops logs, or query V4-compat `tz-admin-cli status --tee` when available.)*
2. **Atomically freeze & export from Board A bound to Board B (`--target-status-file ./board_b_status.json`)**:
   - **Target-board binding (`EIP-8559-TARGET-BIND-V1` 91 B, native `#13059` `attest_schema_version = "1"`, `profile = "optee-rpmb-v5"`)**: `v25-export-eip8559 --freeze-for-handover` **requires** `--target-status-file <path>` (recommended; verifies regular non-symlink file `<= 256 KiB`, `boot_state == "P5Sealed"`, required `storage_fault == null`, canonical `device_attest_pk`, and optional `init_id`) or `--target-device-pk <64-hex>` (or **both** for dual-channel verification with `0` SMC calls / `0` admin XMSS leaves on mismatch), and optionally accepts `--target-nonce <64-hex>` (non-zero 32-byte nonce; auto-generated via CSPRNG if omitted). Inside Secure World, the TA re-validates `target_nonce != 0`, RFC 8032 canonical `validate_ed25519_pk`, and `target_device_pk != source_device_pk`, then authoritatively derives `transfer_id = SHA-256(b"EIP-8559-TARGET-BIND-V1" || 0x00 || 0x0001 || target_device_pk(32) || target_nonce(32))` (all validation failures write `0` RPMB frames and leave Board A `P5Sealed`).
   - **Unified single/multi-slot whole-board atomic freeze (`k = 1..=48`) & F3 read-only `--reexport-frozen`**: `--freeze-for-handover` natively freezes **all** active (`!tombstoned`) slots (`1..=48`, sorted canonically by `xmss_pk` ascending) in one atomic two-phase commit (Phase A `V5_OBJ_FREEZE_BUNDLE` `TZF2` -> Phase B permanent `AnchorV5(gen == 0, ANCHOR_FLAG_REVOKED)` -> Phase C per-slot deterministic `EIP-8559-HANDOVER-V1` Ed25519 signatures). If the board is already in `F3(RevokedTombstone)` (e.g., after a host crash or persistence failure), run `tz-admin-cli v25-export-eip8559 --tee --reexport-frozen --out ./handover_v6.json` to recover the byte-identical `#13059` bundle via `CMD_GET_FROZEN_BUNDLE_V25` with **`0` RPMB writes**.
   - **Mandatory `--out`, checked `stderr` fallback, double-failure recovery & broken-`stderr` exit code `3`**: `--freeze-for-handover` requires `--out <path>`, runs a pre-SMC writability probe, and writes atomically (`0600` + `fsync`). If post-freeze disk persistence fails after Board A has committed `F3(RevokedTombstone)`, the CLI writes and flushes the framed JSON to `stderr`; on **double failure** (both disk and `stderr` fail), the CLI **first** directs the operator to recover the bundle read-only via `tz-admin-cli v25-export-eip8559 --reexport-frozen --out <path>` (and falls back to `v25-emergency-recover` only if Board A itself is permanently destroyed). All CLI subcommands enforce fail-closed RFC 3986 3-channel URL redaction (`diag.rs` / `diag_redact.rs`), panic-free broken-`stderr` runtime exit code `3` / `clap` exit code `2`, and `0600`-only `TZ_ADMIN_CLI_DIAG_LOG` checks.
   - **Non-frozen export & Builder rules**: Active-slot non-frozen export is refused by hardware (`PolicyViolation`); non-frozen export is permitted only on disabled (`tombstoned`) slots. Builder slots (`role == Builder`) cannot sign `BlockProposal`, `Attestation`, `PayloadAttestation`, `ProposerPreferences`, or self-built `ExecutionPayloadEnvelope` and always export/import empty `signed_blocks: []` and `signed_attestations: []`.
   ```bash
   # Recommended: pass Board B's captured status file directly (optionally add --target-device-pk for dual-channel cross-check)
   tz-admin-cli v25-export-eip8559 \
     --tee --freeze-for-handover \
     --target-status-file ./board_b_status.json \
     --target-device-pk 0x<board_b_device_attest_pk> \
     --out ./handover_board_v6.json \
     --signer 0:file:./admin0.json --signer 1:file:./admin1.json
   ```
   The emitted file uses native `ethereum/EIPs#13059` JSON `{metadata, data[]}` (`interchange_format_version: "6"`, `source_frozen: true`, `handover_attestation` with `attest_schema_version: "1"` and `profile: "optee-rpmb-v5"`, zero legacy `tz_handover` / `closed_intervals`) verified by `scripts/verify_eip8559_ext.py` and `leafcheck 0.6.0`. Legacy `tz_handover` / schema `2` files are strictly rejected by `v25-import-eip8559` before any SMC or admin XMSS leaf consumption.
3. **Provision replacement Board B (starts unconditionally `HandoverLocked`)**:
   - **Step 3a — Import encrypted validator seed (`v25-import-validator`)**: Validator slots require `--xmss-seed-file` and `--vrf-seed-file` (zero plaintext secret CLI flags; Builder slots omit `--vrf-seed-file`). Pruned slots (`--log-lifetime 0..=16`, default `8`) provision immediately into `HandoverLocked`; production `--log-lifetime 32` slots initialize a streaming ceremony and complete Steps 3b and 3c before unlocking.
     ```bash
     tz-admin-cli v25-import-validator \
       --tee --slot-id 0 --log-lifetime 32 --mode orbit --role validator \
       --expected-source-device-pk 0x<board_a_device_attest_pk> \
       --xmss-seed-file /run/secrets/validator_xmss_seed \
       --vrf-seed-file /run/secrets/validator_vrf_seed \
       --pq-psk-file /run/secrets/tz_v5_pq_psk \
       --signer 0:file:./board_b_admin0.json --signer 1:file:./board_b_admin1.json
     ```
   - **Step 3b — Production `b = 32` TA ceremony (`v25-finalize-tree` / `run_v25_ceremony_supervisor.sh`) & offline `.tzw5`/`.tzvr5` builder (`v25-build-witness`)**: Run `tz-admin-cli v25-finalize-tree --tee --slot-id 0 --out ./slot0.tzr5` (crash-resumable `.tzr5` journal with post-promotion read-only rebuild via `CMD_EXPORT_LEVEL10_ROOTS_V25` / `CMD_EXPORT_VRF_LEVEL10_ROOTS_V25`) or `optee/scripts/run_v25_ceremony_supervisor.sh`, then build sharded `544 B` `.tzw5` (and `.tzvr5` VRF) witness files offline via `tz-admin-cli v25-build-witness --tzr5 ./slot0.tzr5 --cache-dir /var/lib/tz-signer/witness-cache`. (Skip Steps 3b and 3c for pruned `--log-lifetime 0..=16` slots.)
   - **Step 3c — Promote finalized `b = 32` ceremony into `HandoverLocked`**:
     ```bash
     tz-admin-cli v25-promote \
       --tee --slot-id 0 \
       --signer 0:file:./board_b_admin0.json --signer 1:file:./board_b_admin1.json
     ```
     Run `tz-admin-cli v25-status --tee` and confirm Slot 0 is promoted in `HandoverLocked` state with pinned `expected_source_device_pk`. Until unlocked, Board B refuses all signing, export, and VRF entrypoints with `TaError::ValidatorHandoverLocked` (HTTP `403`).
4. **Verify target-bound tombstone & unlock Board B (`UnlockedByTombstone`)**:
   ```bash
   tz-admin-cli v25-import-eip8559 \
     --tee --all-slots --file ./handover_board_v6.json \
     --expected-source-device-pk 0x<board_a_device_attest_pk> \
     --require-tombstone --expect-all-locked-unlocked \
     --signer 0:file:./board_b_admin0.json --signer 1:file:./board_b_admin1.json
   ```
   CLI pre-checks validate the entire `#13059` batch (canonical sorting, per-row digests, shared fields, `target_binding.target_device_pk == local_device_pk`, and all target slot mappings) with `0` import SMCs before committing any slot. Inside Secure World, the TA verifies `transfer_id` against its own hardware `local_device_pk`, the 48-byte `AnchorV5` preimage, and the per-slot 64-byte `DeviceAttest` signature over `EIP-8559-HANDOVER-V1`. Any third **Board C** is cryptographically rejected (`0` RPMB writes, slot stays `HandoverLocked`).
5. **Provision `b = 32` `.tzw5` / `.tzvr5` witness cache (if applicable) & start `tz-signer-http`**:
   - **Scope**: Authenticated `544 B` `.tzw5` (XMSS) and `.tzvr5` (VRF) witness files are required **only for `--log-lifetime 32` (`2^32`) production trees** and are built offline via `tz-admin-cli v25-finalize-tree` + `tz-admin-cli v25-build-witness` into two-level sharded directories under `<cache-dir>/v25/` (and `<cache-dir>/v25_vrf/`). Pruned slots (`--log-lifetime 0..=16`) do **not** require witness files.
   - **Remote Signing API & exact HTTP `503` vs `400` witness semantics**: Under `--enable-v25-dev-routes`, `tz-signer-http` exposes `GET /api/v1/eth2/publicKeys?scheme=bls|leanxmss` and `POST /api/v1/eth2/sign/{identifier}` (40 B leanXMSS pubkey supporting all 6 Izar consensus duties + `VOLUNTARY_EXIT` + `PQ_VRF_PROOF`, `Accept: text/plain` & `application/json`, and automatic `b=32` leaf prediction + `.tzw5`/`.tzvr5` resolution). Missing or corrupt `.tzw5`/`.tzvr5` files are auto-evicted locally with **`0` SMC calls and `0` DPA strikes**, returning **HTTP `503 Service Unavailable`** (cold-start uncached requests with `require_witness: false` forward `None` to the TA -> `InvalidWitness` **HTTP `400`**).
   - If you ever merge an EIP-8559 history into an **already-unlocked active slot**, stop `tz-signer-http` first and pass `--confirm-signer-stopped` (plus `--allow-unfrozen-merge` when importing a non-frozen standard v6 file).

### Cross-Board Governance Boundary (`TZ-SIGNER-ADMIN-V6` Hardware-Bound Governance)
- **`TZ-SIGNER-ADMIN-V6` (delivered in `v0.6.0`)**: Every V5 governance digest inside Secure World binds `(device_attest_pk, init_id, gvr, chain_id, network_class, nonce, raw_action)`, cryptographically preventing cross-board replay of any admin command (including `EmergencySkipAheadRecoverV25`) even if admin keys are accidentally shared across boards, while persisting retired admin XMSS high-water marks across rotations (`MAX_RETIRED_ADMIN_XMSS_KEYS = 64`). Operators should still provision independent per-board admin key sets as defense-in-depth.
- **`Eip8559Import` & `ImportValidator`**: Bound to replacement board hardware `local_device_pk` (`EIP-8559-TARGET-BIND-V1` 91 B) and `import_x25519_pk` salt/AAD respectively.

### Dead-Board Disaster Recovery (No Source Tombstone Available)
Only when Board A is physically destroyed and permanently unrecoverable (note: if Board A is still reachable in `F3(RevokedTombstone)` after a host persistence failure, **always recover read-only via `v25-export-eip8559 --reexport-frozen --out <path>` first**), unlock a `HandoverLocked` slot via the independent M-of-N emergency channel (`UnlockedByEmergencySkip`; never unlocks tombstoned or 3-strike DPA-locked slots):

- On a brand-new empty Board B, complete `v25-init` through `P5Sealed` with Board B's independent admin key set, run `tz-admin-cli v25-status --tee` to confirm `boot_state`, `device_attest_pk`, `import_x25519_pk`, `has_import_pq_psk`, and per-slot `handover_state` / `tombstoned`, and determine Board B's current `epoch_lease` lower bounds from your `v25-init` provisioning record (defaults `--min-epoch 0 --max-epoch 100000`) and latest `v25-rotate-policy` ops log (or V4-compat `tz-admin-cli status --tee`, which exposes `epoch_lease`). Then run Step 3a (`v25-import-validator`) — plus Steps 3b (`run_v25_ceremony_supervisor.sh`) -> 3c (`v25-promote`) for production `b = 32` slots — so the slot is in `HandoverLocked` state before running `v25-emergency-recover`.
- **Monotonic `EpochLease` & per-slot burst reset (P1-4 / P1-7)**: `new_lease` (`--min-epoch`, `--max-epoch`) MUST be strictly non-decreasing against Board B's current global `epoch_lease` recorded from `v25-init` / `v25-rotate-policy` (`--min-epoch >= current_lease.min_epoch` and `--max-epoch >= current_lease.max_epoch`; default `v25-init` sets `max_epoch = 100000`), and recovery resets the intra-boot burst guard **only** for the recovered `--slot-id` (preserving burst anchors on all other active slots).

```bash
tz-admin-cli v25-emergency-recover \
  --tee --slot-id 0 \
  --skip-range 0:1023 \
  --min-epoch 20100 --max-epoch 100000 \
  --min-block-slot 643200 --min-source-epoch 20098 --min-target-epoch 20099 \
  --confirm-dead-board-no-tombstone \
  --signer 0:file:./board_b_admin0.json --signer 1:file:./board_b_admin1.json
```

### Mistyped `--target-device-pk` Recovery (Board A Frozen to Ghost Key, Frozen File Intact)
If `--freeze-for-handover` was accidentally run with a mistyped `--target-device-pk` (binding `transfer_id` to a valid Ed25519 "ghost key" that matches no real replacement board) instead of `--target-status-file ./board_b_status.json`, Board A is already permanently frozen in `F3(RevokedTombstone)` and Board B will reject `v25-import-eip8559 --require-tombstone` with `target_device_pk mismatch` / `PolicyViolation` (`0` RPMB writes). Because `./handover_slot0_v6.json` is intact and signed by Board A's hardware `DeviceAttestKey`, you do **not** lose slashing history — recover Board B deterministically via `v25-emergency-recover`:

1. **Confirm Board A is permanently `F3` & verify the frozen file offline**:
   - On Board A, run `tz-admin-cli v25-status --tee` and verify `"boot_state": "F3"` and `"storage_fault": "RevokedTombstone"` (proving Board A's RPMB anchor is permanently revoked and cannot sign again).
   - Verify `./handover_board_v6.json` offline with `scripts/verify_eip8559_ext.py` and `leafcheck 0.6.0` (`attest_schema_version == "1"`, `profile == "optee-rpmb-v5"`, `source_frozen == true`, 48 B `revocation_receipt` preimage, and 64 B Ed25519 `handover_attestation_sig` under Board A's `source_device_id`), proving `used_leaf_ranges`, `signed_blocks`, and `signed_attestations` reflect Board A's complete final history.
2. **Extract exact fields aligned with TA `v5_recovery.rs` invariants**:
   - **`used_leaf_ranges` -> `--skip-range FIRST:LAST`** (`1..=16` inclusive ranges, `first <= last < 2^log_lifetime`): `execute_emergency_skip_ahead_v5` (`validate_skip_coverage`) requires the normalized union to include a **0-based contiguous prefix** `(0, prefix_end)` with `prefix_end >= 1` (covering leaf `0` through all used leaves in `used_leaf_ranges`). For `Mode::Fixed` with `--log-lifetime 32` and `min_epoch >= 1`, the ranges MUST also cover the attestation window `[ATT, ATT + min_epoch - 1]` and slot window `[SLOT, SLOT + min_epoch * slots_per_epoch * 8 - 1]`.
   - **`EpochLease` (`--min-epoch`, `--max-epoch`)**: MUST be non-decreasing against Board B's current `epoch_lease` (`min_epoch >= current_min_epoch`, `max_epoch >= current_max_epoch`; default `v25-init` sets `max_epoch = 100000`). Because Board B's imported `HandoverLocked` slot pins `expected_source_device_pk`, `v5_recovery.rs` enforces **`--min-epoch >= 1`**.
   - **`signed_blocks` & `signed_attestations` (Validator vs. Builder)**:
     - **Validator role**: `v5_recovery.rs` **requires** `--min-block-slot`, `--min-source-epoch`, and `--min-target-epoch` (valid FFG pair `source < target` or `(0, 0)`), and for `min_epoch >= 1` enforces `--min-block-slot >= min_epoch * slots_per_epoch - 1` and `--min-target-epoch >= min_epoch - 1`, while staying `>=` the maxima exported in `signed_blocks` and `signed_attestations`.
     - **Builder role**: `v5_recovery.rs` **forbids** `--min-block-slot`, `--min-source-epoch`, and `--min-target-epoch` (omit all three flags; Builder exports have `signed_blocks: []` and `signed_attestations: []`).
3. **Extract via `jq`, execute `v25-emergency-recover`, and verify `UnlockedByEmergencySkip`**:
   ```bash
   FROZEN=./handover_slot0_v6.json
   SPE=32                     # mainnet / Hoodi slots_per_epoch (8 for minimal)
   CUR_MAX_EPOCH=100000       # Board B current epoch_lease.max_epoch (v25-init default)

   # Extract inclusive FIRST:LAST ranges (ensure 0:0 or wider 0-based prefix is included)
   mapfile -t SKIP_ARGS < <(
     jq -r '.data[0].used_leaf_ranges[] | "--skip-range", "\(.first):\(.last)"' "$FROZEN"
   )
   MAX_BLK=$(jq -r '([.data[0].signed_blocks[].slot | tonumber] | max) // 0' "$FROZEN")
   MAX_SRC=$(jq -r '([.data[0].signed_attestations[].source_epoch | tonumber] | max) // 0' "$FROZEN")
   MAX_TGT=$(jq -r '([.data[0].signed_attestations[].target_epoch | tonumber] | max) // 0' "$FROZEN")

   # Choose MIN_EPOCH >= 1 strictly past exported block & attestation watermarks
   MIN_EPOCH=$(( (MAX_BLK / SPE) + 1 ))
   (( MAX_TGT + 1 > MIN_EPOCH )) && MIN_EPOCH=$(( MAX_TGT + 1 ))
   (( MIN_EPOCH < 1 )) && MIN_EPOCH=1
   MIN_BLK_FLOOR=$(( MIN_EPOCH * SPE - 1 ))
   (( MAX_BLK > MIN_BLK_FLOOR )) && MIN_BLK=$MAX_BLK || MIN_BLK=$MIN_BLK_FLOOR
   MIN_TGT_FLOOR=$(( MIN_EPOCH - 1 ))
   (( MAX_TGT > MIN_TGT_FLOOR )) && MIN_TGT=$MAX_TGT || MIN_TGT=$MIN_TGT_FLOOR
   MIN_SRC=$MAX_SRC
   if (( MIN_TGT > 0 && MIN_SRC >= MIN_TGT )); then MIN_SRC=$(( MIN_TGT - 1 )); fi

   # Validator role (for Builder role, omit --min-block-slot / --min-source-epoch / --min-target-epoch):
   tz-admin-cli v25-emergency-recover \
     --tee --slot-id 0 \
     "${SKIP_ARGS[@]}" \
     --min-epoch "$MIN_EPOCH" --max-epoch "$CUR_MAX_EPOCH" \
     --min-block-slot "$MIN_BLK" \
     --min-source-epoch "$MIN_SRC" --min-target-epoch "$MIN_TGT" \
     --confirm-dead-board-no-tombstone \
     --signer 0:file:./board_b_admin0.json --signer 1:file:./board_b_admin1.json

   # Confirm post-recovery unlock state on Board B:
   tz-admin-cli v25-status --tee | jq '.slots[] | select(.slot_id == 0) | {slot_id, handover_state, next_leaf, tombstoned}'
   # Expect: "handover_state": "UnlockedByEmergencySkip", "tombstoned": false
   ```

### Verification Boundary (Host vs. OS Subprocess vs. Live QEMU OP-TEE)
- **`v25_round3_cli` & `v25_target_board_binding_cli` / `v5_target_board_binding`** (`crates/tz-admin-cli/tests/v25_round3_cli.rs`, `crates/tz-admin-cli/tests/v25_target_board_binding_cli.rs`, `crates/tz-signer-core/tests/v5_target_board_binding.rs`): Host-level end-to-end and fault-injection tests exercising empty-board default-parameter (`--max-epoch 100000`) handover, emergency recovery, target-board-bound export/import & Board C 3-shot replay rejection, and **post-hardware-freeze double failure** (file write fail + `stderr` write/flush fail -> `F3(RevokedTombstone)` + `v25-emergency-recover`) (`tz-admin-cli` -> `SignerEngine` backed by in-memory `MemoryStorage`).
- **`v25_round4_cli_proc`, `v25_round5_cli_proc`, `v25_round6_cli_proc` & `v25_round7_cli_proc`** (`crates/tz-admin-cli/tests/v25_round4_cli_proc.rs`, `crates/tz-admin-cli/tests/v25_round5_cli_proc.rs`, `crates/tz-admin-cli/tests/v25_round6_cli_proc.rs`, `crates/tz-admin-cli/tests/v25_round7_cli_proc.rs`): Real OS subprocess + companion in-process unit tests covering OS-level broken-`stderr` fallback (`std::io::pipe()` -> runtime exit code **`3`** + structured `stdout` / `TZ_ADMIN_CLI_DIAG_LOG` diagnostics), fail-closed RFC 3986 3-channel URL credential/query/matrix/fragment redaction (`sanitize_url_arg` + whitespace-token `redact_urls_in_text` without `;`/`,` stop chars into single canonical mathematically idempotent `<redacted-url>` covering apostrophe `'`, schemeless URLs, and digit-leading schemes `1http://`/`99://`, verified with exact `assert_eq!` assertions across `v25_round6_cli_proc` `4` variants × `3` channels = `12` spawns and `v25_round7_cli_proc` `7` `--http-url` variants × `3` channels = `21` spawns + `3` `clap` usage-error variants × `3` channels = `9` spawns), dedicated `clap` usage classification (`error_code=cli_usage_error category=cli_usage`, exit **`2`**, never misclassified as `handover_freeze_persist_failed`/`recovery_required`), paired control vs broken-`stderr` `skip-ahead-recover` checked warning (`write_stderr_line_checked` aborting BEFORE `CMD_ADMIN`, `0` panic, exit **`3`**), and `TZ_ADMIN_CLI_DIAG_LOG` permission/symlink boundaries (**`0o600` allowed**, `0o644`/symlinks rejected with `0` bytes appended: Unix `O_NOFOLLOW`+`is_file()`+`(mode & 0o077) == 0`, Linux `/proc/self` UID match, non-Unix `!is_symlink() && is_file()`). Exact breakdown: `v25_round4_cli_proc`: default `4` (`3` subprocess [`2` broken-`stderr`, `1` intact-`stderr`] + `1` unit), `experimental-suites`/`v25-dev-unlocked` `5` (`4` subprocess [`3` broken-`stderr`, `1` intact-`stderr`] + `1` unit); `v25_round5_cli_proc`: Windows `7` (`5` subprocess [`4` broken-`stderr`, `1` intact-`stderr`] + `2` unit), Unix/Linux `8` (`6` subprocess [`5` broken-`stderr` incl. `#[cfg(unix)]` `0o644`/symlink rejected + `0o600` allowed test, `1` intact-`stderr`] + `2` unit); `v25_round6_cli_proc`: default `5` (`3` subprocess [`1` exact-`assert_eq!` 4-variant x 3-channel URL redaction + `1` broken-`stderr` `skip-ahead-recover` + `1` intact-`stderr` control] + `2` unit), `experimental-suites`/`v25-dev-unlocked` `6` (`4` subprocess [adds broken-`stderr` `v25-emergency-recover` missing-args `clap` exit-`2` `cli_usage` test] + `2` unit); `v25_round7_cli_proc`: all 3 profiles `3/3/3` (`2` subprocess [7 `--http-url` edge variants × 3 channels = 21 exact-`assert_eq!` spawns + 3 `clap` usage-error URL variants × 3 channels = 9 exact-`assert_eq!` spawns] + `1` mathematical idempotence & `sanitize_url_arg` unit); combined default `19` Win / `20` Unix (`13`/`14` subprocess, `6` unit), experimental/dev `21` Win / `22` Unix (`15`/`16` subprocess, `6` unit).
- **Live QEMU ARMv8 OP-TEE `4.11.0` + Emulated RPMB**: End-to-end Secure World (`S-EL0`) `/dev/tee0` execution in QEMU ARMv8 running real OP-TEE OS `4.11.0` TA calls over **file-backed emulated RPMB (`RPMB_EMU=1`, see `optee/Dockerfile:71, 106`, `CFG_RPMB_FS=y`, `CFG_REE_FS=n`)** — explicitly distinct from physical silicon / physical hardware eMMC RPMB — is verified on `v0.5.0-rc.3` by the isolated Live QEMU acceptance suite (`optee/scripts/verify_v5_p0_qemu.sh`, Phase `1a..3e` + `v5-board-b-preinit` + `v5-board-c-replay` 3-shot hardware replay rejection + resumed Board B handover & cold reboot + bidirectional F4, `729s`, `exit 0`; physical silicon eMMC RPMB remains out-of-scope for host/QEMU CI).
