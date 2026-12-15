# Threat Model: `tz-eth-signer`

> [!WARNING]
> **DEPRECATED (Phase-0 BLS-Only — Scheduled for Replacement)**: This threat model covers only the superseded Phase-0 BLS-only architecture (`legacy/v1-bls/`, `v0.1.0-phase0`). Under Lido RFP #12209 Amendment 1 (`leanXMSS` + VRF), it is superseded by **[`docs/ARCHITECTURE_V4.md`](ARCHITECTURE_V4.md)** and will be replaced by the V4 Threat Model before merging to `main`.

Scope: `tz-signer-wire`, `tz-signer-core`, `tz-signer-ta` (OP-TEE S-EL0), `tz-signer-http` (Web3Signer v1.4.0 daemon with native `rustls` mTLS), `tz-admin-cli` (offline M-of-N, ERC-2335, `/dev/tee0` CLI), and the OP-TEE / eMMC RPMB storage stack.

Status: Phase-0 verified on QEMU ARMv8 + OP-TEE 4.11.0 + persistent virtual RPMB and a live 3-CL Electra devnet; Phase-1 targets physical 64-bit TrustZone boards with fused Secure Boot and hardware eMMC RPMB.

## 1. Security Goals

`tz-eth-signer` keeps Ethereum validator BLS12-381 keys, SSZ signing-root derivation, EIP-3076 slashing state, and policy locks inside an Arm TrustZone OP-TEE Trusted Application (`tz-signer-ta`) backed by eMMC RPMB.

| Property | Under Compromised Normal World `root` | Mechanism |
| :--- | :--- | :--- |
| Key confidentiality | Guaranteed (Phase-1 silicon) / Enforced architecturally (Phase-0 QEMU) | S-EL0 `TEE_GenerateRandom` or E2E AEAD import; cold RPMB vault (`tz_signer_vault_v2`); zeroized on drop. |
| Zero slashable signatures | Guaranteed | In-TA SSZ `compute_signing_root`, EIP-3076 minimal rules, write-ahead RPMB commit (`tz_signer_swm_v2`) before `blst`, tombstones. |
| Anti-rollback | Guaranteed (hardware eMMC RPMB on Phase-1; virtual RPMB in Phase-0) | `TEE_STORAGE_PRIVATE_RPMB` only (`CFG_REE_FS=n`), HMAC-SHA256 + `write_counter`, `CFG_TA_VERSION_DB_RPMB=y` + offline `TA_SIGN_KEY`. |
| Policy locks | Guaranteed on supported types (§6.1) | Sealed in `tz_signer_vault_v2`; M-of-N Ed25519 `CMD_ADMIN` + `admin_nonce`; HTTP admin off by default. |
| Liveness / anti-DoS | Explicit non-goal | Host `root` controls network, daemons, power, and future-dated request submission. |

## 2. Trust Boundary & TCB

```text
UNTRUSTED NORMAL WORLD (REE Linux EL0/EL1: root, kernel, disk, wall clock)
  CL Validator Clients --(HTTPS mTLS v1.4.0)--> tz-signer-http (Group Commit)
  tz-admin-cli --tee   --(local /dev/tee0)----> libteec + TEE driver + tee-supplicant
=================================== SMC (TF-A EL3 / TZASC) ===================================
TRUSTED SECURE WORLD (TF-A + OP-TEE OS 4.11.0 + tz-signer-ta S-EL0 #![no_std])
  SHM single copy-in -> binary wire decode -> SSZ signing_root (18 types)
  -> policy locks -> EIP-3076 check -> atomic PrivateRpmb commit -> blst 0.3.17 POP sign
============================= HMAC-SHA256 Authenticated Frames ===============================
HARDWARE eMMC RPMB (256-bit HUK-derived auth key, monotonic write_counter)
```

### 2.1 Trusted Computing Base & Closed Vendor Blobs

| Component | Level | License / Source | Role |
| :--- | :--- | :--- | :--- |
| `tz-signer-{wire,core,ta}` | S-EL0 | Open (`MIT OR Apache-2.0`); `blst 0.3.17` (`Apache-2.0`); 65 TA / 105 workspace permissive crates | Wire decode, SSZ roots, EIP-3076 DB, M-of-N admin & policy checks, AEAD import, `SignPreSignedExit`, BLS sign. |
| OP-TEE OS `4.11.0+` | S-EL1 | Open (`BSD-2-Clause`) | Isolation, TA signature & version check, RPMB FS (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`). |
| Trusted Firmware-A | EL3/S-EL1 | Open (`BSD-3-Clause`) | Secure Boot verification, TZASC/TZPC setup, world switching. |
| `STM32MP257F-DK` vendor blobs | ROM/BL2/eMMC | Closed (no NDA) | Mask BootROM (BSEC OTP PKH), Synopsys `lpddr4_pmu_train.bin` (`stm32-ddr-phy-binary`, early BL2), eMMC 5.1 FW. Wi-Fi/BT disabled/excluded. Host tool: `STM32_SigningTool` (free, no NDA). |
| `i.MX 8M Plus` (`phyBOARD-Pollux` / `Verdin`) vendor blobs | ROM/SPL/eMMC | Closed (click-through EULA) | Mask BootROM (HABv4 `SRK_HASH`), 4 Synopsys blobs (`lpddr4_pmu_train_{1d,2d}_{imem,dmem}.bin` in SPL), eMMC 5.1 FW. HDMI/DP/SDMA excluded. Host tool: `IMX_CST_TOOL_NEW` (CST v4.x). |
| `FRDM-IMX93` (secondary) | ROM/ELE/SPL/eMMC | Closed (larger TCB) | Same BootROM + LPDDR4 + eMMC FW, plus closed EdgeLock Enclave FW (`mx93a1-ahab-container.img`). |

### 2.2 Untrusted Components

Untrusted for key confidentiality and slashing safety: Normal World Linux kernel, root user, systemd, filesystems (`/data/tee`, rootfs), wall clock (`CLOCK_REALTIME` / NTP), `tz-signer-http`, `tee-supplicant` + `/dev/mmcblk0rpmb` driver (relay only; cannot forge HMACs or rewind `write_counter`), and Consensus Layer clients / beacon nodes.

## 3. Adversary Model

We model a full Normal World host compromise with:
1. Linux `root` / kernel execution, arbitrary `libteec` payloads, and concurrent REE Shared Memory (`SHM`) mutation during TA execution (TOCTOU double-fetch).
2. Read/write/snapshot access to rootfs, `/data/tee`, and eMMC user-data, plus cold reboot after disk rollback or RPMB frame replay.
3. Arbitrary forward or backward manipulation of host wall-clock time.
4. Malicious or desynced CL clients sending double proposals, double/surround votes, tampered `signingRoot`, wrong GVR, disallowed `fee_recipient` / `gas_limit`, or unauthorized `VOLUNTARY_EXIT` / `DEPOSIT`.
5. Intra-batch attacks (duplicate pubkeys, conflicting duties in one `CMD_SIGN_BATCH`, partial commit failures, or cross-validator response confusion).
6. TA binary downgrade on disk using an older signed TA binary.

## 4. Cryptographic & State Invariants

1. **I1: Key Isolation & Encrypted Import**: BLS12-381 secret keys are generated inside S-EL0 (`TEE_GenerateRandom`) or imported E2E-encrypted (`ImportEncryptedKey`), sealed in `tz_signer_vault_v2`, never serialized on slot signing, and zeroized on drop (`blst 0.3.17`, POP ciphersuite). `CMD_INIT` generates a non-exportable X25519 keypair and publishes `import_pubkey: [u8; 32]`; offline import derives a 32B key + 12B nonce via `HKDF-SHA256(shared, salt = gvr || ta_import_pubkey || eph_pk, info = "TZ-SIGNER-IMPORT-V1")` and seals the 32B scalar with ChaCha20-Poly1305 (AAD binds domain, `gvr`, `admin_nonce`, and both pubkeys). The TA rejects non-contributory X25519 outputs, checks AEAD before parsing, and zeroizes intermediates; no plaintext import exists. Because `CMD_INIT` is one-time TOFU (`AlreadyInitialized` thereafter), run `tz-admin-cli init --tee` locally over `/dev/tee0` in trusted staging and verify `import_pubkey`, `admin_threshold`, and `admin_set_hash` against Secure World UART1 (`[tz-signer-ta] CMD_INIT OK ...`) before encrypting any key. `tz-admin-cli` rejects CLI `argv` secrets, caps ERC-2335 `scrypt` at 512 MiB, and writes sensitive files atomically with mode `0600`.

2. **I2: In-Boundary SSZ Signing Root**: The TA never blind-signs host hashes. `tz-signer-http` decodes JSON into canonical binary fields (`tz-signer-wire`) for all 18 `remote-signing-api` v1.4.0 types (Phase0..Gloas). `tz-signer-core` checks SSZ bounds (Electra/Fulu/Gloas `committee_bits` and bitlist limits), derives `hash_tree_root`, `compute_domain` (zero-GVR on `DEPOSIT`, `VALIDATOR_REGISTRATION`, `BUILDER_REQUEST_AUTH`; EIP-7044 Capella clamping on `VOLUNTARY_EXIT`), and `compute_signing_root`; any mismatch with optional `expected_signing_root` returns `400`. Always pin `capella_fork_version` at `CMD_INIT`:
   - Mainnet: `gvr = 0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95`, `gfv = 0x00000000`, `capella_fork_version = 0x03000000`.
   - Hoodi: `gvr = 0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f`, `gfv = 0x10000910`, `capella_fork_version = 0x40000910`.

3. **I3: Write-Ahead 3-Object Atomic RPMB Persistence**: `TEE_STORAGE_PRIVATE_RPMB` (`CFG_REE_FS=n`, zero REE fallback) stores three objects: `tz_signer_vault_v2` (cold, self-delimiting `payload_len` + SHA-256: genesis metadata, admin policy, `admin_nonce`, X25519 key, `PolicyConfig`, BLS keys; written only on `CMD_INIT`/`CMD_ADMIN`), `tz_signer_sdir_v2` (append-only 48B pubkey table, max `4,096` records), and `tz_signer_swm_v2` (hot 25B packed watermarks, `3,273 B` at 128 validators, the only object written on `CMD_SIGN_BATCH`). Because OP-TEE 4.11.0 `TEE_CreatePersistentObject(..., OVERWRITE)` executes two separate RPMB writes (delete live FAT entry, then rename `.tmp`), `tz-signer-ta` uses `OVERWRITE` only on initial `ItemNotFound` creation and updates existing objects via `open + seek(0) + write()` (single 256B atomic FAT flip, zero delete window, ~26% fewer hot frames) with best-effort `truncate()` and 16 KiB chunked reads. `dispatch_command_bounded` checks `p1_out.buffer_len()` before any write so `TEE_ERROR_SHORT_BUFFER` cannot burn nonces or watermarks. Write order: `CMD_INIT` writes `sdir -> swm -> vault`; `CMD_SIGN_BATCH` commits `swm` before any `blst` call and returns zero signatures on commit failure; `DisableKey` / `ImportSlashingInterchange` commit `swm` and sync RAM first (fail-closed `Faulted` on reload failure) before committing `vault`.

4. **I4: Tombstone Monotonicity**: `DisableKey` deletes the active BLS secret key from `vault` while permanently retaining its watermark tombstone in `swm`. Re-importing any pubkey takes `max(existing_tombstone, imported_watermark)`.

5. **I5: Pre-Decode M-of-N Admin Governance & Policy Locks**: Mutations require `CMD_ADMIN` signed by `>= threshold` distinct Ed25519 keys (`1 <= M <= N <= 7`). Before decoding or allocating `AdminAction`, `split_framed_admin_envelope` + `verify_admin_raw` check `nonce == stored_admin_nonce + 1`, quorum, distinct signer indices (bitmask), and RFC 8032 Ed25519 over stack-hashed `SHA256("TZ-SIGNER-ADMIN-V3" || gvr || nonce || raw_action_bytes)`. `tz-admin-cli inspect-bundle` / `sign-bundle` verify `version == 3`, domain, and digest, printing decoded fields from `raw_action_hex` to `stderr`. `RotateAdminSet` rejects invalid thresholds, `> 7` signers, duplicates, and weak torsion keys (`!vk.is_weak()`); `RotateImportKey` regenerates the S-EL0 X25519 key. `SignPreSignedExit` signs an EIP-7044 `SignedVoluntaryExit` under M-of-N quorum while HTTP `VOLUNTARY_EXIT` stays locked (`403`), requiring active key, locked GVR, pinned `capella_fork_version.is_some()`, buffer check, and durable `vault` commit before signing. `DEPOSIT` is disabled by default (`allow_deposit = false`); when enabled in staging, the TA enforces `deposit.genesis_fork_version == locked_gfv` and `deposit.pubkey == item.pubkey` (and `validator_registration.pubkey == item.pubkey`).

6. **I6: Single-Instance TA & Anti-TOCTOU**: `tz-signer-ta` builds with `TA_FLAG_SINGLE_INSTANCE` and copies the entire REE SHM input buffer into Secure RAM once before reading any byte.

## 5. Slashing Vectors (`@Zealynx`-Style Review)

1. **Disk / Flash Snapshot Rollback**: Restoring `/data/tee` or rootfs cannot rewind state because all keys, watermarks, tombstones, policy, and `admin_nonce` live solely in `TEE_STORAGE_PRIVATE_RPMB`, protected by HUK-derived HMAC-SHA256 frames and hardware `write_counter`. `CFG_TA_VERSION_DB_RPMB=y` prevents TA binary downgrades.
2. **Split-Store / Active Clone**:
   - TA-generated keys on Phase-1 silicon are sealed to one SoC HUK + eMMC RPMB partition; cloning rootfs, TA binary, or eMMC onto another board fails decryption and authentication.
   - **External backup caveat**: Loading the same external EIP-2335 backup onto two live physical boards (or running a software signer concurrently) can still cause split-brain slashing across independent machines. Prefer TA-generated keys where DR permits; otherwise enforce the single-active-instance runbook in §6.6.
3. **Host Clock Manipulation**: `tz-signer-core` never reads `CLOCK_REALTIME`; EIP-3076 operates strictly on protocol `slot`, `source.epoch`, and `target.epoch`.
4. **Group Commit Misrouting**: `tz-signer-http` binds each queued item 1:1 to a oneshot reply channel (`batch[i] <-> reply_tx[i]`), capped at `max_batch_size <= 64` and bounded queue depth. Even a malicious host swapping signatures across keys would fail BLS verification under the wrong pubkey rather than slash.

## 6. Boundaries, Hardware Requirements & Non-Goals

### 6.1 `BLOCK_V2` Header-Only `fee_recipient` Caveat

In `remote-signing-api` v1.4.0, `BLOCK_V2` (Bellatrix..Gloas) supplies only a 112-byte `BeaconBlockHeader` (`body_root` hash), so `tz-signer-ta` cannot inspect `fee_recipient` or `gas_limit` on local non-builder proposals.

TA policy lock scope:
- `fee_recipient` allowlist & `max_gas_limit`: `VALIDATOR_REGISTRATION`, `PROPOSER_PREFERENCES`, `EXECUTION_PAYLOAD_BID`, `EXECUTION_PAYLOAD_ENVELOPE`.
- `allow_voluntary_exit` (default `false`): `VOLUNTARY_EXIT` (EIP-7044 Capella clamping).
- `allow_deposit` (default `false`) + `gfv`/`pubkey` binding: `DEPOSIT`.

For local non-builder blocks, `fee_recipient` relies on CL/EL configuration today. Nimbus already ships a `Verifying Web3Signer` (`proofs`) extension on `BLOCK_V2` carrying SSZ Merkle multiproofs into `body_root`; `tz-signer-http` ignores extra `proofs` in Phase-0, and verifying them in S-EL0 is a Phase-1 item.

### 6.2 Phase-0 QEMU vs. Phase-1 Silicon

Phase-0 QEMU proves real AArch64 `tz-signer-ta` in OP-TEE 4.11.0 (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y`), `PrivateRpmb` atomic in-place writes, HMAC-SHA256 + `write_counter` persistence across cold reboots, guest `/data/tee` rollback rejection, and ARMv8 `blst 0.3.17`. It does **not** protect against host-hypervisor snapshots of the virtual RPMB file or provide fused HUK silicon (QEMU sets dev flags `CFG_RPMB_WRITE_KEY=y` and `CFG_RPMB_TESTKEY=y`).

**Verified Phase-1 Board Shortlist**:
- Disqualified: `STM32MP135F-DK` and `STM32MP157C-DK2` (microSD-only, 0 B eMMC RPMB, 32-bit Armv7-A). Official NXP EVKs (`8MMINILPD4-EVKB` / `8MPLUSLPD4-EVK`, $630-$840) work but are overpriced.
- **Board #1 (Solo / CSM)**: `STM32MP257F-DK` (`MB1605`, ~$103 board / ~$135 BOM), dual Cortex-A35 @ 1.5 GHz, 4 GB LPDDR4, 8 GB eMMC 5.1 (**512 KiB RPMB**), mainline OP-TEE (`PLATFORM=stm32mp2`), SAES DHUK, BSEC OTP Secure Boot (`STM32_SigningTool`, no NDA). Safe limit: `<= 1,024` active keys / `<= 2,048` total records; disable onboard Wi-Fi/BT.
- **Board #2 (Institutional / Curated)**: `PHYTEC phyBOARD-Pollux` (~$150-$240) or `Toradex Verdin iMX8M Plus + Mallow` (~$300-$450), quad Cortex-A53 @ 1.8 GHz, **4 MiB RPMB** (full `1,024` keys / `4,096` records), mainline OP-TEE (`CFG_NXP_CAAM=y`), HABv4 Secure Boot (`IMX_CST_TOOL_NEW`). Secondary: `NXP FRDM-IMX93` (~$100-$120, 4 MiB RPMB, larger closed TCB due to ELE FW).

**Mandatory Silicon Hardening**:
1. Fuse Hardware Secure Boot (STM32MP2 BSEC OTP PKH or NXP HABv4 OCOTP SRK) signing TF-A + OP-TEE OS + TA.
2. **NXP i.MX 8M fuse-ordering rule**: CAAM returns a non-unique dev key while HABv4 is OPEN. Close and verify HABv4 **before** OTP-programming the eMMC RPMB key; reversing this permanently burns a non-unique key into eMMC.
3. Replace OP-TEE's `default_ta.pem` with an offline/HSM RSA-4096 `TA_SIGN_KEY` (`TA_PUBLIC_KEY` baked into OP-TEE OS).
4. After factory RPMB key provisioning, build OP-TEE OS with `CFG_RPMB_TESTKEY=n`, `CFG_RPMB_WRITE_KEY=n`, `CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y`, and `optee_client` with `RPMB_EMU=0`.
5. Sign release TAs with monotonic `TA_VERSION >= 1` (`--locked --remap-path-prefix`, `SOURCE_DATE_EPOCH`), lock JTAG/SWD fuses, and keep `--enable-admin-http` OFF.

### 6.3 OP-TEE 4.11.0 RPMB Capacity & Endurance

OP-TEE `tee_rpmb_fs.c` allocates contiguous 256B blocks from top (`TEE_MM_POOL_HI_ALLOC`) with ~2.25 KiB fixed overhead and 24B per object. Copy-on-write (`open + seek(0) + write()`) needs free contiguous space equal to the updated object before the single-sector atomic FAT flip.

| Active / Total Records | `vault` | `sdir` | `swm` | Resting | CoW Peak (Clean / Frag) | 128 KiB | 512 KiB (`STM32MP257F`) | 4 MiB (`i.MX8MP`) |
| :--- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| 128 / 128 | 11.50 KiB | 6.25 KiB | 3.50 KiB | 23.50 KiB | 35.00 / 44.75 KiB | PASS | PASS | PASS |
| 1,024 / 1,024 | 81.50 KiB | 48.25 KiB | 25.25 KiB | 157.25 KiB | 238.75 / 312.25 KiB | NO_SPACE | PASS | PASS |
| 1,024 / 2,048 | 81.50 KiB | 96.25 KiB | 50.25 KiB | 230.25 KiB | 326.50 / 425.00 KiB | NO_SPACE | PASS | PASS |
| 1,024 / 4,096 | 81.50 KiB | 192.25 KiB | 100.25 KiB | 376.25 KiB | 568.50 / 668.75 KiB | NO_SPACE | NO_SPACE | PASS |

Enable `CFG_CORE_DYN_SHM=y` on production OP-TEE builds for large interchange imports.

Monolithic single-commit writes `87` frames x `128` = `11,136` frames/slot. With the 3-object split + atomic in-place write + Group Commit, 128 validators write `3,273 B` (`14.0` RPMB frames/commit): `3` commits / `42` frames peak (`42.67x` vs split single-commit `1,792`; `265.1x` vs monolithic `11,136`) and `6.33` commits / `88.67` frames 3-slot mean (~22k-46k commits/day -> multi-year industrial pSLC/SLC eMMC endurance).

*Analytical hardware estimate (not yet measured on silicon)*: Cortex-A35/A53 (`blst` ~1-2 ms/sig) + eMMC 5.1 RPMB (~10-35 ms/write x 3) projects ~0.25-0.50 s/slot for 128 validators (vs QEMU TCG `4.91 s` mean / `3.93 s` peak).

### 6.4 Network, mTLS & HTTP Status Codes

Stock CL clients run on an x86_64 host connected over a private Ethernet / USB-Ethernet link:
- `tz-signer-http` embeds `rustls 0.23` (`ring`) native mTLS (`--tls-cert`, `--tls-key`, `--tls-client-ca`, PEM zeroization, Slowloris deadline), defaulting to `127.0.0.1:9000` with `--enable-admin-http` OFF (`404` on `/api/v1/tz/{init,admin,status}`). Non-loopback binds fail closed without mTLS unless dev-only `--allow-insecure-remote-http` is set.
- Read-only `GET /metrics` (Prometheus) and `GET /api/v1/tz/stats` opt in separately via `--enable-metrics`.
- Lighthouse and Teku connect directly over PKCS#12 mTLS; Prysm, Nimbus, and Lodestar use a CL-host loopback `nginx` mTLS sidecar ([`OPERATOR_GUIDE.md`](./OPERATOR_GUIDE.md) §0.3). Terminating TLS in the REE does not weaken key isolation or slashing safety; it blocks LAN watermark-poisoning DoS.
- **3-CL Scope**: Phase-0 verified Lighthouse `v8.3.3`, Prysm `v7.4.0`, and Nimbus `v26.12.0` on a live Electra devnet; Phase-1 adds 7-day Curated + 30-day Hoodi hardware soaks including Teku and Lodestar.
- **Extra HTTP Codes**: Beyond `200`/`400`/`404`/`412`/`500`, the daemon returns `403` (policy/GVR lock), `405` (wrong method), `503` (queue/conn cap), and `504` (signing timeout; if RPMB still commits, a CL retry receives `412` safely; keep `--sign-timeout-secs` high, default `300s`).

### 6.5 Explicit Non-Goals

- **Liveness / Watermark Poisoning under Host Root**: Compromised `root` can drop packets, kill daemons, power off the board, or send valid future-dated requests (e.g. `target_epoch = 10_000_000_000`) that advance RPMB watermarks and cause legitimate duties to fail with `412` (offline penalties, never slashing).
- **Physical Invasive & Side-Channel Attacks**: Decapping, FIB probing, voltage/clock/EM fault injection, and novel microarchitectural speculative-execution attacks are out of scope beyond constant-time `blst`, zeroization, and upstream TF-A/OP-TEE mitigations.

### 6.6 Disaster Recovery: Model A vs. Model B

| Custody Model | Anti-Clone | On Permanent Board / eMMC Death | Required Mitigation |
| :--- | :--- | :--- | :--- |
| **Model A (`GenerateKey`)** | Strongest (bound to one HUK + eMMC) | Signing key destroyed; accrues offline penalties until exited. | EIP-7002 triggerable exit (Lido: Withdrawal Vault / Triggerable Withdrawals Gateway) and/or Day-1 M-of-N pre-signed EIP-7044 exit (`tz-admin-cli sign-presigned-exit --tee`, Lido `validator-ejector` compatible). |
| **Model B (`ImportEncryptedKey` + Offline EIP-2335)** | Bounded by offline backup custody | Zero-exit swap to cold spare. | Enforce single-active-instance runbook below; never run overlapping keys on two boards. |

- **Live Migration (Board A -> Board B)**: Stop CLs -> `DisableKey` on Board A -> M-of-N `tz-admin-cli export-slashing ... --tee --json-out slashing_export.json` -> wait `>= 2` finalized epochs -> `import-slashing` on Board B **before** `import-eip2335` -> verify `412` on historical epochs -> reconnect CLs.
- **Dead-Board Replacement (Model B Only)**: Physically destroy dead Board A's eMMC -> wait `>= 2` finalized epochs past last on-chain duty -> synthesize conservative EIP-3076 v5 floor (`slot = head_slot + 64`, `source_epoch = current_epoch + 2`, `target_epoch = current_epoch + 3`) -> `import-slashing` FIRST on Board B, then `import-eip2335` (UART1-verified `import_pubkey`) -> verify `412` before enabling live signing. See [`OPERATOR_GUIDE.md`](./OPERATOR_GUIDE.md) Day 3.

## 7. Verification Artifacts

Phase-0 verification maps directly to tracked artifacts below (not a substitute for an independent third-party audit):
- **Host & `no_std`**: `cargo test --workspace --locked` (`74/74` PASS) and `cargo test --no-default-features --locked -p tz-signer-wire -p tz-signer-core` (`17/17` PASS), covering `38/38` EIP-3076, `840/840` signing-container `consensus-spec-tests` (Phase0..Gloas), `81/81` BLS12-381, `2/2` ERC-2335, and 19 adversarial security tests.
- **Reproducible AArch64 Binaries** ([`optee/README.md`](../optee/README.md)): TA `sha256: 2f14c89d...` (413 KiB), HTTP daemon `sha256: 5909f40f...` (2.0 MiB), Admin CLI `sha256: 67b61990...` (2.3 MiB).
- **Live QEMU OP-TEE Proofs** (`tests/qemu-results/*.json`): `api_compliance.json`, `migration_e2e.json`, `mtls_verify.json`, `rollback_tamper.json`, `bench_comparison_128.json`.
- **Live 3-CL Electra Devnet** ([`devnet/README.md`](../devnet/README.md), `tests/3cl-results/3cl_live_proof.json`): `geth v1.17.11` + `prysm-beacon-chain v7.4.0` + Lighthouse `v8.3.3`, Prysm `v7.4.0`, Nimbus `v26.12.0` (`15/18` blocks, `2/2/2` attestations, `512/512` sync, `active_validators_onchain=12`, `slashed_validators_count=0`, `PrivateRpmb 154 -> 229`).
