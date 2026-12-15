# `tz-eth-signer` V4 Threat Model

> **Scope**: Dual-mode Ethereum validator remote signer (`BLS12-381` + Post-Quantum `leanXMSS` + Merkle-RANDAO `VRF`) running on 64-bit Arm TrustZone / OP-TEE 4.11+ with hardware eMMC 5.1 RPMB (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y`).

## 1. Trust Boundary & Attacker Model

### Trusted Computing Base (Secure World)
- **SoC BootROM, TF-A BL2/BL31, OP-TEE OS 4.11+ (`S-EL1`), fused SoC HUK, and eMMC 5.1 RPMB** (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`, `CFG_TA_VERSION_DB_RPMB=y`, `CFG_TA_FLOAT_SUPPORT=y`).
- **`tz-signer-ta` (`S-EL0`, `#![no_std]`, `TA_FLAG_SINGLE_INSTANCE | TA_FLAG_MULTI_SESSION`)**: ~350 SLOC OP-TEE shim wrapping `#![no_std]` `#![forbid(unsafe_code)]` `tz-signer-core` + `tz-signer-wire` (`blst`, RustCrypto `keccak`, `sha2`, `hkdf`, `chacha20poly1305`, `ed25519-dalek`, `x25519-dalek`, `postcard`, `serde`, `zeroize`, `subtle`). Zero `tokio`, zero `axum`, zero `serde_json`, zero database crates, zero threads/locks.

### Untrusted Components (Assumed Compromisable)
- **Normal World Linux (`root`)**, `tz-signer-http`, `tz-admin-cli` (outside offline ceremonies), NVMe/eMMC user partitions (`/var/lib/tee`, `/data/tee`, flat `2 MiB` witness cache files), network stack, and `CLOCK_REALTIME`.
- **Consensus Layer Validator Clients** (Lighthouse, Prysm, Nimbus, Teku, Lodestar, or PQ CL clients) and any LAN peer without a valid mTLS client certificate.
- **Quantum Adversary ("Harvest-Now-Decrypt-Later" & future CRQC)** targeting recorded provisioning envelopes or classical-only admin signatures.

### Explicit Non-Goals
- **Liveness under Linux `root` compromise**: A compromised host can cut power, drop packets, or burn future epochs/leaves within `EpochLease` (causing inactivity leak, never leaf reuse or slashing).
- **Invasive physical lab attacks**: Silicon decapping, FIB probing, laser/EM fault injection, and power-rail glitching are out of scope for bare SoC TrustZone. (If threat models escalate, `SecureStorage` supports an additive I2C co-counter PTA such as `Tropic01`/`SE050`.)
- **Local `BLOCK_V2` `fee_recipient` inspection**: Stock `remote-signing-api v1.4.0` sends only a 112-byte `BeaconBlockHeader` for Bellatrix-Gloas `BLOCK_V2`. Policy enforces `fee_recipient` and `max_gas_limit` on `VALIDATOR_REGISTRATION`, `EXECUTION_PAYLOAD_BID`, `EXECUTION_PAYLOAD_ENVELOPE`, and `PROPOSER_PREFERENCES`.

---

## 2. Security Invariants (I1-I6) & Enforcement

| ID | Invariant | Concrete V4 Enforcement |
| :--- | :--- | :--- |
| **I1** | **Zero `leanXMSS` Leaf Reuse & Zero Slashing** | Layer 2 (`XmssLeafLedger`) partitions `[0, 2^32)` into 4 pairwise-disjoint `LeafRegion`s (`Attestation` 64-leaf sliding bitmap, `SlotDuty` 128-leaf sliding bitmap, `General` sequential cursor, `BuilderBid` sequential cursor) + 64-slot `VrfWindow` + 24-byte FFG `(source_epoch, target_epoch, block_slot)` watermark shared across BLS and `PqGasper8530` attestations. Persisted to `tz_signer_swm_v4` (`84 B/validator`) via single-sector `open+seek(0)+write()` **before** computing WOTS chain values. |
| **I2** | **Zero Secret Exfiltration & Quantum-Safe Control Plane** | `bls_sk`, `xmss_seed`, and `vrf_seed` never leave Secure World in plaintext (default key creation is in-TA `TEE_GenerateRandom`). Encrypted key import/backup derives AEAD keys via `HKDF-SHA256(X25519_shared || pq_psk)` where 256-bit `pq_psk` is provisioned locally over `/dev/tee0` (immune to Harvest-Now-Decrypt-Later). M-of-N (`1..=7`) admin governance enforces strict RFC 8032 Ed25519 **plus** `leanXMSS(leaf = admin_nonce)` whenever an admin registers `xmss_pk`. Signatures are verified over raw bytes **before** decoding `AdminAction`. |
| **I3** | **Anti-Clock-Tampering, Anti-Rollback & Safe Failover** | `CFG_REE_FS=n` eliminates Normal World storage fallback; `CFG_TA_VERSION_DB_RPMB=y` blocks TA downgrade. Leaf assignment never reads Linux wall-clock time. Each validator enforces RPMB-persisted `EpochLease [min_epoch, max_epoch]` plus an intra-boot hardware `CNTPCT_EL0` (`TEE_GetSystemTime`) slot-advancement burst guard (`<= 1 advanced slot / 10s` after 4-slot boot allowance, permitting multiple duties within the same slot while blocking `slot=0` attestation bypasses). |
| **I4** | **Immutable Chain & Network Isolation** | `(genesis_validators_root, genesis_fork_version, chain_id, NetworkClass::Testnet \| Mainnet)` is locked in `tz_signer_vault_v4` at `CMD_INIT` and bound into admin signing digests, VRF outputs, `chunk_mac`s, and AEAD AAD. Testnet keys/backups cannot be imported into or sign for a Mainnet vault. |
| **I5** | **Anti-DPA Witness Ordering & 3-Strike Fuse** | Inside `CMD_SIGN_BATCH` and ceremonial admin signing: (1) check `c_offset` range (`< 2^24 \|\| == u32::MAX`, 0 secrets); (2) verify `witness.top_signature` over `witness.bottom_root` against `pk.merkle_root` (0 secrets, 0 RPMB writes); (3) verify `witness.bottom_path` (persisting a sticky **3-strike DPA lockout** in `swm_v4` on mismatch, surviving reboots until M-of-N `ResetDpaLockout`, without burning the leaf); (4) ONLY THEN resolve randomizer codeword, commit `swm_v4`, sign, and self-verify. |
| **I6** | **Single-Instance TCB & Zero Blind Signing** | `TA_FLAG_SINGLE_INSTANCE` without `TA_FLAG_CONCURRENT` removes shared-state lock races. Every SMC input is bounds-checked (`<= 2 MiB`) and copied once out of REE shared memory into a `ZeroizingBuf` before decoding. All BLS and PQ signing duties use strongly typed SSZ structs (zero raw `object_root` blind signing). `/api/v1/pq/pop` decodes and restricts `AdminAction` strictly to `SignEip8483Pop` before forwarding to `CMD_ADMIN`. |

---

## 3. Cryptographic Analysis of Split-Trust `leanXMSS` & Chunk-MAC Folding

1. **Layer-0 Randomizer Split (`CMD_DERIVE_R0` + `c_offset < 2^24`)**:
   - `base = Trunc16(Keccak256(pp || tweak(TWEAK_RANDOMIZER=7, layer=0, leaf) || scheme_seed || msg))` is domain-separated from `wots_secrets` (`TWEAK_PRF=0`), and `base + c` is published inside every signature.
   - `CMD_DERIVE_R0` is strictly layer-0 only and rejects tombstoned, DPA-locked, or already-burned leaves.
   - `CMD_SIGN_BATCH` recomputes `msg` from raw SSZ fields, recomputes `base`, rejects `2^24 <= c_offset < u32::MAX`, rejects invalid codewords before RPMB commit (0 leaf burn), and falls back to in-TA `least_trial` on `c_offset == u32::MAX` (tail probability `< 10^-7`). Limiting REE choice to `< 2^24` (~16 valid codewords) preserves `>= 2^124` classical / `>= 2^62` quantum Grover unforgeability.
2. **Layer-1 `top_sig` Replay Safety (`CMD_FINALIZE_TREE`)**:
   - `CMD_EXPORT_PUBLIC_LEAVES` returns height-10 `chunk_root` plus full 32-byte `chunk_mac = Keccak256("TZ-CHUNK-MAC-V4" || seed || gvr || slot_id || kind || tree_idx || chunk_idx || len || chunk_root)`.
   - `CMD_FINALIZE_TREE(Bottom)` verifies all 64 `chunk_mac`s in constant time, verifies `top_path` against `pk.merkle_root` under the 3-strike fuse, and runs **deterministic in-TA `least_trial`** (NEVER accepting a host `c_offset`). Re-calling after disk cache loss returns the exact same 1,200-byte `top_sig`, making layer-1 two-time WOTS key reuse mathematically impossible.
   - `CMD_FINALIZE_TREE(Top)` seals `xmss_pk` once (0-write no-op thereafter). `CMD_FINALIZE_TREE(Vrf)` only seals chunks intersecting `EpochLease` in strictly monotonic order into a 2-slot active+next Vault window, preventing unauthenticated REE RPMB wear-out.
3. **Import & Crash-Recovery Hardening**:
   - `ImportEncryptedKeys` ignores caller-supplied `xmss_pk`/`vrf_root` (always finalized by TA via 64 chunk MACs) and refuses to un-tombstone any disabled live key (only interchange-only watermark placeholders may attach secrets).
   - `SignerEngine::open()` recovers cleanly from power cuts between `sdir`/`swm` and `vault` during `GenerateKey`/`Import` by truncating trailing uncommitted pristine `swm_v4` slots while failing closed if any trailing record has consumed state.

---

## 4. RPMB Storage, Endurance & Hardware Firmware Disclosure

State uses three `PrivateRpmb` objects updated via crash-atomic `open+seek(0)+write()` (avoiding OP-TEE `DataFlag::OVERWRITE`'s delete-then-rename window):
- `tz_signer_vault_v4`: cold keys, chain lock, admin quorum, `pq_psk`, `EpochLease`, VRF 2-slot roots (written ONLY on `CMD_INIT`, `CMD_ADMIN`, and bounded `CMD_FINALIZE_TREE(Top|Vrf)`).
- `tz_signer_sdir_v4`: append-only dual-key directory.
- `tz_signer_swm_v4`: hot `84 B/validator` ledger (`41 B` header + `84 * N` + `32 B` SHA-256 tag) - the **only** object written on `CMD_SIGN_BATCH`.

| Validators (`N`) | `swm_v4` Size | OP-TEE RPMB Frames / Group Commit | 512 KiB RPMB (`STM32MP257F-DK`) | 4 MiB RPMB (`i.MX 8M Plus`) |
| ---: | ---: | ---: | :---: | :---: |
| `1` | `157 B` | `2` frames | Fits (>1,000×) | Fits (>8,000×) |
| `48` | `4,105 B` | `18` frames *(verified live in QEMU)* | Fits | Fits |
| `128` | `10,825 B` | `44` frames | Fits (~500+ vals) | Fits (~1,000-2,000+ vals) |

### Production Silicon Rules & Closed Vendor Blobs
- **QEMU Dev Flags vs Production Silicon**: `CFG_RPMB_WRITE_KEY=y` and `CFG_RPMB_TESTKEY=y` are strictly QEMU emulation flags. Physical silicon (`STM32MP257F-DK`, `i.MX 8M Plus`) MUST compile with `CFG_RPMB_WRITE_KEY=n CFG_RPMB_TESTKEY=n RPMB_EMU=0`, offline `TA_SIGN_KEY`, and **permanently fused Secure Boot (BSEC OTP / HABv4 CLOSED) BEFORE programming the eMMC RPMB OTP key**.
- **Closed vendor firmware**:
  - `STM32MP257F-DK`: Mask BootROM, Synopsys DDR training blob (`lpddr4_pmu_train.bin`), eMMC 5.1 controller FW, host `STM32_SigningTool` (no NDA).
  - `i.MX 8M Plus`: Mask BootROM, 4 Synopsys LPDDR4 training blobs (SPL pre-TrustZone), eMMC 5.1 controller FW, host `IMX_CST_TOOL_NEW`.
- **Disaster Recovery**: Prefer in-TA `GenerateKey` + pre-signed `SignPreSignedExit` (or EIP-7002). If using `ExportEncryptedBackup` (`HKDF(X25519 || pq_psk)`), never activate two boards concurrently on overlapping `EpochLease` windows; destroy or tombstone the old board's eMMC before invoking `SkipAheadRecover` with a strictly higher `EpochLease` and leaf floors.
