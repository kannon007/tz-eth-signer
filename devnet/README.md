# 3-CL Live Ethereum PoS Devnet Verification (`devnet/`)

Zero-mock local Electra-at-epoch-0 Ethereum Proof-of-Stake devnet proving real end-to-end
interoperability between **three independent stock upstream Consensus Layer validator
clients** and the **QEMU ARMv8 + OP-TEE OS 4.11.0 `tz-signer-ta` / `tz-signer-http`**
hardware-backed remote signer over **native `rustls` mutual TLS (mTLS)**.

## Architecture & Security Posture

1. **Zero Validator Private Keys on CL Disk**:
   - `tz_wire_tool devnet-deposits` generates 12 fresh OS-CSPRNG BLS12-381 keypairs and
     signed `deposit_data.json`.
   - `prysmctl testnet generate-genesis --fork=electra` compiles a real Electra genesis
     state (`genesis.ssz`) with those 12 validators active from slot 0.
   - `tz-signer-ta` inside QEMU ARMv8 OP-TEE is provisioned directly over **`/dev/tee0`**
     (`optee/scripts/run_qemu_signer.sh exec-guest /mnt/host/bin/tz-admin-cli ... --tee`)
     with a **2-of-3 Ed25519 admin multisig**, locking the exact `genesis_validators_root`,
     `fee_recipient`, `max_gas_limit`, and `allow_voluntary_exit=false`.
   - All 12 validator private keys are imported via **X25519 + ChaCha20-Poly1305 AEAD
     (`import-encrypted --tee`)** and immediately wiped from host disk **before** Geth,
     `prysm-beacon-chain`, or any Validator Client starts.
2. **Strict Native `rustls` mTLS + Disabled HTTP Admin**:
   - `tz-signer-http` runs inside QEMU with `TLS_DIR=...` (ECDSA P-256 CA + server + client
     certs) and `ENABLE_ADMIN_HTTP=0` (all `/api/v1/tz/*` routes return `404`).
   - **CL #1 — Lighthouse VC (`v8.3.3`, Rust, validators `0..3`)** connects directly to
     `https://127.0.0.1:9000` using native PKCS#12 mTLS (`root_certificate_path`,
     `client_identity_path`, `client_identity_password`).
   - **CL #2 — Prysm VC (`v7.4.0`, Go, validators `4..7`)** and **CL #3 — Nimbus VC
     (`v26.12.0`, Nim, validators `8..11`)**: neither upstream client exposes native Web3Signer
     client-certificate mTLS CLI flags (`--client-cert`/`--client-key`), so both connect
     through loopback pooled HTTP/1.1 keep-alive mTLS reverse proxies (`127.0.0.1:9001` and
     `:9002` -> verified mTLS `https://127.0.0.1:9000`, forwarding HTTP methods, paths,
     headers, and raw bodies verbatim like a production CL-side Envoy/nginx mTLS sidecar),
     ensuring 100% of signing traffic enters QEMU over strict mutual TLS.
   - The Beacon Node (`prysm-beacon-chain v7.4.0` with `--min-sync-peers=0` and `--subscribe-all-subnets`)
     exposes the standard Ethereum Beacon Node REST API (`:15052`) consumed by Lighthouse VC
     and Nimbus VC (plus gRPC `:4000` for Prysm VC), paired with `geth v1.17.11` (initialized
     with the 4 official Prague/Electra system contracts from `geth dumpgenesis --hoodi`).

## Devnet Timing & Epoch-0 Attestation Accounting

- **TCG Emulation Slot Cadence (`18s/slot`)**: Under `PRESET_BASE: mainnet`, the Altair/Electra
  sync committee has `512` seats; with 12 devnet validators, each validator holds ~43 sync
  committee seats and triggers >500 BLS signing calls per slot across all 3 CLs on 2-vCPU
  TCG software-emulated ARMv8 (`qemu-system-aarch64`). Setting `SECONDS_PER_SLOT: 18` gives
  TCG emulation headroom without modifying any consensus rules or preset constants; real
  ARMv8 Cortex-A hardware executes `blst` ~10–20× faster than TCG and runs comfortably within
  Ethereum Mainnet's 12-second slot cadence.
- **Epoch-0 Attestation Math**: On `mainnet` preset (`SLOTS_PER_EPOCH = 32`), each of the 12
  active validators is assigned exactly one attestation slot per epoch (~7–8 total validator
  attestation duties across slots `0..20`). The verifier therefore confirms all 3 CLs produce
  on-chain signed blocks, all 3 CLs have on-chain attestations included, sync committee
  participation reaches `512/512`, and BeaconState reports `active_validators_onchain = 12`
  with `slashed_validators_count = 0`.

## Pinned Upstream Binaries (SHA-256 Verified)

Binaries are downloaded on demand into `${ARM_TZ_CACHE_DIR}/devnet-bins` (never committed
to Git) by `devnet/fetch_clients.py`:

| Component | Upstream Release | SHA-256 |
|---|---|---|
| Execution Layer (`geth`) | `ethereum/go-ethereum` `v1.17.11` | `47e139a3c1f5920fe334edc1b0001d373918ab65dbb8a019adc349c6072025ab` |
| Beacon Node (`prysm-beacon-chain`) | `OffchainLabs/prysm` `v7.4.0` | `aa2831ca12b1793398fc063f0274b56fbf698b7179996650a0e846969ffaef78` |
| Genesis Builder (`prysmctl`) | `OffchainLabs/prysm` `v7.4.0` | `8c31caf1759d4a5535e2d92496490edf5cf68870d9f37129879f60bc2758d1ef` |
| CL #1 (`lighthouse`) | `sigp/lighthouse` `v8.3.3` | `951eec412c675e71193541270d15e470f4bd55e6b5d0e8f9f23a4d264b906d6b` |
| CL #2 (`prysm-validator`) | `OffchainLabs/prysm` `v7.4.0` | `ef0f55b36aa204b7f252de878ca28b06c1c5e70bdaffb0d8f97d4939a870fadd` |
| CL #3 (`nimbus_validator_client`) | `status-im/nimbus-eth2` `v26.12.0` | `c1d20ae70fda5d0dc292efd7479ef5d080737fc8c096a25b8abf41c77373c37f` |

## Reproducible Run Instructions (Linux / WSL2)

```bash
# 1. Fetch & SHA-256 verify upstream binaries into ${ARM_TZ_CACHE_DIR}/devnet-bins
python3 -B devnet/fetch_clients.py

# 2. Ensure AArch64 OP-TEE artifacts exist (`optee/scripts/run_build_in_docker.sh`)
#    and host `tz_wire_tool` is built (`cargo build -p tz-signer-tests --bin tz_wire_tool --release`)

# 3. Run live 3-CL PoS devnet against QEMU ARMv8 OP-TEE mTLS signer
python3 -B devnet/run_3cl_devnet.py --out tests/3cl-results/3cl_live_proof.json
```

The resulting verifiable JSON proof (`tests/3cl-results/3cl_live_proof.json`) records:
- Exact Electra `genesis_validators_root`, head slot reached, `active_validators_onchain` (`12`),
  `slashed_validators_count` (`0`), and every proposed block (proposer index, owning CL,
  execution block number, locked `fee_recipient`, `sync_committee_bits_set`, non-zero BLS
  block signature & RANDAO reveal, and decoded on-chain Electra attestation bitfields).
- Proof that **all 3 CLs** (Lighthouse, Prysm, Nimbus) both proposed real on-chain beacon
  blocks and had real on-chain attestations included.
- Monotonic OP-TEE `PrivateRpmb` `write_counter` progression across live consensus signing.
