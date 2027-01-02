# EIP-8559 Draft v6 & `#13059` Hardware Handover Test Vectors

This directory contains:
1. The 19 canonical `ethereum/EIPs#13059` Hardware Handover Extension vectors (`pos_01..pos_07`, `neg_01..neg_11`, `manifest.json`, and `eip-8559-ext.schema.json`).
2. Four real `tz-signer-core` `V5CleanSlate` `SignerEngine` Hoodi exports (`interchange_format_version: "6"`, `{metadata, data[]}`, native `#13059` `source_frozen` + `handover_attestation` schema v1, `profile: "optee-rpmb-v5"`, zero private `tz_handover` fields) generated on the Ethereum **Hoodi** genesis validators root (`0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f`) using deterministic **public test keys** (`log_lifetime = 6`, zero production keys or secrets).

> **WARNING**: All keys in this directory are deterministic public test fixtures for automated verification only. NEVER use them on any live network or deposit real ETH.

## Real `tz-eth-signer` Hoodi Exports

| File | Description |
| :--- | :--- |
| `earlier_unfrozen_v6.json` | Stopped-slot non-frozen snapshot exported after signing PoP leaf `0`, block slot `32` (leaf `1`), attestation `(0 -> 1)` (leaf `2`), and stopping the slot via `DisableValidatorV25`. Standard EIP-8559 v6 (no `source_frozen` / `handover_attestation`). |
| `frozen_handover_v6.json` | Frozen `#13059` handover export from the **same** sole active validator key after signing additional block slot `64` (leaf `3`) and attestation `(1 -> 2)` (leaf `4`) with `--freeze-for-handover --target-device-pk <board_b_pk> --target-nonce <32B>`. Carries `source_frozen: true`, `handover_attestation` (`attest_schema_version: "1"`, `profile: "optee-rpmb-v5"`), 48-byte `AnchorV5(gen == 0, ANCHOR_FLAG_REVOKED)` `revocation_receipt`, and 64-byte `DeviceAttest` Ed25519 signature over `H_handover`. |
| `builder_stopped_v6.json` | Stopped-slot non-frozen export from an `Erc8517Role::Builder` key after signing 40-byte PoP leaf `0`, two real `VoluntaryExit` duties (leaves `1` and `2`), and stopping the slot via `DisableValidatorV25`. Carries `signed_blocks: []` and `signed_attestations: []`. |
| `frozen_multislot_v6.json` | Whole-board atomic 3-slot (`Orbit Validator`, `Orbit Builder`, `Fixed Validator`) `#13059` frozen export sorted by ascending 40-byte `pubkey`, where each entry carries its own per-slot `H_handover[i]` Ed25519 `signature` sharing the single board-wide 48-byte `revocation_receipt`. |

## Target-Board-Bound `frozen_handover_v6.json` Fields

- `handover_attestation.source_device_id`: `0xfeefe9c682fd9275243c5095b0d1bba4e43512cd605c782f664cd6837205ed07`
- `handover_attestation.target_binding.target_device_pk`: `0xb84db2b6b08b1d7e74ddc7551dc26f4e2084feb02d9d7c8a95c932d9977f19db`
- `handover_attestation.target_binding.target_nonce`: `0x8585858585858585858585858585858585858585858585858585858585858585`
- `handover_attestation.target_binding.transfer_id`: `0x925d8884c2e582819e19a55439eb18758827310785479f5372b815bc3fe5ed58`
- `handover_attestation.revocation_receipt`: `0x545a414e00000000000000006dffcfbf2f1a882c13ef936fc395ae77342461514ae0ec2e85c9202e9741555a01000000`
- `handover_attestation.evidence.handover_digest`: `0xc9af95607de131f4722948e12e700c2a2e20dee4af38c7c822b979d528fad34e`
- `handover_attestation.evidence.signature`: `0x3563f347c90de11963d7fddb4a0d1d825aab8a5317aaea2eec17d8f3ed9aa2a7c0c574239fe1e06af0cd9377ff7388d136437c60cf15ed2a01ee9e9816bee40f`

## Dual Offline Verification (`verify_eip8559_ext.py` + `leafcheck 0.6.0`)

```bash
# 1. All 19 #13059 vectors + 27 policy/bound self-tests:
python3 scripts/verify_eip8559_ext.py

# 2. Strict 3-pin verification of real Hoodi single-slot & multi-slot frozen exports:
python3 scripts/verify_eip8559_ext.py \
  --file test-vectors/eip8559/frozen_handover_v6.json \
  --expected-gvr 0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f \
  --pinned-source-device-id 0xfeefe9c682fd9275243c5095b0d1bba4e43512cd605c782f664cd6837205ed07 \
  --local-target-device-pk 0xb84db2b6b08b1d7e74ddc7551dc26f4e2084feb02d9d7c8a95c932d9977f19db

# 3. Upstream leafcheck 0.6.0 backwards-compatibility & old_history verification:
python3 scripts/verify_eip8559_ext.py --leafcheck

# 4. Automated Rust deterministic vector parity & CLI handover tests:
cargo +1.96.0 test -p tz-admin-cli --features experimental-suites,v25-dev-unlocked --test v25_eip8559_v6
```
