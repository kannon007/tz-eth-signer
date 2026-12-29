# EIP-8559 Hardware-Agnostic Handover & Canonicalization Extension

> **Status**: Local RFC Draft (DO NOT SUBMIT externally without maintainer review)
> **Target Upstream Baseline**: `ethereum/EIPs` `EIPS/eip-8559.md` @ `a38a2ca2e7cd25b32281c1c55eeccc290a2e77f8` (`2026-12-16`, `interchange_format_version = "6"`)
> **License**: `CC0-1.0` (Layer 1 EIP amendment text) / `MIT OR Apache-2.0` (Layer 2 profiles, schema, vectors, and tooling)

---

## 中文导读（Executive Summary）

本规范提出针对 **EIP-8559（`interchange_format_version = "6"`）** 的完全向后兼容扩展，解决有状态 `leanXMSS` 验证者/构建者在跨设备迁移时面临的两大核心缺口：

1. **导出规范化（Canonical `used_leaf_ranges`）与防溢出边界**：将导出方的 `used_leaf_ranges` 约束为严格升序、互不重叠、严格非相邻的规范闭区间集合，并以无 `u32` 溢出的等价不等式 `r[i-1].last < 2^32 - 1 AND (r[i].first - r[i-1].last) >= 2` 给出单遍 `O(N)` 零堆分配验证规则，同时明确缺失字段与重复 `pubkey` 的 fail-closed 语义。
2. **两层解耦的硬件无关冻结证明（Two-Layer Hardware-Agnostic Freeze Attestation）**：
   - **Layer 1（Core Normative Layer，拟并入 EIP-8559 正文，零任何具体硬件/厂商术语）**：保持 `interchange_format_version = "6"` 不变，在 `data[i]` 新增可选 `source_frozen` 与 `handover_attestation`，定义与具体硬件无关的统一目标绑定 `transfer_id`、确定性哈希摘要 `H_handover`（对 `pubkey` 采用 `uint16_be(len) || bytes` 长度前缀）、“先冻结并回读验证再签名”的导出铁律，以及误输目标公钥/目标板失联的两级恢复机制。
   - **Layer 2（Pluggable Hardware Profile Layer，独立注册表附录）**：通过 `profile` 字段插拔适配 4 类具体硬件信任根（`optee-rpmb-v5`、`aws-nitro-v1`、`ledger-se-v1`、`intel-tdx-sgx-v1`），并零粉饰披露每类硬件的真实物理信任边界。

配套交付物已通过 JSON Schema Draft 2020-12 验真（18/18 正负向量 PASS，含真实确定性 Ed25519 验签与 48 B `AnchorV5` 原像校验）及上游 `leafcheck 0.4.1` 实测兼容性验证（8/8 PASS）。

---

## Specification Alignment Note

Across Ethereum's active post-quantum consensus drafts as of December 2026, key and signature byte lengths vary across drafts due to staggered updates:

| Upstream Reference | Pinned Commit / Snapshot | Public Key | Validator `pq_data` | Signature Size | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **EIP-8483** (`EIPS/eip-8483.md`) | `7107043e221513e888054c266b6fb0b1b53b7c1d` (`2026-12-26`, `hegota-devnet-2`) | **40 B** (`P \|\| root`, `20+20 B`) | **80 B** (Validator) / **40 B** (Builder) | **2,264 B** | Authoritative on-chain registration contract locking `ethereum/lean-xmss@v0.2` (`85ea0cc2`, `h=32, v=80, w=4, T=160`, 20 B Keccak). |
| **ERC-8519** / **leanVM `bindings-v0.26.0`** / **this repo** | `e4675586` / `5693a0f8` / `58b778ea` | **40 B** | **80 B** / **40 B** | **2,264 B** | Byte-for-byte aligned with `EIP-8483@7107043e`. |
| **EIP-8558** (`EIPS/eip-8558.md`) | `59cd5a7324ec3d5e34d87223ebe98cd248e4f762` (`2026-12-28`, 213 lines) | 36 B *(lagging prose, L51)* | 72 B *(lagging prose, L51)* | 1,894 B *(lagging prose, L21)* | Prose lags `EIP-8483@7107043e`; in-flight PR `#13038` also proposes removing XMSS preregistrations and voluntary exits from the draft. |
| **EIP-8559** (`EIPS/eip-8559.md`) | `a38a2ca2e7cd25b32281c1c55eeccc290a2e77f8` (`2026-12-16`, 270 lines) | 32 B *(example instance, L156/L182)* | N/A | N/A | Example uses 32 B hex pubkeys pending upstream PR `#12996` alignment to 40 B. |

**Normative Design Choice**:
1. All examples and test vectors in this specification default to the frozen **40-byte** `leanXMSS` public key (`80` hex chars) and **2,264-byte** signature suite of `EIP-8483@7107043e`.
2. To remain permanently resilient against any future parameter-set or key-size revision, both Layer 1 `H_handover` and `transfer_id` encode variable-length public keys using explicit big-endian 16-bit length prefixes: `uint16_be(len(pubkey_bytes)) || pubkey_bytes` (e.g., `0x0028 || <40 bytes>`).

---

<!-- LAYER-1-START -->
## Layer 1 — Core Normative Layer (Hardware-Agnostic EIP-8559 Amendment)

> **Scope Rule**: Everything inside Layer 1 is strictly hardware- and vendor-neutral and is designed for direct inclusion in `EIPS/eip-8559.md` without introducing any platform-specific dependency or breaking `interchange_format_version = "6"` parsers.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this section are to be interpreted as described in RFC 2119 and RFC 8174.

### 1.1 Canonical `used_leaf_ranges` Specification

To guarantee deterministic hashing, eliminate parser-differential ambiguities across constrained signers, and prevent integer-overflow bugs at `2**32 - 1`:

1. **Canonical Integer String Encoding**:
   - Every `first` and `last` field MUST be encoded as a base-10 non-negative integer string matching `^(0|[1-9][0-9]{0,9})$` (no leading zeros except `"0"`, no `+`/`-` signs, no whitespace) whose parsed numeric value lies in `[0, 4294967295]` (`0 <= v <= 2**32 - 1`).
   - Every `slot`, `source_epoch`, and `target_epoch` string MUST match `^(0|[1-9][0-9]{0,19})$` with value in `[0, 2**64 - 1]`.
   - Any entry violating these string or bounds rules MUST be rejected (`INVALID_UINT_STRING`).
2. **Interval Ordering & Non-Adjacency (`MUST` for Exporters; `MUST` for Attested Imports)**:
   - For every range `r[i]`, `r[i].first <= r[i].last` MUST hold (`INVALID_RANGE_ORDER`).
   - Exporters MUST coalesce overlapping and adjacent intervals and emit `used_leaf_ranges` in strictly ascending, disjoint, strictly non-adjacent canonical form. For every adjacent pair `(r[i-1], r[i])` with `i >= 1`:
     ```text
     r[i-1].last < 2**32 - 1   AND   (r[i].first - r[i-1].last) >= 2
     ```
     - Note the overflow-safe formulation: evaluating `r[i-1].last + 1` in 32-bit unsigned arithmetic overflows when `r[i-1].last == 4294967295`. Checking `r[i-1].last < u32::MAX` first forbids any trailing entry after `4294967295` (`U32_MAX_TRAILING_RANGE`), and once `r[i].first > r[i-1].last` is established, subtracting `(r[i].first - r[i-1].last) >= 2` cannot underflow or overflow in `u32`.
   - When `source_frozen == true` (or in strict mode), importers MUST reject non-canonical ranges with explicit diagnostics:
     - `r[i-1].last == 4294967295` followed by any `r[i]` -> `U32_MAX_TRAILING_RANGE`
     - `r[i].first < r[i-1].first` -> `NON_CANONICAL_UNSORTED`
     - `r[i].first <= r[i-1].last` -> `NON_CANONICAL_OVERLAP`
     - `(r[i].first - r[i-1].last) < 2` -> `NON_CANONICAL_ADJACENT`
   - When importing legacy unattested files (`source_frozen` absent or `false`), importers MAY normalize unsorted/overlapping/adjacent ranges after validating `first <= last <= 2**32 - 1`, and SHOULD log a non-canonical input warning.

#### Reference `#![no_std]` Overflow-Safe Single-Pass `O(N)` Verifier (Rust, Zero Heap Allocation)

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeCanonicalError {
    InvalidOrder,
    U32MaxTrailingRange,
    Unsorted,
    Overlap,
    Adjacent,
}

/// Validates that `ranges` is strictly ascending, disjoint, and non-adjacent
/// in O(N) time and O(1) stack memory with zero integer overflow risk.
pub fn verify_canonical_used_leaf_ranges(
    ranges: &[(u32, u32)],
) -> Result<(), RangeCanonicalError> {
    let mut prev: Option<(u32, u32)> = None;
    for &(first, last) in ranges {
        if first > last {
            return Err(RangeCanonicalError::InvalidOrder);
        }
        if let Some((prev_first, prev_last)) = prev {
            if prev_last == u32::MAX {
                return Err(RangeCanonicalError::U32MaxTrailingRange);
            }
            if first < prev_first {
                return Err(RangeCanonicalError::Unsorted);
            }
            if first <= prev_last {
                return Err(RangeCanonicalError::Overlap);
            }
            if (first - prev_last) < 2 {
                return Err(RangeCanonicalError::Adjacent);
            }
        }
        prev = Some((first, last));
    }
    Ok(())
}
```

### 1.2 Duplicate `pubkey` Rules & Missing vs. Empty `used_leaf_ranges`

1. **Missing vs. Empty `used_leaf_ranges` (Fail-Safe Distinction)**:
   - `used_leaf_ranges` is a REQUIRED array on every `data[i]` element.
   - If `used_leaf_ranges` is omitted, `null`, or not a JSON array, an importer MUST reject the file (`MISSING_REQUIRED_FIELD`). An omitted field MUST NEVER be interpreted as "zero leaves used."
   - An explicit empty array `"used_leaf_ranges": []` is valid and means the key has not used or reserved any leaf yet.
2. **Duplicate `pubkey` Entries**:
   - Exporters MUST emit at most one `data[i]` object per unique `pubkey` (compared by canonical lowercase decoded bytes).
   - If an input file contains multiple `data[]` items with the same `pubkey` and **any** of those items sets `source_frozen == true`, the importer MUST reject the entire file (`DUPLICATE_PUBKEY_FROZEN`). Allowing split entries alongside a frozen attestation would permit an adversary to splice unattested ranges or watermarks alongside an attested entry.
   - If all duplicate entries for a `pubkey` are legacy unattested (`source_frozen` absent or `false`), an importer MAY merge their `used_leaf_ranges`, `signed_blocks`, and `signed_attestations` via monotonic set union (preserving full safety) and SHOULD emit a warning (`DUPLICATE_PUBKEY_UNFROZEN_MERGE_REQUIRED`).

### 1.3 Backwards-Compatible Freeze Extension (`interchange_format_version = "6"`)

This extension **keeps `"interchange_format_version": "6"` unchanged** so existing EIP-8559 v6 consumers and independent auditing utilities continue parsing `metadata` and `data[*].{pubkey, used_leaf_ranges, signed_blocks, signed_attestations}` without modification.

Two OPTIONAL fields are added to each `data[i]` object:

| Field | Type | Presence & Coupling Rule |
| :--- | :--- | :--- |
| `source_frozen` | `boolean` | Optional. If omitted or `false`, the item is treated as an unauthenticated legacy export (backwards-compatible; importers SHOULD emit `UNFROZEN_LEGACY_COMPAT` warning and require explicit operator confirmation before unlocking signing). If `true`, `handover_attestation` MUST be present (`FROZEN_WITHOUT_ATTESTATION` otherwise). |
| `handover_attestation` | `object` | Optional. MUST ONLY appear when `source_frozen === true` (`ATTESTATION_WITHOUT_FROZEN` otherwise). Carries the hardware-agnostic freeze envelope defined below. |

#### `handover_attestation` Object Schema

```json
{
  "attest_schema_version": "1",
  "profile": "<profile-identifier>",
  "source_device_id": "0x<hex-device-identity>",
  "target_binding": {
    "target_device_pk": "0x<hex-target-device-pubkey>",
    "target_nonce": "0x<32-byte-hex-nonce>",
    "transfer_id": "0x<32-byte-hex-sha256>"
  },
  "revocation_receipt": "0x<hex-persistent-revocation-receipt>",
  "evidence": {
    "...": "<profile-defined verification evidence binding H_handover>"
  }
}
```

- `attest_schema_version` (REQUIRED, `string`): MUST equal `"1"` for this specification. Any unknown or lower version (e.g., `"0"`) MUST be rejected (`UNSUPPORTED_ATTEST_VERSION`).
- `profile` (REQUIRED, `string`): Identifier selecting the Layer 2 hardware attestation profile specifying how `source_device_id`, `revocation_receipt`, and `evidence` are verified against `H_handover`. Unknown profiles MUST be rejected (`UNSUPPORTED_PROFILE`).
- `source_device_id` (REQUIRED, `string`): `0x`-prefixed even-length hex encoding (`16..128` bytes) of the source signer's hardware-rooted attestation public key or device identity commitment.
- `target_binding` (OPTIONAL, `object`): Binds the handover bundle to a single destination signer so that any third device holding a backup of the same validator seed cannot replay the bundle:
  - `target_device_pk` (REQUIRED, `string`): `0x`-prefixed hex attestation public key of the sole authorized destination device (`16..128` bytes). MUST NOT equal `source_device_id` (`SELF_TARGET_BINDING`).
  - `target_nonce` (REQUIRED, `string`): 32-byte `0x`-prefixed hex random challenge generated by or for the destination device. MUST NOT be all zeros (`ZERO_TARGET_NONCE`).
  - `transfer_id` (REQUIRED, `string`): 32-byte `0x`-prefixed hex digest computed deterministically as specified in Section 1.4.
  - If `target_binding` is omitted, the bundle is **unbound** (`binding_mode = 0x00`): importers MAY accept it only under an explicit policy opt-in and MUST emit `UNBOUND_HANDOVER_WARNING`. Destination devices enforcing target binding MUST compare `target_device_pk` against their own local hardware attestation key and reject mismatches (`TARGET_DEVICE_MISMATCH`).
- `revocation_receipt` (REQUIRED, `string`): `0x`-prefixed hex encoding (`1..4096` bytes) of the source signer's persistent, non-reversible revocation proof committed before signing.
- `evidence` (REQUIRED, `object`): Non-empty profile-specific JSON object containing the cryptographic proof(s) binding `H_handover` to `source_device_id` and `revocation_receipt`.

### 1.4 Canonical `transfer_id` & Core Unified Digest `H_handover`

All multi-byte integers in this section are **unsigned big-endian** (`uint16_be`, `uint32_be`, `uint64_be`). Every variable-length byte sequence and list is prefixed with its exact length, making the preimage encoding mathematically injective (zero ambiguity or concatenation collisions).

#### 1.4.1 Target-Binding Digest (`transfer_id`)

When `target_binding` is present:

```text
transfer_id = SHA-256(
    ASCII("EIP-8559-TARGET-BIND-V1")           // 23 bytes
    || uint16_be(len(target_device_pk_bytes))  // 2 bytes
    || target_device_pk_bytes                  // 16..128 bytes
    || uint16_be(len(target_nonce_bytes))      // 2 bytes (= 0x0020)
    || target_nonce_bytes                      // 32 bytes, non-zero
)
```

Importers MUST recompute `transfer_id` from `(target_device_pk, target_nonce)` and reject mismatches (`TRANSFER_ID_MISMATCH`). When a destination signer enforces local target binding, it MUST verify `target_device_pk == local_device_pk` in constant time (`TARGET_DEVICE_MISMATCH`).

#### 1.4.2 Core Unified Handover Digest (`H_handover`)

Before computing `H_handover`, the verifier MUST validate that `used_leaf_ranges` is canonical (Section 1.1) and that every attestation satisfies `source_epoch <= target_epoch`.

To ensure canonical serialization regardless of JSON ordering of historical records:
- `canon_blocks`: sort `signed_blocks` ascending by `(slot_u64, signing_root_present_u8, signing_root_bytes_or_empty)` and deduplicate identical tuples.
- `canon_attestations`: sort `signed_attestations` ascending by `(source_epoch_u64, target_epoch_u64, signing_root_present_u8, signing_root_bytes_or_empty)` and deduplicate identical tuples.

```text
H_handover = SHA-256(
    ASCII("EIP-8559-HANDOVER-V1")              // 20 bytes domain separation tag
    || uint8(1)                                // attest_schema_version ("1" -> 0x01)
    || uint8(6)                                // interchange_format_version ("6" -> 0x06)
    || uint8(1)                                // source_frozen == true (0x01)
    || uint16_be(len(profile_utf8))            // 2 bytes
    || profile_utf8                            // UTF-8 profile identifier bytes
    || genesis_validators_root                 // 32 bytes raw
    || uint16_be(len(pubkey_bytes))            // 2 bytes (0x0028 for 40-byte key)
    || pubkey_bytes                            // leanXMSS public key bytes
    || uint32_be(len(used_leaf_ranges))        // 4 bytes
    || concat_{r in used_leaf_ranges}(
           uint32_be(r.first) || uint32_be(r.last)
       )
    || uint32_be(len(canon_blocks))            // 4 bytes
    || concat_{b in canon_blocks}(
           uint64_be(b.slot)
           || (0x00 if b.signing_root is absent
               else 0x01 || b.signing_root_32B)
       )
    || uint32_be(len(canon_attestations))      // 4 bytes
    || concat_{a in canon_attestations}(
           uint64_be(a.source_epoch)
           || uint64_be(a.target_epoch)
           || (0x00 if a.signing_root is absent
               else 0x01 || a.signing_root_32B)
       )
    || uint16_be(len(source_device_id_bytes))  // 2 bytes
    || source_device_id_bytes                  // 16..128 bytes
    || (0x00 if target_binding is absent       // explicit binding_mode tag
        else 0x01 || transfer_id_32B)          // 1 byte (unbound) or 33 bytes (bound)
    || uint32_be(len(revocation_receipt_bytes))// 4 bytes
    || revocation_receipt_bytes                // 1..4096 bytes
)
```

Because `binding_mode` (`0x00` vs `0x01 || transfer_id`) is hashed directly into `H_handover`, stripping `target_binding` from a target-bound export changes `H_handover` and immediately invalidates the hardware attestation signature (`SIGNATURE_INVALID`).

### 1.5 Normative Exporter Requirement: Freeze-and-Readback-Before-Attest

An exporter emitting `"source_frozen": true` MUST execute the following state transitions strictly in order, with zero interleaving of operational signing:

1. **Quiesce & Lock**: Halt all consensus signing paths for the exported key (and all co-resident keys if revocation is device-wide) inside the isolated signing boundary.
2. **Snapshot Canonical State**: Compute the complete closed leaf set `U` (canonicalized per Section 1.1) and highest slashing-protection history (`signed_blocks`, `signed_attestations`).
3. **Durable Revocation Commit**: Write the persistent, non-reversible `revocation_receipt` (bound to `transfer_id` when `target_binding` is present) to tamper-resistant non-volatile storage.
4. **Readback Verification**: Read back the persisted `revocation_receipt` from non-volatile storage and verify byte-for-byte equality with the committed value.
5. **Fail-Closed Poisoning on Write/Readback Error**: If Step 3 or Step 4 fails, the exporter MUST permanently lock its in-memory signing state and MUST NOT sign `H_handover` or emit `"source_frozen": true`.
6. **Attest & Emit**: Only after Step 4 succeeds, compute `H_handover`, sign/attest `H_handover` using the hardware-rooted attestation key, and emit the JSON interchange document.

### 1.6 Two-Tier Recovery for Mistyped `target_device_pk` or Unreachable Target Device

When an operator exports a frozen bundle bound to `target_device_pk`, two operational failure modes can occur: (i) the operator mistyped `target_device_pk` (binding the bundle to an unintended key), or (ii) the intended destination device fails permanently before importing the bundle.

**Fundamental Offline Limitation**: An offline replacement device `B` **cannot cryptographically prove** that an unknown `target_device_pk` in a frozen bundle does not belong to a live, adversary-controlled third device `C` that also possesses a backup of the validator seed. Therefore, an importer MUST NEVER automatically bypass `TARGET_DEVICE_MISMATCH`.

Recovery MUST follow a strict two-tier protocol:

| Recovery Path | Precondition | Required Authorization & Mandatory Safety Guards |
| :--- | :--- | :--- |
| **Path A — Source-Verified Mistyped/Lost-Target Recovery** | The source's valid frozen bundle (`source_frozen == true`) IS available, proves the source is permanently revoked, and records exact `used_leaf_ranges` and watermarks; ONLY `target_device_pk` mismatches or the original target is dead. | 1. **M-of-N Administrative Quorum**: Require explicit threshold approval naming the mismatched `transfer_id` and confirming no live device `C` holds `target_device_pk` with the seed.<br>2. **Source Attestation Verification**: Verify `H_handover`, `revocation_receipt`, and `evidence` against the pinned `source_device_id` (excluding only the local `target_device_pk` match).<br>3. **Mandatory Safety Leaf-Skip / Disjoint Partition**: Merge `used_leaf_ranges` monotonically AND, by default, skip an operator-configured safety gap (or transition into a disjoint high-leaf partition) to limit blast radius if a latent device `C` ever existed.<br>4. **Watermark Elevation & Immutable Audit Log**: Monotonically raise block/attestation watermarks (and any epoch lease floor) above the exported history and persist a tamper-evident recovery audit record. |
| **Path B — Dead-Source No-Tombstone Recovery** | The source device suffered irreversible physical destruction before emitting a frozen bundle (`source_frozen` unavailable). | 1. **M-of-N Administrative Quorum + Explicit Dead-Source Confirmation**: Require threshold approval explicitly acknowledging absence of a revocation receipt.<br>2. **Conservative Skip-Ahead Leaf Range**: Persist an explicit non-empty closed interval covering all leaves the dead source could plausibly have used (e.g., upper bound derived from chain telemetry plus generous safety margin).<br>3. **Monotonic Watermark & Epoch-Lease Floor Elevation**: Advance block slot and attestation source/target floors past the latest finalized epoch + safety margin before enabling signing.<br>4. **Audit Record**: Persist an immutable emergency-recovery record; never automatically unlock previously tombstoned or fault-locked keys. |

### 1.7 Proposed Unified Markdown Diff Against `EIPS/eip-8559.md` (`a38a2ca2e7cd25b32281c1c55eeccc290a2e77f8`)

```diff
--- a/EIPS/eip-8559.md
+++ b/EIPS/eip-8559.md
@@ -122,7 +122,42 @@
               "required": [
                 "source_epoch",
                 "target_epoch"
               ]
             }
+          },
+          "source_frozen": {
+            "type": "boolean",
+            "description": "Optional. If true, asserts the exporting signer is permanently frozen and requires handover_attestation."
+          },
+          "handover_attestation": {
+            "type": "object",
+            "description": "Optional hardware-agnostic freeze attestation envelope; REQUIRED iff source_frozen is true.",
+            "properties": {
+              "attest_schema_version": { "type": "string", "const": "1" },
+              "profile": { "type": "string" },
+              "source_device_id": { "type": "string" },
+              "target_binding": {
+                "type": "object",
+                "properties": {
+                  "target_device_pk": { "type": "string" },
+                  "target_nonce": { "type": "string" },
+                  "transfer_id": { "type": "string" }
+                },
+                "required": ["target_device_pk", "target_nonce", "transfer_id"]
+              },
+              "revocation_receipt": { "type": "string" },
+              "evidence": { "type": "object" }
+            },
+            "required": [
+              "attest_schema_version",
+              "profile",
+              "source_device_id",
+              "revocation_receipt",
+              "evidence"
+            ]
           }
         },
         "required": [
@@ -207,7 +242,15 @@
 
 - A signer must refuse an interchange file whose `genesis_validators_root` is not the one of its chain.
 
-- Each item of `used_leaf_ranges` is a range of leaves. Its `first` and `last` are decimal integers between `0` and `2**32 - 1`, and both are included in the range, so `first` is lower than or equal to `last`. Ranges may overlap and come in any order. A key that has not signed yet has no range.
+- Each item of `used_leaf_ranges` is a range of leaves. Its `first` and `last` MUST be canonical base-10 integer strings matching `^(0|[1-9][0-9]{0,9})$` representing values in `[0, 2**32 - 1]`, with `first <= last`. Exporters MUST coalesce overlapping and adjacent ranges and emit `used_leaf_ranges` in strictly ascending, disjoint, non-adjacent order: for every `i >= 1`, `r[i-1].last < 2**32 - 1` and `(r[i].first - r[i-1].last) >= 2`. A key that has not signed yet has an empty array `[]`; omitting `used_leaf_ranges` MUST be rejected rather than treated as empty.
+
+- Exporters MUST emit at most one `data` entry per `pubkey`. If an input contains duplicate `pubkey` entries and any entry sets `source_frozen: true`, importers MUST reject the file.
+
+- `source_frozen` and `handover_attestation` are OPTIONAL for backwards compatibility with `interchange_format_version: "6"`. When `source_frozen` is absent or `false`, importers MUST remain able to parse the file and SHOULD warn that source revocation is unattested. When `source_frozen` is `true`, `handover_attestation` MUST be present and verified over the canonical SHA-256 digest `H_handover` (binding `attest_schema_version`, `interchange_format_version`, `0x01`, `profile`, `genesis_validators_root`, `uint16_be(len(pubkey)) || pubkey`, canonical `used_leaf_ranges`, sorted/deduplicated `signed_blocks` and `signed_attestations`, `source_device_id`, `binding_mode` (`0x00` or `0x01 || transfer_id`), and `revocation_receipt`).
+
+- Before emitting `source_frozen: true`, an exporter MUST persist its non-reversible `revocation_receipt`, read it back to confirm durability, lock signing on any persistence/readback failure, and only then produce the attestation over `H_handover`.
+
+- When `target_binding` is present, `transfer_id = SHA-256("EIP-8559-TARGET-BIND-V1" || uint16_be(len(target_device_pk)) || target_device_pk || uint16_be(len(target_nonce)) || target_nonce)` binds the bundle to a single destination signer. Importers enforcing target binding MUST reject mismatches (`TARGET_DEVICE_MISMATCH`) because an offline signer cannot prove that a mismatched key does not belong to another live device; recovery requires explicit M-of-N operator authorization with leaf-skip/watermark guards.
 
 - The ranges of a key must contain every leaf at which the key may have signed, including a leaf reserved for a signature that may have been made. Every leaf outside them is treated as unused.
 
@@ -232,6 +275,8 @@
 ## Backwards Compatibility
 
 This specification is not compatible with [EIP-3076](./eip-3076.md). A signer that supports both formats tells them apart by `interchange_format_version`.
+
+Adding optional `source_frozen` and `handover_attestation` fields inside `data[]` preserves full wire compatibility with `interchange_format_version: "6"`: legacy importers and external auditing tools ignore unknown per-entry fields while still enforcing all EIP-8559 leaf-range and slashing-protection rules.
 
 ## Security Considerations
 
@@ -256,7 +301,7 @@
 
 - A client that exported the history of a key to move it to another client MUST NOT sign with this key again, unless it first imports the history of the key from that other client.
 
-- An interchange file is not authenticated. Anyone who can modify it can remove or shrink a range, and make the importing client reuse leaves. Interchange files should be stored and moved with the same care as the keystores of their keys.
+- An unattested interchange file (`source_frozen` absent or `false`) is not authenticated: anyone who can modify it can remove or shrink a range and induce leaf reuse. Even when `source_frozen: true` is present, authentication depends on the integrity and rollback resistance of the selected `profile`; importers MUST verify the profile's root of trust, enforce `target_binding` against replay to cloned backups, and treat unbound bundles (`binding_mode == 0x00`) with explicit operator warnings.
```

### 1.8 Backwards Compatibility & Security Considerations (Layer 1 Summary)

- **Zero Breaking Changes**: Retaining `"interchange_format_version": "6"` ensures every compliant v6 importer and offline auditor (verified empirically against `leafcheck 0.4.1`, Section 2.5) reads `used_leaf_ranges`, `signed_blocks`, and `signed_attestations` identically with zero `not_read` errors and zero non-standard layout warnings.
- **Anti-Downgrade & Anti-Strip Resistance**: `attest_schema_version` (`0x01`) and `binding_mode` (`0x00` vs `0x01 || transfer_id`) are committed inside `H_handover`. Downgrading `attest_schema_version` fails version dispatch (`UNSUPPORTED_ATTEST_VERSION`); stripping `target_binding` mutates `H_handover` and breaks the source signature (`SIGNATURE_INVALID`).
- **Anti-Split-Entry Resistance**: Rejecting duplicate `pubkey` arrays whenever any item sets `source_frozen: true` prevents an attacker from appending unattested entries beside an attested entry.
<!-- LAYER-1-END -->

---

## Layer 2 — Pluggable Hardware Profile Layer (Registry Appendix)

Each Layer 2 profile defines concrete bindings for `source_device_id`, `revocation_receipt`, and `evidence`, together with an **unvarnished physical trust boundary** disclosing what the hardware can and cannot prove.

### 2.1 Profile `optee-rpmb-v5` (ARM TrustZone OP-TEE + eMMC RPMB)

- **Target Implementations**: `arm-tz-eth-signer` V5 Clean-Slate Secure World TA (`tz-v5` / `V5_DATA_VERSION = 6`).
- **`source_device_id`**: 32-byte canonical non-small-order RFC 8032 Ed25519 public key of the board's S-EL0 `DeviceAttestKey` (generated inside S-EL0 during `BootSeal S2`; private key never leaves Secure World).
- **`revocation_receipt`**: Exact 48-byte `AnchorV5` permanent tombstone record (`crates/tz-v5/src/boot_seal.rs`):
  - `[0..4)`: magic `b"TZAN"`
  - `[4..12)`: `gen = 0u64` (little-endian; permanently unrecoverable by `classify_disk` -> `F3(RevokedTombstone)`)
  - `[12..44)`: `tombstone_digest = SHA-256(b"TZ-REVOKE-V5" || source_init_id(32 B) || prev_anchor(48 B) || binding_digest(32 B))`
    - where `prev_anchor = b"TZAN" || u64_LE(source_anchor_gen) || source_manifest_hash(32 B) || 0u32_LE`
    - and `binding_digest = transfer_id` when `target_binding` is present (`binding_mode = 0x01`), or `SHA-256(b"TZ-EIP8559-UNBOUND-V5" || source_init_id || u64_BE(source_anchor_gen) || source_manifest_hash)` when `binding_mode = 0x00` (production deployments MUST prefer `binding_mode = 0x01`).
  - `[44..48)`: `flags = ANCHOR_FLAG_REVOKED (1u32 LE)`.
- **`evidence` Fields**:
  - `source_init_id` (`hex32`): `TZ-INIT-ID-V5` board initialization commitment.
  - `source_anchor_gen` (`uint64_decimal_string`, `>= 1`): Last active `AnchorV5` generation prior to freeze.
  - `source_manifest_hash` (`hex32`): SHA-256 of the last active 208-byte `ManifestV5`.
  - `handover_digest` (`hex32`): Must equal Layer 1 `H_handover`.
  - `signature` (`hex64`): Strict RFC 8032 Ed25519 signature over `H_handover` under `source_device_id`.
- **Verification Steps**:
  1. Reject small-order / non-canonical `source_device_id` and verify strict Ed25519 signature over recomputed `H_handover` (`SIGNATURE_INVALID`).
  2. Verify `evidence.handover_digest == H_handover` (`HANDOVER_DIGEST_MISMATCH`).
  3. Reconstruct `prev_anchor` and `expected_receipt` (48 B) and verify constant-time equality with `revocation_receipt` (`REVOCATION_RECEIPT_MISMATCH`).
  4. Verify `source_device_id` matches the operator-pinned source board public key (and verify `target_device_pk == local_device_pk` on the destination board).
- **Mapping to Existing `tz-eth-signer v0.5.0-rc.3/rc.4` Wire Format**: Existing `v0.5.0-rc.3/rc.4` exports place proof metadata under `tz_handover` (`attest_schema_version = 2`, domain `TZ-EIP8559-TARGET-V5` / `TZ-EIP8559-HANDOVER-V5`) while using the exact same 48-byte `AnchorV5` `TZ-REVOKE-V5` preimage. This RFC's `handover_attestation` (`attest_schema_version = "1"`, `profile = "optee-rpmb-v5"`) generalizes that proven mechanism into a vendor-neutral Layer 1 envelope suitable for upstream EIP-8559 standardization.
- **Physical Trust Boundary (Zero Sugarcoating)**:
  - Rollback resistance relies on physical eMMC RPMB HMAC-SHA256 write-counter hardware fused with a per-SoC OTP/HUK key (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`).
  - Emulated QEMU OP-TEE testing (`RPMB_EMU=1`, file-backed RPMB) validates TA state-machine logic and protocol correctness, **not** physical silicon eMMC durability or bus-level fault injection.
  - Physical chip decapsulation, EM/voltage glitching of the ARM SoC, or a compromised boot chain prior to TrustZone lockdown are outside software-only defense and require Secure Boot + physical tamper enclosures.

### 2.2 Profile `aws-nitro-v1` (AWS Nitro Enclaves + KMS)

- **`source_device_id`**: 32-byte SHA-256 commitment `SHA-256(b"EIP-8559-NITRO-ID-V1" || pcr0 || pcr1 || pcr2 || enclave_ephemeral_pk)`.
- **`revocation_receipt`**: Encoded KMS key revocation receipt (e.g., KMS `DisableKey` / `ScheduleKeyDeletion` response commitment or attested KMS policy-update digest bound to `transfer_id`) preventing the source Enclave's IAM role from ever unwrapping the validator seed again.
- **`evidence` Fields**:
  - `enclave_pcr0` (`hex48`): SHA-384 measurement of the Nitro Enclave image (`EIF`).
  - `kms_key_arn_hash` (`hex32`): SHA-256 of the KMS CMK ARN guarding the validator seed ciphertext.
  - `cose_sign1_attestation_doc` (or `cose_sign1_mock_envelope` in structural test fixtures): CBOR/COSE_Sign1 Nitro Attestation Document signed by the AWS Nitro Attestation PKI root CA, with `user_data == H_handover` and `public_key` matching the enclave key.
  - `handover_digest` (`hex32`): Must equal `H_handover`.
- **Verification Steps**:
  1. Validate the COSE_Sign1 signature chain up to the pinned AWS Nitro Attestation Root Certificate and verify certificate validity window.
  2. Verify `PCR0/PCR1/PCR2` match the audited signer image measurements and `user_data == H_handover`.
  3. Verify `revocation_receipt` via authenticated CloudTrail / KMS key-state check confirming the source Enclave's decryption grant is permanently revoked.
- **Physical Trust Boundary (Zero Sugarcoating)**:
  - Nitro Enclaves possess **no local non-volatile monotonic storage** inside the enclave. Revocation and anti-rollback depend entirely on external state (AWS KMS policy/key state + AWS IAM control plane + Nitro Hypervisor integrity).
  - A compromised AWS account root / KMS administrator or a Nitro hypervisor vulnerability can roll back external storage or re-authorize decryption; therefore `aws-nitro-v1` is strictly weaker on physical rollback independence than hardware-monotonic RPMB/SE roots.

### 2.3 Profile `ledger-se-v1` (Smart-Card Secure Element Hardware Wallet)

- **`source_device_id`**: 32-byte SHA-256 fingerprint of the Secure Element's device attestation public key (certified by the manufacturer's genuine-check root CA) bound to the validator app measurement.
- **`revocation_receipt`**: Signed SE non-volatile memory (NVM) wipe/lock counter receipt proving the key slot's monotonic state flag transitioned to `REVOKED` (or the seed slot was zeroized in NVM).
- **`evidence` Fields**:
  - `se_cert_chain_hash` (`hex32`) / `se_cert_chain`: Device certificate chain rooted in the vendor genuine-check CA.
  - `app_measurement` (`hex32`): Hash of the installed signing application binary.
  - `ecdsa_secp256k1_sig` (or `ed25519_sig` / mock field in structural fixtures): Hardware attestation signature over `H_handover`.
  - `handover_digest` (`hex32`): Must equal `H_handover`.
- **Verification Steps**:
  1. Verify device certificate chain against the pinned vendor root CA and verify `app_measurement` matches the audited signer app.
  2. Verify the hardware signature over `H_handover` and confirm `revocation_receipt` binds `transfer_id` and the post-freeze NVM counter.
- **Physical Trust Boundary (Zero Sugarcoating)**:
  - Strong physical side-channel and tamper resistance (EAL5+/EAL6+ Secure Element silicon), with real internal NVM monotonic state.
  - Trust depends on the vendor's attestation root CA, firmware signing key governance, and closed-source SE OS kernel; additionally, low-throughput APDU interfaces and manual screen confirmation make SEs poorly suited for high-frequency unattended automated signing.

### 2.4 Profile `intel-tdx-sgx-v1` (Intel TDX / SGX Confidential Computing + DCAP)

- **`source_device_id`**: 32-byte SHA-256 commitment over `(MRTD/MRENCLAVE || MRSIGNER || PCK_pubkey_hash)`.
- **`revocation_receipt`**: External monotonic revocation witness (e.g., discrete TPM 2.0 `TPM2_NV_Increment` signed quote, HSM revocation receipt, or Byzantine-fault-tolerant Raft/KMS quorum receipt) bound to `transfer_id`.
- **`evidence` Fields**:
  - `mrtd` (`hex48`) or `mrenclave` (`hex32`): Confidential VM / enclave measurement.
  - `dcap_quote_v4` (or `dcap_quote_v4_mock` in structural fixtures): Intel DCAP Quote v4 with `report_data[0..32] == H_handover`.
  - `nv_counter_id` (`uint64_decimal_string`): Identifier of the external monotonic counter / witness used to persist revocation.
  - `handover_digest` (`hex32`): Must equal `H_handover`.
- **Verification Steps**:
  1. Verify DCAP Quote v4 via PCK certificate chain, Intel Root CA, QE Identity, and TCB Info collateral (rejecting revoked or out-of-date microcode TCB levels).
  2. Verify `MRTD`/`MRENCLAVE` matches the audited signer binary and `report_data[0..32] == H_handover`.
  3. Independently verify the external `revocation_receipt` (TPM 2.0 AK quote or quorum receipt) proving the old state can no longer be unsealed.
- **Physical Trust Boundary (Zero Sugarcoating)**:
  - Modern Intel TDX and SGX CPUs **lack an internal monotonic non-volatile counter** (SGX monotonic counters were deprecated on Ice Lake+ platforms). Without an external tamper-resistant monotonic root (discrete TPM 2.0 NV index, HSM, or BFT quorum), a malicious host OS can snapshot and roll back sealed disk state at will.
  - Also exposed to CPU microarchitectural side channels and Intel PCS/TCB supply-chain trust.

---

## 3. Machine-Readable Artifacts & Empirical Verification

| Artifact | Path | Verification Result |
| :--- | :--- | :--- |
| Draft 2020-12 JSON Schema | [`docs/rfc/schemas/eip-8559-ext.schema.json`](schemas/eip-8559-ext.schema.json) | Meta-schema validated with `jsonschema 4.26.0` |
| Positive & Adversarial Test Vectors | [`docs/rfc/vectors/eip8559/manifest.json`](vectors/eip8559/manifest.json) | 7 positive (4 profiles + legacy compat + `u32::MAX` + unbound warning) + 11 adversarial negative (`neg_01`..`neg_10` incl. `neg_09a`/`neg_09b`) |
| Automated Verifier | [`docs/rfc/scripts/verify_eip8559_ext.py`](scripts/verify_eip8559_ext.py) | `18/18` PASS (real RFC 8032 Ed25519 + 48 B `AnchorV5` preimage verification) |
| Upstream `leafcheck 0.4.1` Compat | [`docs/rfc/scripts/verify_leafcheck_compat.py`](scripts/verify_leafcheck_compat.py) | `8/8` PASS (`7/7` positive vectors `exit=0, findings=[], not_read=[], notes=[]`; same-key old/new directory `exit=1, kind=old_history`) |

### Reproduction Commands

```bash
python3 docs/rfc/scripts/verify_eip8559_ext.py
python3 docs/rfc/scripts/verify_leafcheck_compat.py
```
