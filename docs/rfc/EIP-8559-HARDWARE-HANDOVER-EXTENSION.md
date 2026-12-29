# EIP-8559 Hardware-Agnostic Handover & Canonicalization Extension

> **Status**: Local RFC Draft (DO NOT SUBMIT externally without maintainer review)
> **Target Upstream Baseline**: `ethereum/EIPs` `EIPS/eip-8559.md` @ `a38a2ca2e7cd25b32281c1c55eeccc290a2e77f8` (`2026-12-16`, `interchange_format_version = "6"`)
> **License**: `CC0-1.0` (Layer 1 EIP amendment text) / `MIT OR Apache-2.0` (Layer 2 profiles, schema, vectors, and tooling)

---

## 中文导读（Executive Summary）

本规范提出针对 **EIP-8559（`interchange_format_version = "6"`）** 的线缆兼容扩展（保持 `interchange_format_version = "6"` 不变，明确区分 Exporter 规范化强制要求与 Strict / Legacy-Compatible 两类 Importer 兼容模式），解决有状态 `leanXMSS` 验证者/构建者在跨设备迁移时面临的两大核心缺口：

1. **导出规范化（Canonical `used_leaf_ranges`）与防溢出边界**：将导出方的 `used_leaf_ranges` 约束为严格升序、互不重叠、严格非相邻的规范闭区间集合，并以无 `u32` 溢出的等价不等式 `r[i-1].last < 2^32 - 1 AND (r[i].first - r[i-1].last) >= 2` 给出单遍 `O(N)` 零堆分配验证规则，同时明确缺失字段、重复 `pubkey` 与 `uint16_be` 字段长度上界（`65535 B`）的 fail-closed 语义。
2. **两层解耦的硬件无关冻结证明（Two-Layer Hardware-Agnostic Freeze Attestation）**：
   - **Layer 1（Core Normative Layer，拟并入 EIP-8559 正文，零任何具体硬件/厂商术语）**：保持 `interchange_format_version = "6"` 不变，在 `data[i]` 新增可选 `source_frozen` 与 `handover_attestation`，定义与具体硬件无关的统一目标绑定 `transfer_id`、确定性哈希摘要 `H_handover`（对 `pubkey` 与 `source_device_id` 采用 `uint16_be(len) || bytes` 长度前缀并设 `65535 B` 硬上界）、“先冻结并回读验证再签名”的导出铁律、外部信任策略输入（本地 GVR、固定 `source_device_id`、本地 `target_device_pk` 及默认拒收未绑定包的显式 opt-in 开关），以及严格界定“所有潜在写者均已永久停签 + 存在可信保守上界”硬前提的异常恢复机制（无法满足时必须保持锁定或轮换/退出密钥）。
   - **Layer 2（Pluggable Hardware Profile Layer，独立注册表附录）**：通过 `profile` 字段插拔适配 4 类具体硬件信任根（`optee-rpmb-v5`、`aws-nitro-v1`、`ledger-se-v1`、`intel-tdx-sgx-v1`），零粉饰披露每类硬件的真实物理信任边界，明确声明三类非 OP-TEE 向量仅作结构与摘要示例（非实机证书链/Quote 验真），并明确标注现行 `v0.5.0-rc.4` `tz_handover` 与本扩展不可直接线缆互换。

配套交付物已通过 Draft 2020-12 JSON Schema 与 `verify_eip8559_ext.py` 全量验真（`46/46` PASS：7 正向 + 12 负向向量 + 27 项外部策略、未冻结+pin 拒收、无 pin 离线提示、上下界、`"0x"` 空回执与尾部 LF/CR 回归自检，Windows 有 `jsonschema` 与 WSL 无 `jsonschema` 双环境一致）、真实上游 `EIPS/eip-8559.md@a38a2ca2` `git apply --check` / `git apply` 实测，以及上游 `leafcheck 0.4.1` 兼容性验证（`8/8` PASS）。

---

## Specification Alignment Note

Across Ethereum's active post-quantum consensus drafts as of December 2026, key and signature byte lengths vary across drafts due to staggered updates:

| Upstream Reference | Pinned Commit / Snapshot | Public Key | Validator `pq_data` | Signature Size | Notes |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **EIP-8483** (`EIPS/eip-8483.md`) | `7107043e221513e888054c266b6fb0b1b53b7c1d` (`2026-12-26`, `hegota-devnet-2`) | **40 B** (`P \|\| root`, `20+20 B`) | **80 B** (Validator) / **40 B** (Builder) | **2,264 B** | Authoritative on-chain registration contract locking `ethereum/lean-xmss@v0.2` (`85ea0cc2`, `h=32, v=80, w=4, T=160`, 20 B Keccak). |
| **ERC-8519** / **leanVM `bindings-v0.26.0`** / **this repo** | `e4675586` / `5693a0f8` / `58b778ea` | **40 B** | **80 B** / **40 B** | **2,264 B** | Byte-for-byte aligned with `EIP-8483@7107043e`. |
| **EIP-8558** (`EIPS/eip-8558.md`) | `59cd5a7324ec3d5e34d87223ebe98cd248e4f762` (`2026-12-28`, 213 lines) | 36 B *(lagging prose, L51)* | 72 B *(lagging prose, L51)* | 1,894 B *(lagging prose, L22)* | Prose lags `EIP-8483@7107043e`; in-flight PR `#13038` also proposes removing XMSS preregistrations and voluntary exits from the draft. |
| **EIP-8559** (`EIPS/eip-8559.md`) | `a38a2ca2e7cd25b32281c1c55eeccc290a2e77f8` (`2026-12-16`, 270 lines) | 32 B *(example instance, L158/L192)* | N/A | N/A | Example uses 32 B hex pubkeys pending upstream PR `#12996` alignment to 40 B; L227 permits unordered/overlapping ranges; L237 explicitly excludes non-block/non-attestation messages. |

**Normative Design Choice**:
1. All examples and test vectors in this specification default to the frozen **40-byte** `leanXMSS` public key (`80` hex chars) and **2,264-byte** signature suite of `EIP-8483@7107043e`.
2. To remain resilient against future parameter-set or key-size revisions while strictly bounding parser memory and `uint16_be` wire framing, Layer 1 enforces explicit lower and upper byte bounds (`pubkey`: `32..=65535` B; `source_device_id` & `target_device_pk`: `16..=65535` B; `revocation_receipt`: `1..=65535` B) and encodes `pubkey`, `source_device_id`, and `target_device_pk` with explicit big-endian 16-bit length prefixes (`uint16_be(len) || bytes`, e.g., `0x0028 || <40 bytes>`).

---

<!-- LAYER-1-START -->
## Layer 1 — Core Normative Layer (Hardware-Agnostic EIP-8559 Amendment)

> **Scope Rule**: Everything inside Layer 1 is strictly hardware- and vendor-neutral and is designed for direct inclusion in `EIPS/eip-8559.md` without introducing any platform-specific dependency or breaking `interchange_format_version = "6"` parsers.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this section are to be interpreted as described in RFC 2119 and RFC 8174.

### 1.1 Canonical `used_leaf_ranges` Specification

To guarantee deterministic hashing, eliminate parser-differential ambiguities across constrained signers, and prevent integer-overflow bugs at `2**32 - 1`:

1. **Canonical Integer String Encoding**:
   - Every `first` and `last` field MUST be encoded as a base-10 non-negative integer string matching `^(0|[1-9][0-9]{0,9})(?![\r\n])$` (anchored end-of-string `\Z`, rejecting trailing `\n` or `\r`, no leading zeros except `"0"`, no `+`/`-` signs, no whitespace) whose parsed numeric value lies in `[0, 4294967295]` (`0 <= v <= 2**32 - 1`).
   - Every `slot`, `source_epoch`, and `target_epoch` string MUST match `^(0|[1-9][0-9]{0,19})(?![\r\n])$` (rejecting trailing `\n`/`\r`) with value in `[0, 2**64 - 1]`.
   - Any entry violating these string or bounds rules MUST be rejected (`INVALID_UINT_STRING`).
2. **Interval Ordering & Non-Adjacency (Exporter Normative vs. Two Importer Modes)**:
   - For every range `r[i]`, `r[i].first <= r[i].last` MUST hold (`INVALID_RANGE_ORDER`).
   - **Exporter Normative (`MUST`)**: Exporters MUST coalesce overlapping and adjacent intervals and emit `used_leaf_ranges` in strictly ascending, disjoint, strictly non-adjacent canonical form. For every adjacent pair `(r[i-1], r[i])` with `i >= 1`:
     ```text
     r[i-1].last < 2**32 - 1   AND   (r[i].first - r[i-1].last) >= 2
     ```
     - Note the overflow-safe formulation: evaluating `r[i-1].last + 1` in 32-bit unsigned arithmetic overflows when `r[i-1].last == 4294967295`. Checking `r[i-1].last < u32::MAX` first forbids any trailing entry after `4294967295` (`U32_MAX_TRAILING_RANGE`), and once `r[i].first > r[i-1].last` is established, subtracting `(r[i].first - r[i-1].last) >= 2` cannot underflow or overflow in `u32`.
   - **Strict Importer Mode (Mandatory when `source_frozen == true`, Recommended for Constrained `#![no_std]` Signers)**: Importers MUST reject non-canonical ranges with explicit diagnostics:
     - `r[i-1].last == 4294967295` followed by any `r[i]` -> `U32_MAX_TRAILING_RANGE`
     - `r[i].first < r[i-1].first` -> `NON_CANONICAL_UNSORTED`
     - `r[i].first <= r[i-1].last` -> `NON_CANONICAL_OVERLAP`
     - `(r[i].first - r[i-1].last) < 2` -> `NON_CANONICAL_ADJACENT`
   - **Legacy-Compatible General Importer Mode (`source_frozen` absent or `false`)**: Because upstream `EIP-8559@a38a2ca2` (L227) permits unsorted or overlapping intervals in legacy files, general-purpose importers MAY accept non-canonical legacy unattested files by validating `0 <= first <= last <= 2**32 - 1`, emitting a non-canonical input warning, and normalizing all ranges via monotonic set union before importing. Constrained strict importers reject non-canonical legacy files and require an offline canonicalization pass first.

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

### 1.2 Byte-Length Bounds, Duplicate `pubkey` Rules & Missing vs. Empty `used_leaf_ranges`

1. **Explicit Byte-Length Bounds (`uint16_be` Framing & DoS Ceiling)**:
   - All hex strings MUST match `^0x([0-9a-fA-F]{2})*(?![\r\n])$` (strict end-of-string `\Z`, rejecting odd-length strings, non-hex characters, or trailing `\n`/`\r` as `INVALID_HEX`). A 0-byte `"0x"` value passes format checking and MUST be rejected uniformly by length validation (`INVALID_HEX_LENGTH`) whenever `min_bytes >= 1`.
   - `pubkey`: `0x`-prefixed even-length hex encoding `32..=65535` bytes (`64..=131070` hex chars). Values outside `[32, 65535]` bytes (including `"0x"`) MUST be rejected (`INVALID_HEX_LENGTH`) both in schema validation and in standalone parsers.
   - `source_device_id` and `target_device_pk`: `0x`-prefixed even-length hex encoding `16..=65535` bytes (`32..=131070` hex chars); rejected otherwise (`INVALID_HEX_LENGTH`, including `"0x"`).
   - `revocation_receipt`: `0x`-prefixed even-length hex encoding `1..=65535` bytes (`2..=131070` hex chars); rejected otherwise (`INVALID_HEX_LENGTH`, including empty `"0x"`).
2. **Missing vs. Empty `used_leaf_ranges` (Fail-Safe Distinction)**:
   - `used_leaf_ranges` is a REQUIRED array on every `data[i]` element.
   - If `used_leaf_ranges` is omitted, `null`, or not a JSON array, an importer MUST reject the file (`MISSING_REQUIRED_FIELD`). An omitted field MUST NEVER be interpreted as "zero leaves used."
   - An explicit empty array `"used_leaf_ranges": []` is valid and means the key has not used or reserved any leaf yet.
3. **Duplicate `pubkey` Entries**:
   - Exporters MUST emit at most one `data[i]` object per unique `pubkey` (compared by canonical lowercase decoded bytes).
   - If an input file contains multiple `data[]` items with the same `pubkey` and **any** of those items sets `source_frozen == true`, the importer MUST reject the entire file (`DUPLICATE_PUBKEY_FROZEN`). Allowing split entries alongside a frozen attestation would permit an adversary to splice unattested ranges or watermarks alongside an attested entry.
   - If all duplicate entries for a `pubkey` are legacy unattested (`source_frozen` absent or `false`), a legacy-compatible importer MAY merge their `used_leaf_ranges`, `signed_blocks`, and `signed_attestations` via monotonic set union (preserving full safety) and SHOULD emit a warning (`DUPLICATE_PUBKEY_UNFROZEN_MERGE_REQUIRED`).

### 1.3 Wire-Compatible Freeze Extension (`interchange_format_version = "6"`)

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
- `source_device_id` (REQUIRED, `string`): `0x`-prefixed even-length hex encoding (`16..=65535` bytes) of the source signer's hardware-rooted attestation public key or device identity commitment.
- `target_binding` (OPTIONAL, `object`): Binds the handover bundle to a single destination signer so that any third device holding a backup of the same validator seed cannot replay the bundle:
  - `target_device_pk` (REQUIRED, `string`): `0x`-prefixed even-length hex attestation public key of the sole authorized destination device (`16..=65535` bytes). MUST NOT equal `source_device_id` (`SELF_TARGET_BINDING`).
  - `target_nonce` (REQUIRED, `string`): 32-byte `0x`-prefixed hex random challenge generated by or for the destination device. MUST NOT be all zeros (`ZERO_TARGET_NONCE`).
  - `transfer_id` (REQUIRED, `string`): 32-byte `0x`-prefixed hex digest computed deterministically as specified in Section 1.4.
  - **Strict Default for Unbound Bundles**: If `target_binding` is omitted (`binding_mode = 0x00`), importers MUST reject the bundle by default (`UNBOUND_NOT_ALLOWED`). Importers MAY accept an unbound frozen bundle ONLY when the operator passes an explicit opt-in switch (e.g., `--allow-unbound`), and MUST still emit `UNBOUND_HANDOVER_WARNING`.
- `revocation_receipt` (REQUIRED, `string`): `0x`-prefixed even-length hex encoding (`1..=65535` bytes) of the source signer's persistent, non-reversible revocation proof committed before signing.
- `evidence` (REQUIRED, `object`): Non-empty profile-specific JSON object containing the cryptographic proof(s) binding `H_handover` to `source_device_id` and `revocation_receipt`.

#### External Trust Policy Inputs (Mandatory Boundary for Offline Verifiers)

An offline verifier CANNOT determine the local chain's `genesis_validators_root`, the authentic `source_device_id` of the retiring board, or the local destination signer's `target_device_pk` solely from self-reported fields inside an untrusted JSON file. Production importers and verification CLIs MUST accept externally pinned policy parameters and compare all sensitive byte fields in **constant time** (e.g., `hmac.compare_digest` / constant-time byte equality):

| External Policy Input | Failure Code / Diagnostic | Security Role |
| :--- | :--- | :--- |
| `--expected-gvr <hex32>` | `GVR_MISMATCH` | Pins the local Ethereum network `genesis_validators_root` against cross-chain bundle replay. |
| `--pinned-source-device-id <hex>` | `SOURCE_DEVICE_MISMATCH` (or `UNVERIFIABLE_UNFROZEN_WITH_PIN` if document is unfrozen) | Pins the known hardware identity of the retiring source signer so an attacker cannot substitute a self-generated attestation keypair; MUST fail closed (`UNVERIFIABLE_UNFROZEN_WITH_PIN`) rather than silently succeeding when the file carries no `handover_attestation`. |
| `--local-target-device-pk <hex>` | `TARGET_DEVICE_MISMATCH` (or `UNVERIFIABLE_UNFROZEN_WITH_PIN` if document is unfrozen) | Pins the importing device's own hardware attestation public key to block replay across cloned backups; MUST fail closed (`UNVERIFIABLE_UNFROZEN_WITH_PIN`) when the file carries no `handover_attestation`. |
| `--allow-unbound` (boolean opt-in) | `UNBOUND_NOT_ALLOWED` (when absent) | Prevents silent acceptance of unbound (`binding_mode = 0x00`) bundles; default is strict rejection. |
| *(All external pins omitted on a frozen document)* | Note: `EXTERNAL_PINS_NOT_PROVIDED_OFFLINE_SELF_CONSISTENCY_ONLY` | Explicitly warns the caller that only offline self-consistency (schema, canonical ranges, digest, and self-reported key signature) was checked without external chain/device trust anchors. |

### 1.4 Canonical `transfer_id` & Core Unified Digest `H_handover`

All multi-byte integers in this section are **unsigned big-endian** (`uint16_be`, `uint32_be`, `uint64_be`). Every variable-length byte sequence and list is prefixed with its exact length, making the preimage encoding mathematically injective (zero ambiguity or concatenation collisions). All byte-string equality checks on digests, device keys, GVR, and receipts MUST use constant-time comparison.

#### 1.4.1 Target-Binding Digest (`transfer_id`)

When `target_binding` is present:

```text
transfer_id = SHA-256(
    ASCII("EIP-8559-TARGET-BIND-V1")           // 23 bytes
    || uint16_be(len(target_device_pk_bytes))  // 2 bytes (16..=65535)
    || target_device_pk_bytes                  // 16..=65535 bytes
    || uint16_be(len(target_nonce_bytes))      // 2 bytes (= 0x0020)
    || target_nonce_bytes                      // 32 bytes, non-zero
)
```

Importers MUST recompute `transfer_id` from `(target_device_pk, target_nonce)` and reject mismatches in constant time (`TRANSFER_ID_MISMATCH`). When a destination signer enforces local target binding, it MUST verify `target_device_pk == local_device_pk` in constant time (`TARGET_DEVICE_MISMATCH`).

#### 1.4.2 Core Unified Handover Digest (`H_handover`)

Before computing `H_handover`, the verifier MUST validate that `used_leaf_ranges` is canonical (Section 1.1), that all hex lengths obey Section 1.2 (`pubkey`: `32..=65535` B; `source_device_id`: `16..=65535` B; `revocation_receipt`: `1..=65535` B), and that every attestation satisfies `source_epoch <= target_epoch`.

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
    || uint16_be(len(pubkey_bytes))            // 2 bytes (32..=65535; 0x0028 for 40-byte key)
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
    || uint16_be(len(source_device_id_bytes))  // 2 bytes (16..=65535)
    || source_device_id_bytes                  // 16..=65535 bytes
    || (0x00 if target_binding is absent       // explicit binding_mode tag
        else 0x01 || transfer_id_32B)          // 1 byte (unbound) or 33 bytes (bound)
    || uint32_be(len(revocation_receipt_bytes))// 4 bytes (1..=65535)
    || revocation_receipt_bytes                // 1..=65535 bytes
)
```

Because `binding_mode` (`0x00` vs `0x01 || transfer_id`) is hashed directly into `H_handover`, stripping `target_binding` from a target-bound export changes `H_handover` and immediately invalidates the hardware attestation signature (`SIGNATURE_INVALID`)—even if `--allow-unbound` is enabled.

### 1.5 Normative Exporter Requirement: Freeze-and-Readback-Before-Attest

An exporter emitting `"source_frozen": true` MUST execute the following state transitions strictly in order, with zero interleaving of operational signing:

1. **Quiesce & Lock**: Halt all consensus signing paths for the exported key (and all co-resident keys if revocation is device-wide) inside the isolated signing boundary.
2. **Snapshot Canonical State**: Compute the complete closed leaf set `U` (canonicalized per Section 1.1) and highest slashing-protection history (`signed_blocks`, `signed_attestations`).
3. **Durable Revocation Commit**: Write the persistent, non-reversible `revocation_receipt` (bound to `transfer_id` when `target_binding` is present) to tamper-resistant non-volatile storage.
4. **Readback Verification**: Read back the persisted `revocation_receipt` from non-volatile storage and verify constant-time byte-for-byte equality with the committed value.
5. **Fail-Closed Poisoning on Write/Readback Error**: If Step 3 or Step 4 fails, the exporter MUST permanently lock its in-memory signing state and MUST NOT sign `H_handover` or emit `"source_frozen": true`.
6. **Attest & Emit**: Only after Step 4 succeeds, compute `H_handover`, sign/attest `H_handover` using the hardware-rooted attestation key, and emit the JSON interchange document.

### 1.6 Recovery Preconditions for Mistyped `target_device_pk` or Missing Tombstone

When an operator exports a frozen bundle bound to `target_device_pk`, two operational failure modes can occur: (i) the operator mistyped `target_device_pk`, or (ii) the intended destination device `C` died after or before potentially importing the bundle. Separately, the source device `A` itself may suffer catastrophic physical destruction before emitting a frozen bundle.

**Fundamental Cryptographic Limitation & Hard Precondition (No Unproven History Gaps)**:
1. **A dead target device `C` does NOT prove `C` never signed before dying**: `A`'s freeze attestation proves only `A`'s history up to `A`'s revocation—it CANNOT cover any leaf burned or consensus message signed by `C` if `C` ever unlocked and signed before failing.
2. **Chain telemetry or finalized epochs + margin CANNOT bound unbroadcast signatures or locally reserved leaves**: If a writer (`A` or `C`) signed or reserved a leaf in persistent storage before crashing without broadcasting the signature, on-chain telemetry is strictly a *lower bound*, never a cryptographic upper bound.
3. **Mandatory Hard Precondition to Re-Enable Signing**: A replacement device `B` MAY resume signing with the same validator key **ONLY IF BOTH**:
   - **All potential writers** (the source device `A` AND any target device `C` that could ever have unlocked the validator seed) are **permanently stopped** (physically destroyed or cryptographically revoked with zero ability to sign again), **AND**
   - **A credible conservative upper bound** covering every potential writer's complete used/reserved leaf set AND all three anti-slashing watermarks (`block_slot`, `source_epoch`, `target_epoch`) is established and merged atomically into `B` before unlocking signing.
4. **Fail-Closed Default When Precondition Fails**: Whenever an operator **cannot** establish that all potential writers are permanently stopped OR **cannot** establish a conservative upper bound on unbroadcast signatures and locally pre-reserved leaves, the replacement signer **MUST remain locked**, or the operator **MUST rotate / voluntarily exit the validator key (Key Rotation / Exit)** rather than risk catastrophic OTS leaf reuse or slashing.
5. **Role of M-of-N Administrative Quorum**: M-of-N threshold approval exists **solely for high-risk human authorization and immutable audit logging**. M-of-N signatures **NEVER substitute for missing cryptographic history proof** and do not eliminate leaf-reuse or slashing risk if the hard precondition above is violated.

| Recovery Scenario | Necessary Precondition to Unlock Same Key | Mandatory Guards & Mandatory Fail-Closed Fallback |
| :--- | :--- | :--- |
| **Path A — Source-Verified Mistyped / Dead-Target Recovery** | `A`'s valid frozen bundle (`source_frozen == true`) proves `A` is permanently revoked; AND the operator verifies out-of-band that either (a) no device holding the validator seed ever possessed `target_device_pk` (pure typo), or (b) target device `C` is permanently stopped and never unlocked/signed (or `C`'s full leaf/watermark history is also recovered AND target board `C` is still proved permanently stopped from signing). | 1. Verify `H_handover`, `revocation_receipt`, and `evidence` against pinned `source_device_id` and `expected_gvr`.<br>2. Require M-of-N quorum explicitly authorizing the override and recording an immutable audit entry (authorization/audit only, not history proof).<br>3. Atomically merge the union of all known used/reserved leaf ranges (plus disjoint partition or conservative skip-ahead if `C`'s pre-death state is bounded) and all three watermarks (`block_slot`, `source_epoch`, `target_epoch`).<br>4. **If `C` could have unlocked and signed without bounded history**: **MUST stay locked or rotate/exit the validator key.** |
| **Path B — Dead-Source No-Tombstone Recovery** | Source device `A` suffered irreversible physical destruction before emitting `source_frozen == true`, AND every other device holding the seed is permanently stopped, AND the operator possesses a credible conservative upper bound on `A`'s maximum reserved leaf index and watermarks (e.g., from deterministic fixed-partition bounds or complete pre-crash audit logs). | 1. Require M-of-N quorum + explicit dead-source confirmation + immutable audit record (authorization/audit only, not history proof).<br>2. Persist the conservative upper-bound closed leaf interval and monotonically elevate all three watermarks (`block_slot`, `source_epoch`, `target_epoch`) above the conservative bound before enabling signing.<br>3. **If unbroadcast signatures or locally pre-reserved leaves cannot be credibly upper-bounded** (noting that chain telemetry / finalized epoch + margin is NOT a cryptographic upper bound): **MUST stay locked or rotate/exit the validator key.** |

### 1.7 Proposed Unified Markdown Diff Against `EIPS/eip-8559.md` (`a38a2ca2e7cd25b32281c1c55eeccc290a2e77f8`)

```diff
diff --git a/EIPS/eip-8559.md b/EIPS/eip-8559.md
index 64b128b..e3badc6 100644
--- a/EIPS/eip-8559.md
+++ b/EIPS/eip-8559.md
@@ -128,4 +128,56 @@ A valid interchange file is one that adheres to the following JSON schema, and i
               ]
             }
+          },
+          "source_frozen": {
+            "type": "boolean",
+            "description": "Optional. If true, asserts the exporting signer is permanently frozen and requires handover_attestation"
+          },
+          "handover_attestation": {
+            "type": "object",
+            "description": "Optional hardware-agnostic freeze attestation envelope; REQUIRED iff source_frozen is true",
+            "properties": {
+              "attest_schema_version": {
+                "type": "string",
+                "const": "1"
+              },
+              "profile": {
+                "type": "string"
+              },
+              "source_device_id": {
+                "type": "string"
+              },
+              "target_binding": {
+                "type": "object",
+                "properties": {
+                  "target_device_pk": {
+                    "type": "string"
+                  },
+                  "target_nonce": {
+                    "type": "string"
+                  },
+                  "transfer_id": {
+                    "type": "string"
+                  }
+                },
+                "required": [
+                  "target_device_pk",
+                  "target_nonce",
+                  "transfer_id"
+                ]
+              },
+              "revocation_receipt": {
+                "type": "string"
+              },
+              "evidence": {
+                "type": "object"
+              }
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
@@ -225,5 +277,15 @@ any(leaf_range.first <= leaf_index <= leaf_range.last
 - A signer must refuse an interchange file whose `genesis_validators_root` is not the one of its chain.

-- Each item of `used_leaf_ranges` is a range of leaves. Its `first` and `last` are decimal integers between `0` and `2**32 - 1`, and both are included in the range, so `first` is lower than or equal to `last`. Ranges may overlap and come in any order. A key that has not signed yet has no range.
+- Each item of `used_leaf_ranges` is a range of leaves. Its `first` and `last` MUST be canonical base-10 integer strings matching `^(0|[1-9][0-9]{0,9})(?![\r\n])$` (rejecting trailing `\r`/`\n`) representing values in `[0, 2**32 - 1]`, with `first <= last`. Exporters MUST coalesce overlapping and adjacent ranges and emit `used_leaf_ranges` in strictly ascending, disjoint, non-adjacent order: for every `i >= 1`, `r[i-1].last < 2**32 - 1` and `(r[i].first - r[i-1].last) >= 2`. Frozen bundles (`source_frozen: true`) MUST reject non-canonical ranges. For legacy unattested files (`source_frozen` absent or `false`), general-purpose importers MAY accept unsorted, overlapping, or adjacent ranges by normalizing them via set union with a warning, whereas strict constrained importers reject non-canonical ranges. A key that has not signed yet has an empty array `[]`; omitting `used_leaf_ranges` MUST be rejected rather than treated as empty.
+
+- Exporters MUST emit at most one `data` entry per `pubkey`. Implementations MUST enforce explicit byte-length lower and upper bounds (`pubkey`: `32..=65535` bytes; `source_device_id` and `target_device_pk`: `16..=65535` bytes; `revocation_receipt`: `1..=65535` bytes; rejecting empty `"0x"` as `INVALID_HEX_LENGTH` and trailing `\r`/`\n` as invalid). If an input contains duplicate `pubkey` entries and any entry sets `source_frozen: true`, importers MUST reject the file.
+
+- `source_frozen` and `handover_attestation` are OPTIONAL for backwards compatibility with `interchange_format_version: "6"`. Implementations MUST enforce the biconditional equivalence `source_frozen === true <-> handover_attestation` present (`FROZEN_WITHOUT_ATTESTATION` / `ATTESTATION_WITHOUT_FROZEN`). When `source_frozen` is absent or `false`, importers MUST remain able to parse valid files meeting version and length constraints and SHOULD warn that source revocation is unattested. When `source_frozen` is `true`, `handover_attestation` MUST be present and verified over the canonical SHA-256 digest `H_handover` (binding `attest_schema_version`, `interchange_format_version`, `0x01`, `profile`, `genesis_validators_root`, `uint16_be(len(pubkey)) || pubkey`, canonical `used_leaf_ranges`, sorted/deduplicated `signed_blocks` and `signed_attestations`, `uint16_be(len(source_device_id)) || source_device_id` (`16..=65535` B), `binding_mode` (`0x00` or `0x01 || transfer_id`), and `uint32_be(len(revocation_receipt)) || revocation_receipt` (`1..=65535` B)).
+
+- Note that the inline JSON Schema snippet above is concise; full machine-checkable validation rules (including conditional `source_frozen <-> handover_attestation` constraints, trailing-newline rejection, and explicit byte-length bounds) are defined by the companion Draft 2020-12 Schema and reference verifier, and implementations MUST enforce all normative semantic constraints stated in this specification.
+
+- Before emitting `source_frozen: true`, an exporter MUST persist its non-reversible `revocation_receipt`, read it back to confirm durability, lock signing on any persistence/readback failure, and only then produce the attestation over `H_handover`.
+
+- When `target_binding` is present, `transfer_id = SHA-256("EIP-8559-TARGET-BIND-V1" || uint16_be(len(target_device_pk)) || target_device_pk || uint16_be(len(target_nonce)) || target_nonce)` binds the bundle to a single destination signer. Importers MUST reject unbound frozen bundles (`target_binding` absent) unless an explicit policy opt-in is enabled, MUST reject `target_device_pk` mismatches (`TARGET_DEVICE_MISMATCH`) against their local pinned identity because an offline signer cannot prove no live device holds the bound target key, and MUST fail closed (`UNVERIFIABLE_UNFROZEN_WITH_PIN`) if external device pins are supplied for an unfrozen document.

 - The ranges of a key must contain every leaf at which the key may have signed, including a leaf reserved for a signature that may have been made. Every leaf outside them is treated as unused.
@@ -249,4 +311,6 @@ This format follows version 5 of [EIP-3076](./eip-3076.md), whose keys are BLS k
 This specification is not compatible with [EIP-3076](./eip-3076.md). A signer that supports both formats tells them apart by `interchange_format_version`.

+Adding optional `source_frozen` and `handover_attestation` fields inside `data[]` preserves wire compatibility with `interchange_format_version: "6"` for legacy parsers and offline auditors, which ignore unknown per-entry fields while still enforcing EIP-8559 leaf-range and slashing-protection rules. For `used_leaf_ranges`, exporters MUST emit canonical ranges and frozen bundles MUST reject non-canonical ranges, while importers distinguish two modes for unattested inputs: strict constrained importers reject non-canonical legacy ranges, whereas legacy-compatible general importers warn and normalize unsorted, overlapping, or adjacent ranges via monotonic set union (remaining compatible with parseable valid inputs meeting version `"6"` and length constraints that omit `source_frozen`).
+

 ## Security Considerations
@@ -264,5 +328,5 @@ For implementers of tools that generate leanXMSS keys, such as deposit tools, we
 - Similarly, your implementation MUST only allow an interchange file to be imported when the validator client or signer is stopped.
 - A client that exported the history of a key to move it to another client MUST NOT sign with this key again, unless it first imports the history of the key from that other client.
-- An interchange file is not authenticated. Anyone who can modify it can remove or shrink a range, and make the importing client reuse leaves. Interchange files should be stored and moved with the same care as the keystores of their keys.
+- An unattested interchange file (`source_frozen` absent or `false`) is not authenticated: anyone who can modify it can remove or shrink a range and induce leaf reuse. Even when `source_frozen: true` is present, authentication depends on the integrity and rollback resistance of the selected `profile` and on externally pinned trust inputs (`genesis_validators_root`, `source_device_id`, and local `target_device_pk`); importers MUST reject unbound bundles unless explicitly opted in, and recovery without cryptographic proof that every potential writer is permanently stopped MUST either stay locked or rotate/exit the validator key.

 ## Copyright
```

### 1.8 Backwards Compatibility & Security Considerations (Layer 1 Summary)

- **Asymmetric Compatibility Model (Not Blanket Bidirectional)**:
  - **Wire & Tooling Compatibility**: Retaining `"interchange_format_version": "6"` allows legacy v6 readers **that ignore unknown per-entry extension fields** (within the bounded version `"6"` and length-constraint scope below) to parse `used_leaf_ranges`, `signed_blocks`, and `signed_attestations` without modification; empirically, `leafcheck 0.4.1` (Section 3) read all 7 positive test vectors with zero `not_read` errors, zero `findings`, and zero `notes` (this empirical observation covers only `leafcheck 0.4.1` on those 7 positive vectors and does not extrapolate to all external v6 importers or auditors).
  - **Exporter Normative (`MUST`)**: Conformant exporters MUST emit canonical ascending, disjoint, non-adjacent `used_leaf_ranges` (strictly stronger than upstream `EIP-8559@a38a2ca2` L227).
  - **Importer Two Modes & Bounded Compatibility Scope**: Frozen bundles (`source_frozen: true`) MUST reject non-canonical ranges, enforce `source_frozen === true <-> handover_attestation` equivalence, and enforce explicit byte-length bounds (`pubkey` `32..=65535` B, `source_device_id`/`target_device_pk` `16..=65535` B, `revocation_receipt` `1..=65535` B). For legacy unattested files, strict constrained importers reject non-canonical ranges to preserve single-pass `O(N)` zero-allocation verification, whereas legacy-compatible general importers warn and normalize unsorted/overlapping/adjacent ranges via monotonic set union—limiting backwards compatibility strictly to parseable valid inputs meeting version (`"6"`) and length constraints rather than arbitrary malformed or oversized legacy files.
- **Anti-Downgrade & Anti-Strip Resistance**: `attest_schema_version` (`0x01`) and `binding_mode` (`0x00` vs `0x01 || transfer_id`) are committed inside `H_handover`. Downgrading `attest_schema_version` fails version dispatch (`UNSUPPORTED_ATTEST_VERSION`); stripping `target_binding` mutates `H_handover` and breaks the source signature (`SIGNATURE_INVALID`) even under `--allow-unbound`.
- **Anti-Split-Entry Resistance**: Rejecting duplicate `pubkey` arrays whenever any item sets `source_frozen: true` prevents an attacker from appending unattested entries beside an attested entry.
<!-- LAYER-1-END -->

---

## Layer 2 — Pluggable Hardware Profile Layer (Registry Appendix)

Each Layer 2 profile defines concrete bindings for `source_device_id`, `revocation_receipt`, and `evidence`, together with an **unvarnished physical trust boundary** disclosing what the hardware can and cannot prove.

> **Verification Scope Disclaimer for Non-OP-TEE Profiles**: The reference verifier [`verify_eip8559_ext.py`](scripts/verify_eip8559_ext.py) executes genuine RFC 8032 Ed25519 signature verification and exact 48-byte `AnchorV5` preimage reconstruction for `optee-rpmb-v5`. The three non-OP-TEE profile vectors (`pos_05` `aws-nitro-v1`, `pos_06` `ledger-se-v1`, `pos_07` `intel-tdx-sgx-v1`) are **structural and digest-binding examples only** (`MOCK_PROFILE_ENVELOPE_STRUCTURAL_ONLY`); they do **not** perform real hardware certificate-chain verification, AWS Nitro Root CA COSE_Sign1 validation, Secure Element genuine-check CA verification, or Intel DCAP Quote v4 / PCK TCB collateral validation.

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
  2. Verify `evidence.handover_digest == H_handover` in constant time (`HANDOVER_DIGEST_MISMATCH`).
  3. Reconstruct `prev_anchor` and `expected_receipt` (48 B) and verify constant-time equality with `revocation_receipt` (`REVOCATION_RECEIPT_MISMATCH`).
  4. Verify externally pinned `--expected-gvr`, `--pinned-source-device-id`, and `--local-target-device-pk` in constant time.
- **Explicit Non-Interchangeability With `tz-eth-signer v0.5.0-rc.4` `tz_handover`**: Existing `v0.5.0-rc.3/rc.4` exports place proof metadata under `tz_handover` with `attest_schema_version = 2` and repository-specific domain separation prefixes (`TZ-EIP8559-TARGET-V5` / `TZ-EIP8559-HANDOVER-V5`), whereas this EIP-8559 extension uses `handover_attestation` with `attest_schema_version = "1"` and vendor-neutral domain prefixes (`EIP-8559-TARGET-BIND-V1` / `EIP-8559-HANDOVER-V1`). Although both share the same 48-byte `AnchorV5` `TZ-REVOKE-V5` receipt preimage, **`v0.5.0-rc.4` `tz_handover` exports and this RFC's `handover_attestation` format are NOT directly wire-interchangeable**; production adoption requires an explicit `v0.6` wire-format adapter/upgrade.
- **Physical Trust Boundary (Zero Sugarcoating)**:
  - Rollback resistance relies on physical eMMC RPMB HMAC-SHA256 write-counter hardware fused with a per-SoC OTP/HUK key (`CFG_RPMB_FS=y`, `CFG_REE_FS=n`).
  - Emulated QEMU OP-TEE testing (`RPMB_EMU=1`, file-backed RPMB) validates TA state-machine logic and protocol correctness, **not** physical silicon eMMC durability or bus-level fault injection.
  - Physical chip decapsulation, EM/voltage glitching of the ARM SoC, or a compromised boot chain prior to TrustZone lockdown are outside software-only defense and require Secure Boot + physical tamper enclosures.

### 2.2 Profile `aws-nitro-v1` (AWS Nitro Enclaves + KMS — Structural / Digest Example)

- **`source_device_id`**: 32-byte SHA-256 commitment `SHA-256(b"EIP-8559-NITRO-ID-V1" || pcr0 || pcr1 || pcr2 || enclave_ephemeral_pk)`.
- **`revocation_receipt`**: Encoded KMS key revocation receipt (e.g., KMS `DisableKey` / `ScheduleKeyDeletion` response commitment or attested KMS policy-update digest bound to `transfer_id`) preventing the source Enclave's IAM role from ever unwrapping the validator seed again.
- **`evidence` Fields**:
  - `enclave_pcr0` (`hex48`): SHA-384 measurement of the Nitro Enclave image (`EIF`).
  - `kms_key_arn_hash` (`hex32`): SHA-256 of the KMS CMK ARN guarding the validator seed ciphertext.
  - `cose_sign1_attestation_doc` (or `cose_sign1_mock_envelope` in structural test fixtures): CBOR/COSE_Sign1 Nitro Attestation Document signed by the AWS Nitro Attestation PKI root CA, with `user_data == H_handover` and `public_key` matching the enclave key.
  - `handover_digest` (`hex32`): Must equal `H_handover`.
- **Verification Steps**:
  1. Validate the COSE_Sign1 signature chain up to the pinned AWS Nitro Attestation Root Certificate and verify certificate validity window (not executed by the offline structural fixture verifier).
  2. Verify `PCR0/PCR1/PCR2` match the audited signer image measurements and `user_data == H_handover`.
  3. Verify `revocation_receipt` via authenticated CloudTrail / KMS key-state check confirming the source Enclave's decryption grant is permanently revoked.
- **Physical Trust Boundary (Zero Sugarcoating)**:
  - Nitro Enclaves possess **no local non-volatile monotonic storage** inside the enclave. Revocation and anti-rollback depend entirely on external state (AWS KMS policy/key state + AWS IAM control plane + Nitro Hypervisor integrity).
  - A compromised AWS account root / KMS administrator or a Nitro hypervisor vulnerability can roll back external storage or re-authorize decryption; therefore `aws-nitro-v1` is strictly weaker on physical rollback independence than hardware-monotonic RPMB/SE roots.

### 2.3 Profile `ledger-se-v1` (Smart-Card Secure Element Hardware Wallet — Structural / Digest Example)

- **`source_device_id`**: 32-byte SHA-256 fingerprint of the Secure Element's device attestation public key (certified by the manufacturer's genuine-check root CA) bound to the validator app measurement.
- **`revocation_receipt`**: Signed SE non-volatile memory (NVM) wipe/lock counter receipt proving the key slot's monotonic state flag transitioned to `REVOKED` (or the seed slot was zeroized in NVM).
- **`evidence` Fields**:
  - `se_cert_chain_hash` (`hex32`) / `se_cert_chain`: Device certificate chain rooted in the vendor genuine-check CA.
  - `app_measurement` (`hex32`): Hash of the installed signing application binary.
  - `ecdsa_secp256k1_sig` (or `ed25519_sig` / mock field in structural fixtures): Hardware attestation signature over `H_handover`.
  - `handover_digest` (`hex32`): Must equal `H_handover`.
- **Verification Steps**:
  1. Verify device certificate chain against the pinned vendor root CA and verify `app_measurement` matches the audited signer app (not executed by the offline structural fixture verifier).
  2. Verify the hardware signature over `H_handover` and confirm `revocation_receipt` binds `transfer_id` and the post-freeze NVM counter.
- **Physical Trust Boundary (Zero Sugarcoating)**:
  - Strong physical side-channel and tamper resistance (EAL5+/EAL6+ Secure Element silicon), with real internal NVM monotonic state.
  - Trust depends on the vendor's attestation root CA, firmware signing key governance, and closed-source SE OS kernel; additionally, low-throughput APDU interfaces and manual screen confirmation make SEs poorly suited for high-frequency unattended automated signing.

### 2.4 Profile `intel-tdx-sgx-v1` (Intel TDX / SGX Confidential Computing + DCAP — Structural / Digest Example)

- **`source_device_id`**: 32-byte SHA-256 commitment over `(MRTD/MRENCLAVE || MRSIGNER || PCK_pubkey_hash)`.
- **`revocation_receipt`**: External monotonic revocation witness (e.g., discrete TPM 2.0 `TPM2_NV_Increment` signed quote, HSM revocation receipt, or Byzantine-fault-tolerant Raft/KMS quorum receipt) bound to `transfer_id`.
- **`evidence` Fields**:
  - `mrtd` (`hex48`) or `mrenclave` (`hex32`): Confidential VM / enclave measurement.
  - `dcap_quote_v4` (or `dcap_quote_v4_mock` in structural fixtures): Intel DCAP Quote v4 with `report_data[0..32] == H_handover`.
  - `nv_counter_id` (`uint64_decimal_string`): Identifier of the external monotonic counter / witness used to persist revocation.
  - `handover_digest` (`hex32`): Must equal `H_handover`.
- **Verification Steps**:
  1. Verify DCAP Quote v4 via PCK certificate chain, Intel Root CA, QE Identity, and TCB Info collateral (rejecting revoked or out-of-date microcode TCB levels; not executed by the offline structural fixture verifier).
  2. Verify `MRTD`/`MRENCLAVE` matches the audited signer binary and `report_data[0..32] == H_handover`.
  3. Independently verify the external `revocation_receipt` (TPM 2.0 AK quote or quorum receipt) proving the old state can no longer be unsealed.
- **Physical Trust Boundary (Zero Sugarcoating)**:
  - Modern Intel TDX and SGX CPUs **lack an internal monotonic non-volatile counter** (SGX monotonic counters were deprecated on Ice Lake+ platforms). Without an external tamper-resistant monotonic root (discrete TPM 2.0 NV index, HSM, or BFT quorum), a malicious host OS can snapshot and roll back sealed disk state at will.
  - Also exposed to CPU microarchitectural side channels and Intel PCS/TCB supply-chain trust.

---

## 3. Machine-Readable Artifacts & Empirical Verification

| Artifact | Path | Verification Result |
| :--- | :--- | :--- |
| Draft 2020-12 JSON Schema | [`docs/rfc/schemas/eip-8559-ext.schema.json`](schemas/eip-8559-ext.schema.json) | Meta-schema validated with `jsonschema 4.26.0` (`32..=65535` B `pubkey`, `16..=65535` B device IDs, `1..=65535` B `revocation_receipt`, `(?![\r\n])$` trailing-newline rejection) |
| Positive & Adversarial Test Vectors | [`docs/rfc/vectors/eip8559/manifest.json`](vectors/eip8559/manifest.json) | 7 positive (4 profiles + legacy compat + `u32::MAX` + unbound opt-in warning) + 12 adversarial negative (`neg_01`..`neg_11` incl. `neg_09a`/`neg_09b` and `neg_11_pubkey_exceeds_u16_max`) |
| Automated Verifier | [`docs/rfc/scripts/verify_eip8559_ext.py`](scripts/verify_eip8559_ext.py) | `46/46` PASS (`19` vectors + `27` self-tests: external policy pins, unfrozen-with-pin `UNVERIFIABLE_UNFROZEN_WITH_PIN`, frozen-without-pins offline-only note, `--allow-unbound`, `u16` upper/lower & `"0x"` length bounds, and trailing LF/CR regressions; `hmac.compare_digest` everywhere; identical pass with and without `jsonschema`) |
| Upstream `leafcheck 0.4.1` Compat | [`docs/rfc/scripts/verify_leafcheck_compat.py`](scripts/verify_leafcheck_compat.py) | `8/8` PASS (`7/7` positive vectors `exit=0, findings=[], not_read=[], notes=[]`; same-key old/new directory `exit=1, kind=old_history`) |

### Reproduction Commands

```bash
python3 -B docs/rfc/scripts/verify_eip8559_ext.py
python3 -B docs/rfc/scripts/verify_eip8559_ext.py \
  --file docs/rfc/vectors/eip8559/pos_02_canonical_frozen_optee_target_bound.json \
  --expected-gvr 0x212f13fc4df078b6cb7db228f1c8307566dcecf900867401a92023d7ba99cb5f \
  --pinned-source-device-id 0xcd0741beeabb0887d26bb04ce183c854e588090c86f5876628578a6e92906f31 \
  --local-target-device-pk 0xb075b5912421691a3896bf831fb8410f5c39d360f2207f31d579cea46fbd026c
python3 -B docs/rfc/scripts/verify_leafcheck_compat.py
```
