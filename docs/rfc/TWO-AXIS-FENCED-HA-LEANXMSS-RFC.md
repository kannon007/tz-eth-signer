# Two-Axis Orthogonal Fenced High-Availability Architecture for Stateful `leanXMSS` Ethereum Validators

> **Status**: Original Architecture RFC — Local Review Draft (DO NOT publish externally without maintainer sign-off)
> **Formal Model**: [`formal/rfc/FencedHA.tla`](../../formal/rfc/FencedHA.tla) (`527,972` distinct states, depth `25`, `8` safety invariants incl. `NoResendAfterActivation`, `17/17` normal actions covered, `12/12` TLC checks PASS — bounded Arbitrary-leaf `EIP-8558` model)
> **Companion Specification**: [`docs/rfc/EIP-8559-HARDWARE-HANDOVER-EXTENSION.md`](EIP-8559-HARDWARE-HANDOVER-EXTENSION.md)
> **License**: `MIT OR Apache-2.0`

---

## 中文导读（Executive Summary）

以太坊后量子共识（`EIP-8483` / `EIP-8530` / `EIP-8558`）将共识签名替换为有状态哈希签名 **`leanXMSS`**。每个叶索引都是一次性密钥（OTS），同一叶签两份不同消息即可被伪造；与此同时，即便叶索引绝不复用，分叉/脑裂双活节点仍会触发以太坊共识层四类罚没（双提议、双投票、A 环绕 B、B 环绕 A）。

本 RFC 提出面向双硬件签名器（主板 A + 备板 B）的**双轴正交硬围栏高可用架构（Two-Axis Orthogonal Fenced HA）**，并经 `formal/rfc/FencedHA.tla` 有界穷举模型检验（`2,099,241` 生成状态、`527,972` 去重状态、深度 `25`、8 条安全不变量含事件不变量 `NoResendAfterActivation`、17 个正常动作 100% 覆盖、6 个可达性探针全通、5 个植入缺陷 100% 精确捕获；明确限定验证范围为有界 **Arbitrary-leaf `EIP-8558` 不相交叶分区模型**，不声称覆盖无界执行、全部实现路径、普遍活性、Fixed-leaf `EIP-8530` 非提议职责或无墓碑死板恢复）：

1. **陷阱 1（单轴叶分区双签）**：给出反例证明“仅切分叶区间 `L_A ∩ L_B = ∅`”无法阻断共识层双签，必须正交叠加 Axis 1（互不相交叶分区）与 Axis 2（单调递增 `EpochLease` 时间围栏）。
2. **陷阱 2（仅限 Target 的 FFG 环绕投票）**：给出具体反例 `s_B=104 < s_A=105 < t_A=108 < t_B=111`，提出 **Source-Floor Fencing** 规则 `(A1)(A2)(B1)(B2)(B3 单向激活互斥锁)`，并给出定理 2 四类罚没不可能性的完整数学证明。
3. **陷阱 3（续租竞态与防 DoS）**：设计 **Standby-First 两阶段租约握手**（主板依赖本地可信单调时钟/水位发起严格正步长 `0 < E_2 - E_1 <= MAX_STEP_W` 的签名 `LeaseRenewRequest` -> 备板写前落盘 RPMB **并回读校验通过**后才签发 `D_receipt`，回读失败立即锁定/置 `poison_f3` 而不等同于提交前掉电 -> 主板严格单调 `seq = a_seq + 1` 推进），明确 `(B3)` 永久优先于幂等重返缓存回执（一旦 `role_state_B != Standby`，连同 `lease_seq` 的重放请求也立即拒收，且由 `NoResendAfterActivation` 形式化校验）。
4. **陷阱 4（CAP 边界、Arbitrary vs. Fixed 墓碑规则、无墓碑硬前提与 10 年定量寿命）**：精确证明定理 3（在 `J <= E_1 - 2` 下给出严格不可区分构造，并单独界定 `J = E_1 - 1` 与统一保守策略的关系）；明确区分 **Arbitrary-leaf (`EIP-8558`)** 与 **Fixed-leaf (`EIP-8530`)** 的墓碑快速接管边界（绝不允许仅凭 `max_blk_A + 1` 解锁 `EIP-8559` L237 不传递的非提议固定叶职责）；明确无墓碑恢复的硬前提（所有潜在写者永久停签 + 可信保守上界，否则必须保持锁定或轮换/退出密钥，M-of-N 仅作高危人工授权与审计留痕）；统一 `Δ = W/2` 提前续租口径、`MiB/GiB` 二进制单位、含/不含出块 48 验证者写量及 `EIP-8558` L69/L93/L107 提议期望公式并经 Python 独立复核。
5. **陷阱 5（形式化验证 1-to-1 映射）**：将协议规则与定理逐一映射到升级后的 `formal/rfc/FencedHA.tla`（显式 `currentEpoch`/`justifiedEpoch`、`AttRoots`、拆分异步冻结与接管、双板崩溃清易失态、回执丢包重投、变步长 `MaxStep=2`）实跑数据与 5 个反例轨迹。

---

## 0. Specification Alignment Note

To maintain byte-level accuracy against upstream Ethereum post-quantum drafts as of December 2026:

| Reference | Pinned Commit | Public Key | `pq_data` | Signature | Alignment Note |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **`EIP-8483`** (`EIPS/eip-8483.md`) | `7107043e221513e888054c266b6fb0b1b53b7c1d` (`2026-12-26`, `hegota-devnet-2`, 671 lines) | **40 B** (`P \|\| root`, `20+20 B`) | **80 B** (Validator) / **40 B** (Builder) | **2,264 B** | Authoritative on-chain contract pinning `ethereum/lean-xmss@v0.2` (`85ea0cc2`, `h=32, v=80, w=4, T=160`, 20 B Keccak). |
| **`ERC-8519`** / **`leanVM bindings-v0.26.0`** / **`arm-tz-eth-signer-v5`** | `e4675586` / `5693a0f8` / `58b778ea` | **40 B** | **80 B** / **40 B** | **2,264 B** | Byte-for-byte identical to `EIP-8483@7107043e`. |
| **`EIP-8558`** (`EIPS/eip-8558.md`) | `59cd5a7324ec3d5e34d87223ebe98cd248e4f762` (`2026-12-28`, 213 lines) | 36 B *(lagging prose, L51)* | 72 B *(lagging prose, L51)* | 1,894 B *(lagging prose, L22)* | Defines `CORE_SIZE = 6,144`, `ORBIT_SIZE = 2,048`, `MAX_EFFECTIVE_BALANCE_PQ = 8,192 ETH`, proposer selection across all candidates weighted by effective balance (L69, L107), and orbit reward/penalty scaling (L93). In-flight PR `#13038` proposes removing XMSS preregistrations and voluntary exits. |
| **`EIP-8559`** (`EIPS/eip-8559.md`) | `a38a2ca2e7cd25b32281c1c55eeccc290a2e77f8` (`2026-12-16`, 270 lines) | 32 B *(example, L158/L192)* | N/A | N/A | Example pubkeys await upstream PR `#12996` alignment to 40 B; L223 sets `interchange_format_version = 6`; L227 permits unordered/overlapping legacy ranges; **L237** explicitly states proposer preferences & execution payload envelopes are NOT transferred. |

**Encoding & Implementation Boundary Declarations**:
1. This RFC adopts the frozen **`40 B` public key / `80 B` validator `pq_data` / `40 B` builder `pq_data` / `2,264 B` signature** baseline of `EIP-8483@7107043e`, while encoding `pubkey` in `D_receipt` and `pair_id` with an explicit 16-bit big-endian length prefix (`uint16_be(len(pubkey_bytes)) || pubkey_bytes`) for forward compatibility.
2. **Existing Code vs. Proposed Extension**: In `arm-tz-eth-signer-v5` (`58b778ea`), the implemented V5 Clean-Slate storage (`crates/tz-v5/src/boot_seal.rs`, `swm_table.rs`) commits `SWM_v5` (`4,105 B` = `17` frames) + `ManifestV5` (`208 B` = `1` frame) + `AnchorV5` (`48 B` = `1` frame) = **`19` 256-byte RPMB frames** per snapshot commit, and stores a global `EpochLease` inside `VaultV5`. The dedicated **`LeaseV5` (3-frame RPMB ping-pong object)** analyzed in Section 4.3 is a **proposed RFC extension** not yet implemented in `crates/tz-v5`.

---

## 1. Pitfall 1 — Why Single-Axis Leaf Partitioning Fails & Two-Axis Orthogonal Fencing

### 1.1 Concrete Counterexample Against Single-Axis Leaf Partitioning

A tempting design for HA `leanXMSS` validators (e.g., splitting a key's `2^32` leaves via EIP-8310 `reserved_ranges`) assigns disjoint leaf sets to Primary Board A and Standby Board B:

```text
L_A = { 2k     | k >= 0 }   (even leaves)
L_B = { 2k + 1 | k >= 0 }   (odd leaves)
L_A ∩ L_B = ∅
```

Suppose a network partition isolates Primary A from Standby B's health monitor during slot `100` (epoch `3`):
1. Primary A signs block `B_1` for slot `100` using leaf `l_A = 200 ∈ L_A`.
2. Standby B's failover trigger fires after missed heartbeats; Standby B signs competing block `B_2 != B_1` for slot `100` using leaf `l_B = 201 ∈ L_B`.

**Outcome**: Zero WOTS+C leaf reuse occurred (`200 != 201`), so no secret key material leaked—**yet the validator is 100% slashable on Ethereum consensus** for proposing two distinct blocks at slot `100` (and identically for signing two attestations for target epoch `3` at leaves `202` and `203`). **Single-axis leaf partitioning protects cryptographic key integrity (`NoLeafReuse`), NOT consensus slashing safety.**

### 1.2 Formal Definition: Two-Axis Orthogonal Hard Fencing

Active-standby HA for stateful `leanXMSS` validators therefore requires **two orthogonal hardware-enforced axes**, persisted atomically inside each board's rollback-resistant Secure World storage (e.g., OP-TEE + eMMC RPMB):

- **Axis 1 — Cryptographic Leaf Partition (`L_A ∩ L_B = ∅`)**:
  - Primary A is hard-fenced to leaf domain `L_A` and Standby B to `L_B` with `L_A ∩ L_B = ∅`.
  - Under **Arbitrary-leaf / Orbit mode (`EIP-8558`, arbitrary leaf selection)**: parity striping (`L_A = 2k`, `L_B = 2k + 1`) or half-space partitioning (`L_A = [0, 2^31 - 1]`, `L_B = [2^31, 2^32 - 1]`) gives each board `2^31` independent leaves (`> 26,000` years at `1` signature/epoch) with zero cross-board leaf coordination ever needed.
  - Under **Fixed-leaf mode (`EIP-8530`, deterministic slot/epoch-mapped leaf coordinates)**: `EIP-8530` (L26) defines four duty-mapping categories (slot+type, target epoch, bid reserved range, and general-purpose reserved range) without fixing concrete numerical offsets in the EIP prose (numerical layouts such as `R2`/`R3` bands and `SLOT + 8*slot + offset` used below follow the `arm-tz-eth-signer-v5` `v0.5.0-rc.4` [`docs/ARCHITECTURE_V5.md`](../ARCHITECTURE_V5.md) convention). Because the consensus layer pins slot/epoch-mapped duties to disjoint coordinates, Axis 1 is satisfied implicitly **by Axis 2** during normal timeout failover (disjoint epoch/slot ranges map to strictly disjoint fixed leaf coordinates), while general/bid cursors (`R2`/`R3` in the `v0.5.0-rc.4` layout) use disjoint sub-bands `L_A ∩ L_B = ∅`. **Crucially**, Fixed-leaf tombstone fast-unlock CANNOT rely on `max_blk_A + 1` alone for non-proposal duties (Section 4.1.1).
- **Axis 2 — Temporal Consensus Fence (`EpochLease` + `Source-Floor Fencing`)**:
  - Primary A holds a durable inclusive upper epoch bound `lease_max_A` (`[0, lease_max_A]`).
  - Standby B holds a durable lower epoch floor `floor_B` (`[floor_B, ∞)`).
  - **Core Temporal Disjointness Invariant**: Whenever Primary A has not committed a permanent revocation tombstone (`~a_revoked`),
    ```text
    lease_max_A < floor_B
    ```
    MUST hold across all network delays, crashes, reboots, and partitions.

---

## 2. Pitfall 2 — Target-Only FFG Surround Counterexample, Source-Floor Fencing & Theorem 2

### 2.1 Concrete Counterexample: Why Fencing Only `target_epoch` Fails

Suppose a naive Axis 2 implementation enforces `lease_max_A = 108` and `floor_B = 109` **only on `target_epoch`**:
- Primary A is allowed to sign `(s_A, t_A)` whenever `s_A < t_A <= 108`.
- Standby B (after failover) is allowed to sign `(s_B, t_B)` whenever `s_B < t_B` and `t_B >= 109`.

Now consider an honest reorg or brief justification split during epochs `104..111`:
1. At epoch `108`, Primary A sees justified checkpoint `105` on branch 1 and signs attestation `v_A = (s_A = 105, t_A = 108)` (legal: `105 < 108 <= 108`).
2. Primary A crashes or partitions. At epoch `111`, Standby B activates on branch 2 where the latest justified checkpoint is still `104`, and signs attestation `v_B = (s_B = 104, t_B = 111)` (legal under target-only fencing: `104 < 111` and `111 >= 109`!).
3. Compare `v_A` and `v_B`:
   ```text
   s_B = 104  <  s_A = 105  <  t_A = 108  <  t_B = 111
   ```
   **Standby B's attestation `v_B` strictly surrounds Primary A's attestation `v_A` -> 100% SLASHABLE under Casper FFG!**

### 2.2 Source-Floor Fencing Rules `(A1)(A2)(B1)(B2)(B3)`

To eliminate all four slashing classes—including cross-board surround votes—without inter-board communication during failover, the two hardware boards enforce five hard rules inside their Secure World TCB:

- **(A1) Primary FFG Attestation Rule**: Primary A (`~a_revoked`) may sign attestation `(s_A, t_A)` ONLY IF:
  1. `0 <= s_A < t_A` (strictly valid Casper FFG vote; `(0, 0)` genesis exception disallowed on HA slots),
  2. `t_A <= lease_max_A`,
  3. Local EIP-3076 monotonicity: `s_A >= max_src_A` and `t_A > max_tgt_A`.
- **(A2) Primary Block Proposal Rule**: Primary A (`~a_revoked`) may sign block proposal at slot `sl_A` ONLY IF:
  1. `sl_A <= (lease_max_A + 1) * SPE - 1` (equivalently `floor(sl_A / SPE) <= lease_max_A`),
  2. Local EIP-3076 monotonicity: `sl_A > max_blk_A`.
- **(B1) Standby Source-Floor Attestation Rule**: Standby B may sign attestation `(s_B, t_B)` ONLY IF:
  1. `role_state_B == ActiveFailover` (`b_active == TRUE`),
  2. `0 <= s_B < t_B`,
  3. **Source-Floor Fence**: `s_B >= source_floor_B` and `t_B >= target_floor_B` (where under timeout failover `source_floor_B = target_floor_B = floor_B`),
  4. Local EIP-3076 monotonicity: `s_B >= max_src_B` and `t_B > max_tgt_B`.
- **(B2) Standby Block Proposal Rule**: Standby B may sign block proposal at slot `sl_B` ONLY IF:
  1. `role_state_B == ActiveFailover` (`b_active == TRUE`),
  2. `sl_B >= block_slot_floor_B` (where under timeout failover `block_slot_floor_B = floor_B * SPE`),
  3. Local EIP-3076 monotonicity: `sl_B > max_blk_B`.
- **(B3) One-Way Standby Activation Mutex (Permanently Overrides Receipt Re-Emission)**:
  - While `role_state_B == Standby` (`b_active == FALSE`), Standby B refuses ALL consensus signing duties (`B1`/`B2`) and ONLY processes authenticated `LeaseRenewRequest`s advancing `floor_B`.
  - Transitioning `role_state_B: Standby -> ActiveFailover` (`b_active: FALSE -> TRUE`) is **irreversible** without an administrative re-pairing ceremony (after Primary A is confirmed revoked or permanently stopped).
  - **Strict Priority Over Idempotent Cache**: Once `role_state_B != Standby` (`b_active == TRUE`), Standby B MUST immediately reject **every** `LeaseRenewRequest`—including replays of the already-committed `lease_seq`—and MUST NEVER re-emit a cached `D_receipt` after failover activation, freezing `floor_B` (and thus capping `lease_max_A < floor_B` forever on Primary A).

### 2.3 Theorem 2 (Complete Slashing Impossibility Across All Four Classes)

**Theorem 2.** Assume Primary A and Standby B enforce `(A1)(A2)(B1)(B2)(B3)` and preserve `DisjointActiveEpochLeases`: `(~a_revoked) => (lease_max_A < floor_B)` (with `block_slot_floor_B = floor_B * SPE` on timeout failover, or under Arbitrary-leaf `EIP-8558` tombstone unlock `block_slot_floor_B = max_blk_A + 1`, `source_floor_B = max_src_A`, `target_floor_B = max_tgt_A + 1` upon permanent `a_revoked = TRUE`). Then **no execution**—even under arbitrary network partitions, message drops, reorgs, crashes, or split-brain activation—can produce:
1. a **Double Proposal**,
2. a **Double Vote**,
3. an **A-surrounds-B** vote, or
4. a **B-surrounds-A** vote.

**Proof.**

*Intra-board safety*: By `(A1)/(A2)` and `(B1)/(B2)`, any two blocks signed by the same board satisfy `sl_1 < sl_2` (no intra-board double proposal). Any two attestations `(s_1, t_1)` before `(s_2, t_2)` signed by the same board satisfy `s_1 <= s_2` and `t_1 < t_2`: hence `t_1 != t_2` (no double vote, regardless of signing root), `~(t_2 < t_1)` (earlier cannot surround later), and `~(s_2 < s_1)` (later cannot surround earlier).

*Cross-board safety — Case 1: Timeout / Split-Brain Failover (`~tombstone_unlocked`)*:
Let `F = floor_B` at the moment B transitions `b_active: FALSE -> TRUE`. By `(B3)`, B never issues any `D_receipt` (new or cached) after activation, so every `lease_max_A` ever held by A (before, during, or after B's activation) satisfies `lease_max_A < F`, i.e., `lease_max_A <= F - 1`.
1. **No Double Proposal**: Every block slot `sl_A` signed by A satisfies `sl_A <= (lease_max_A + 1) * SPE - 1 <= F * SPE - 1`. Every block slot `sl_B` signed by B satisfies `sl_B >= F * SPE`. Therefore `sl_A < sl_B`; `sl_A = sl_B` is impossible.
2. **No Double Vote**: Every attestation `(s_A, t_A)` signed by A satisfies `t_A <= lease_max_A <= F - 1`. Every attestation `(s_B, t_B)` signed by B satisfies `F <= s_B < t_B`. Therefore `t_A < F < t_B`; `t_A = t_B` is impossible.
3. **No A-surrounds-B (`s_A < s_B < t_B < t_A`)**: Requires `t_B < t_A`, contradicting `t_A < F < t_B`. Impossible.
4. **No B-surrounds-A (`s_B < s_A < t_A < t_B`)**: Requires `s_B < s_A`. By `(A1)`, `s_A < t_A <= lease_max_A < F`. By `(B1)` Source-Floor Fencing, `F <= s_B`. Hence `s_A < F <= s_B`, contradicting `s_B < s_A`. Impossible.

*Cross-board safety — Case 2: Tombstone Fast-Unlock (`a_revoked = TRUE`)*:
Because A durably commits permanent revocation before emitting its tombstone, A signs zero duties after exporting exact final watermarks `(max_blk_A, max_src_A, max_tgt_A)`. Every past block of A satisfies `sl_A <= max_blk_A`, and B enforces `sl_B >= max_blk_A + 1 > sl_A` (No Double Proposal). Every past vote of A satisfies `s_A <= max_src_A` and `t_A <= max_tgt_A`, while B enforces `s_B >= max_src_A >= s_A` (blocking B-surrounds-A) and `t_B >= max_tgt_A + 1 > t_A` (blocking Double Vote and A-surrounds-B). *(For Fixed-leaf `EIP-8530` non-proposal duties, see the mandatory additional guard in Section 4.1.1.)* Q.E.D.

---

## 3. Pitfall 3 — Standby-First 2-Phase Lease Handshake Protocol

### 3.1 Pairing Identity, Trusted Epoch Source & Anti-DoS `LeaseRenewRequest`

When Primary A and Standby B are provisioned during an M-of-N pairing ceremony, both boards persist the immutable pairing identifier:

```text
pair_id = SHA-256(
    ASCII("TZ-HA-PAIR-V1")
    || genesis_validators_root(32 B)
    || uint16_be(len(pubkey_bytes)) || pubkey_bytes
    || pk_A(32 B)
    || pk_B(32 B)
)
```

where `pk_A` and `pk_B` are the boards' hardware-rooted Ed25519 `DeviceAttestKey` public keys.

**Trusted Epoch Source & Anti-DoS Requirements**:
1. **Trusted Epoch Source & Clock Prerequisite on Primary A**: Primary A MUST derive its renewal-trigger epoch `e_local` strictly from a **trusted local monotonic source inside Secure World** (the maximum of its persisted EIP-3076 signing watermarks `max(floor(max_blk_A / SPE), max_tgt_A)` and an authenticated monotonic TEE clock/beacon-epoch proof if provisioned)—NEVER solely from an unauthenticated host wall clock—preventing a compromised REE host from tricking Primary A into prematurely issuing repeated renewals. **Clock Prerequisite**: if Primary A relies solely on EIP-3076 signing watermarks and has no recent consensus duties (for example, an Orbit validator not drawn into the attesting set for many consecutive epochs), signing watermarks alone cannot advance `e_local` or guarantee timely renewal; therefore the timely-renewal assumption used in the Section 4.3 economic/downtime model explicitly depends on a **trusted monotonic TEE clock or authenticated epoch progression**.
2. **Strict Positive Bounded Step (`0 < E_2 - E_1 <= MAX_STEP_W`)**: Let `E_1 = lease_max_A` be Primary A's current durable upper lease bound and `E_2 = target_lease_max_A` be the requested next upper bound. Both Primary A and Standby B MUST enforce:
   ```text
   0 < E_2 - E_1 <= MAX_STEP_W
   ```
   (where `E_1 = floor_B - 1` on Standby B, and e.g. `MAX_STEP_W = 16` epochs). Under the default early-renewal cadence `Δ = W / 2` (Section 4.3), Primary A triggers renewal when `lease_max_A - e_local <= W / 2` and requests `E_2 = E_1 + W / 2`, keeping remaining lease within `[W/2, W]`.
3. **Signed Request (Phase 0)**: An untrusted host or network adversary MUST NOT be able to forge renewal requests to push Standby B's `floor_B` forward (which would cause a liveness DoS on failover). Therefore Primary A signs every renewal request inside S-EL0:

```text
D_req = SHA-256(
    ASCII("TZ-HA-RENEW-REQ-V1")
    || pair_id(32 B)
    || uint64_be(seq)                  // MUST equal a_seq + 1
    || uint64_be(E_2)                  // target_lease_max_A; 0 < E_2 - E_1 <= MAX_STEP_W
)
sig_A = Ed25519_Sign(sk_A, D_req)
```

### 3.2 Two-Phase Commit Order (Standby Write-Ahead + Readback First!)

```mermaid
sequenceDiagram
    participant A as Primary Board A (S-EL0 + RPMB)
    participant N as Untrusted Host / Network
    participant B as Standby Board B (S-EL0 + RPMB)

    Note over A,B: Precondition: ~a_revoked, role_state_B == Standby, lease_max_A == E_1 < floor_B == E_1+1, a_seq == b_seq == k
    A->>A: Check trusted e_local >= E_1 - W/2; choose E_2 with 0 < E_2 - E_1 <= MAX_STEP_W; sign D_req(seq=k+1, E_2)
    A->>N: LeaseRenewRequest(seq=k+1, E_2, sig_A)
    N->>B: Deliver LeaseRenewRequest
    B->>B: Verify role_state_B == Standby (Rule B3 FIRST!), sig_A under pk_A, seq == b_seq+1, 0 < E_2 - (floor_B-1) <= MAX_STEP_W
    B->>B: Phase 1 DURABLE WRITE-AHEAD + READBACK: commit floor_B'=E_2+1, block_slot_floor_B'=(E_2+1)*SPE, b_seq'=k+1 to RPMB; READ BACK & verify byte equality (fail-closed on error)
    B->>B: Only after readback succeeds: sign D_receipt(pair_id, gvr, len||pubkey, pk_A, pk_B, seq=k+1, new_floor_B=E_2+1)
    B->>N: LeaseRenewReceipt(seq=k+1, new_floor_B, sig_B)
    N->>A: Deliver LeaseRenewReceipt
    A->>A: Verify ~a_revoked, sig_B under pk_B, seq == a_seq+1, new_floor_B - 1 == E_2 > E_1
    A->>A: Phase 2 DURABLE COMMIT + READBACK: commit lease_max_A'=E_2, a_seq'=k+1 to RPMB
```

#### Exact Domain-Separated `D_receipt` Encoding

```text
D_receipt = SHA-256(
    ASCII("TZ-HA-LEASE-RECEIPT-V1")        // 22 bytes domain separation tag
    || pair_id                             // 32 bytes
    || genesis_validators_root             // 32 bytes
    || uint16_be(len(pubkey_bytes))        // 2 bytes (0x0028 for 40 B EIP-8483 key)
    || pubkey_bytes                        // variable-length leanXMSS public key
    || pk_A                                // 32 bytes Primary DeviceAttestKey pk
    || pk_B                                // 32 bytes Standby DeviceAttestKey pk
    || uint64_be(seq)                      // 8 bytes monotonic handshake sequence
    || uint64_be(new_floor_B)              // 8 bytes committed Standby epoch floor (= E_2 + 1)
)
sig_B = Ed25519_Sign(sk_B, D_receipt)
```

Notice why **Phase 1 MUST commit AND verify RPMB readback on Standby B BEFORE signing `D_receipt` and BEFORE Phase 2 commits on Primary A**:
1. If B signed `D_receipt` before RPMB commit+readback and suffered power loss, B could reboot with the old `floor_B = E_1 + 1` while A advanced to `E_2 >= floor_B`, breaking `DisjointActiveEpochLeases`.
2. With write-ahead + readback first, at the intermediate instant between Phase 1 and Phase 2, `lease_max_A = E_1 < E_1 + 1 < E_2 + 1 = floor_B'`. The safety gap temporarily *widens* (`DisjointActiveEpochLeases` holds at every single atomic step). Reversing the order immediately violates `DisjointActiveEpochLeases` (verified by `Fault2_RenewPrimaryBeforeStandbyAdvance`).

### 3.3 Exhaustive Failure-Mode & Recovery State Machine

| Failure Scenario | State on A (`a_seq`, `lease_max_A`) | State on B (`b_seq`, `floor_B`, `role_state_B`) | Deterministic Recovery & Safety Proof |
| :--- | :--- | :--- | :--- |
| **`LeaseRenewRequest` dropped** | `(k, E_1)` | `(k, E_1+1, Standby)` | A idempotently re-sends identical `(seq=k+1, E_2)` until receipt arrives or `E_1` expires. Zero state mutation. |
| **Power loss on B before Phase 1 RPMB commit** | `(k, E_1)` | `(k, E_1+1, Standby)` | B emits NO `D_receipt`; rebooted B verifies RPMB still holds old state `(k, E_1+1)`; A's retry succeeds cleanly. |
| **Phase 1 RPMB write or readback failure on B** | `(k, E_1)` | *Locked / `poison_f3` (uncertain until reboot & re-verify)* | **Fail-closed lock (NEVER equated to pre-commit power loss)**: B MUST immediately lock in-memory state (`poison_f3`), emit NO `D_receipt`, and require reboot + persistent RPMB re-verification. Recovery strictly distinguishes three post-reboot outcomes: **(i) confirmed old state `(k, E_1+1)`** -> A's retry may proceed; **(ii) confirmed new state `(k+1, E_2+1)`** -> handled by the idempotent redelivery row below iff `role_state_B == Standby`; **(iii) uncertain / persistent storage fault** -> B remains locked fail-closed (never unconditionally claiming retry succeeds). |
| **Power loss on B after Phase 1 commit, or `D_receipt` dropped (while B still `Standby`)** | `(k, E_1)` | `(k+1, E_2+1, Standby)` | B reconstructs `D_receipt` from durable RPMB `(b_seq, floor_B)` **ONLY IF `role_state_B == Standby`** when A retries `(seq=k+1, E_2)` matching `seq == b_seq && E_2 + 1 == floor_B` (0 extra RPMB writes; verified by `Reach6_Crash`). |
| **B activates failover (`ActiveFailover`) after Phase 1 commit, then A retries `(seq=k+1, E_2)`** | `(k, E_1)` | `(k+1, E_2+1, ActiveFailover)` | **Rule `(B3)` permanently overrides idempotent cache**: because `role_state_B != Standby`, B immediately rejects even a replay of the already-committed `seq = k+1` and emits NO receipt. Safety holds because `E_1 < E_2 + 1`. |
| **Power loss on A after Phase 2 commit** | `(k+1, E_2)` | `(k+1, E_2+1, Standby)` | Rebooted A reloads `(k+1, E_2)` from RPMB; fully synchronized. |
| **Network adversary replays stale `D_receipt` (`seq <= a_seq`)** | `(k+1, E_2)` | `(k+1, E_2+1, *)` | A enforces strict `rcpt.seq == a_seq + 1` and `new_floor_B - 1 > lease_max_A`; stale receipt is rejected with 0 RPMB writes (verified by `Fault4_ReplayStaleLeaseReceipt`). |
| **Network partition while A still alive; B activates failover** | `(k, E_1)` | `(k, E_1+1, ActiveFailover)` | B flips `role_state_B = ActiveFailover` (`B3`), rejecting ALL future renewal requests (new or cached). A continues safely up to `epoch <= E_1` and stops at `E_1 + 1`; B starts proposing at slot `(E_1 + 1) * SPE` and attesting once `source_epoch >= E_1 + 1`. Zero overlap, zero slashing. |

---

## 4. Pitfall 4 — CAP Boundary Theorem, Arbitrary vs. Fixed Takeover, Duty Matrix, Economics & 10-Year RPMB Wear

### 4.1 Theorem 3 (CAP Boundary for Asynchronous Stateful Failover)

**Theorem 3 (Asynchronous Non-Finality Failover Trilemma).** Consider an asynchronous network where Primary A and Standby B cannot communicate after Primary A's last committed lease bound `lease_max_A = E_1` (where in the **synchronized state** Standby B holds `floor_B = E_1 + 1`; note that after Phase 1 commits on B and before Phase 2's receipt reaches A, only the strict inequality `E_1 < floor_B` holds). Suppose Ethereum consensus enters a non-finality episode such that the latest justified checkpoint remains **`J <= E_1 - 2`** at epoch `E_1 + 1` (and for `k >= 1` epochs thereafter). Then **no deterministic failover protocol** without out-of-band proof of A's permanent revocation can simultaneously guarantee:
1. **Zero Surround-Vote Slashing**, and
2. **Uninterrupted FFG Attestation Liveness** on Standby B for target epoch `t_B = E_1 + 1` (with source `s_B = J`).

**Proof (Indistinguishability for `J <= E_1 - 2`).** Consider two executions indistinguishable to Standby B after epoch `E_1`:
- *Execution 1*: Primary A crashed silently at or before epoch `E_1 - 2`, having signed no attestation with source `> J` or target `> E_1 - 2`.
- *Execution 2*: Primary A was merely partitioned (still alive!) and at epoch `E_1` honestly observed a branch justifying `J + 1` and signed attestation `(s_A = J + 1, t_A = E_1)`. Because **`J <= E_1 - 2`**, we have `J < J + 1 <= E_1 - 1 < E_1 = lease_max_A`, so `(s_A = J + 1, t_A = E_1)` is strictly legal under Casper FFG (`s_A < t_A`) and under Rule `(A1)` (`t_A <= E_1`).

Because Standby B receives no messages from Primary A in either execution, B's local state at epoch `E_1 + 1` is identical. If B signs attestation `(s_B = J, t_B = E_1 + 1)` to preserve attestation liveness in Execution 1, then in Execution 2 B also signs `(J, E_1 + 1)`, which strictly surrounds Primary A's honest vote `(J + 1, E_1)`:
```text
s_B = J  <  s_A = J + 1  <  t_A = E_1  <  t_B = E_1 + 1
```
causing an immediate Casper FFG surround-vote slashing. Therefore, whenever `J <= E_1 - 2`, Standby B MUST refuse attestations unless an authenticated revocation proof from A breaks the indistinguishability.

**Boundary Remark (`J = E_1 - 1` vs. Conservative Fencing Safety Margin)**:
Under Rule `(A1)`, every legal vote of Primary A satisfies `s_A < t_A <= E_1`, hence `s_A <= E_1 - 1`. Therefore, for any Standby B vote with `t_B >= E_1 + 1`, requiring **`s_B >= E_1 - 1`** is already sufficient to prevent `s_B < s_A < t_A < t_B` (no integer pair `(s_A, t_A)` satisfies `E_1 - 1 < s_A < t_A <= E_1`). In other words:
- The **necessity (impossibility) lower bound** of Theorem 3 holds strictly for **`J <= E_1 - 2`** (where an indistinguishable higher-source legal history on Primary A exists);
- Rule `(B1)` intentionally retains the **more conservative** fence `s_B >= floor_B` (`= E_1 + 1` in the synchronized state, rather than the minimal sufficient `E_1 - 1`, or even `s_B >= E_1` which already leaves a **1-epoch safety margin** above `E_1 - 1`). Keeping `source_floor_B = floor_B` (`E_1 + 1` in sync, a 2-epoch margin above `E_1 - 1` and 1-epoch margin above `E_1`) uniformly covers all `J <= E_1 - 2` and `J = E_1 - 1` with a single stateless hardware comparison (`s_B >= source_floor_B`) and zero off-by-one branch complexity. Q.E.D.

#### 4.1.1 Mandatory Mode Distinction: Arbitrary-Leaf (`EIP-8558`) vs. Fixed-Leaf (`EIP-8530`) Tombstone Fast-Takeover

Because upstream **`EIP-8559` (`a38a2ca2`, L237)** explicitly states *"A signer may keep records of other messages, such as proposer preferences or execution payload envelopes. These records are not part of the format, and are not transferred"*, tombstone fast-unlock rules MUST distinguish between Arbitrary-leaf and Fixed-leaf mappings:

1. **Arbitrary-Leaf Mode (`EIP-8558`, Disjoint Leaf Partitions `L_A ∩ L_B = ∅`)**:
   - Because Board A and Board B draw from strictly disjoint leaf partitions (`L_A ∩ L_B = ∅`), leaf reuse across boards is structurally impossible for ALL duty types (including PTC votes, Proposer Preferences, and Execution Payload Envelopes).
   - Upon verifying Primary A's permanent `F3` tombstone (`source_frozen: true`), Standby B MAY immediately set:
     - `block_slot_floor_B' = max_blk_A + 1` (explicitly decoupled from `max_tgt_A`, closing the hole where A proposed a block in epoch `2` while `max_tgt_A = 1`),
     - `source_floor_B' = max_src_A`, `target_floor_B' = max_tgt_A + 1`.
2. **Fixed-Leaf Mode (`EIP-8530`, Deterministic Slot/Duty-Mapped Leaves)**:
   - `EIP-8530` (L26) mandates that most messages derive leaves from `(slot, type)` and attestations from `target_epoch`, without fixing concrete numerical offsets in the EIP prose. Under concrete fixed-leaf layouts implementing `EIP-8530` (for example, the `arm-tz-eth-signer-v5` `v0.5.0-rc.4` `docs/ARCHITECTURE_V5.md` convention `SLOT + 8*slot + duty_offset` for Block Proposal `+0`, PTC `+2`, Proposer Preferences `+3`, Payload Envelope `+4`), **`max_blk_A + 1` ONLY bounds Block Proposals (`+0`)** and does **NOT** bound independent non-proposal fixed-leaf duties (PTC, Proposer Preferences, Payload Envelopes) that Primary A may have signed at higher slots within `[0, floor_B * SPE - 1]` and that `EIP-8559` (L237) does not transfer!
   - **Normative Requirement for Fixed-Leaf Tombstone Takeover**: Under Fixed-leaf mode, Standby B **MUST NEVER** unlock non-proposal fixed-leaf duties solely by lowering `block_slot_floor_B` to `max_blk_A + 1`. Instead, Standby B **MUST** either:
     - **(a)** Atomically merge Primary A's complete hardware-attested `used_leaf_ranges` (covering EVERY used and pre-reserved leaf across every fixed-leaf mapping, including `EIP-8483` PoP and pre-pairing baseline `U_base`) and enforce strict per-leaf exclusion against the merged set for every fixed-leaf duty class; **OR**
     - **(b)** Retain Standby B's persisted original temporal slot fence **`floor_B * SPE`** (equal to `(E_1 + 1) * SPE` in the synchronized state, avoiding confusion with a stale `E_1` on A when the two boards are out of sync) for every fixed-leaf duty class whose dedicated high watermark is not individually hardware-attested inside the tombstone.

#### 4.1.2 Three Recovery Paths Under Theorem 3 (Including Strict No-Tombstone Preconditions)

| Path | Trigger Condition | Block Proposal Liveness | Attestation Liveness | Safety Guarantee & Hard Fail-Closed Preconditions |
| :--- | :--- | :--- | :--- | :--- |
| **Path 1 — Tombstone Fast-Unlock** | Primary A executes `EIP-8559` `source_frozen: true` permanent `F3` revocation and delivers the hardware-attested tombstone to B. | **Arbitrary-leaf (`EIP-8558`)**: Immediate (`slot >= max_blk_A + 1`).<br>**Fixed-leaf (`EIP-8530`)**: MUST enforce Section 4.1.1 (merge full attested `used_leaf_ranges` + `U_base` across all fixed mappings OR retain persisted `floor_B * SPE` for non-proposal duties). | **Immediate** (`s >= max_src_A`, `t >= max_tgt_A + 1`), **even during non-finality**! | `block_slot_floor_B' = max_blk_A + 1` is decoupled from `max_tgt_A` for Block Proposals; Fixed-leaf non-proposal duties strictly protected by Section 4.1.1. |
| **Path 2 — Natural Finality / Timeout Failover** | Primary A is unreachable (crash or partition); no tombstone. | **Resumes at `slot >= floor_B * SPE` (`= (E_1 + 1) * SPE` in sync) even during non-finality!** (`Reach4_NonFinalityBlock`) | Pauses safely while `J < floor_B` (`Reach3_NonFinalityRefusal`, 0 leaf burn); resumes automatically once finality reaches `J >= floor_B` (`Reach2_FailoverAttest`). | Guaranteed 0 slashing by Theorem 2 (for both Arbitrary-leaf and Fixed-leaf because every slot/epoch range is strictly disjoint). |
| **Path 3 — Dead-Writer No-Tombstone / Mistyped-Target Emergency Recovery** | Primary A is physically destroyed before emitting a tombstone (or a target-bound tombstone targeted a mistyped/dead device `C`). | **Allowed ONLY if hard precondition holds**; otherwise **MUST stay locked or rotate/exit key**. | **Allowed ONLY if hard precondition holds**; otherwise **MUST stay locked or rotate/exit key**. | **Hard Precondition** (see [`EIP-8559-HARDWARE-HANDOVER-EXTENSION.md` Section 1.6](EIP-8559-HARDWARE-HANDOVER-EXTENSION.md#16-recovery-preconditions-for-mistyped-target_device_pk-or-missing-tombstone), item 3): Signing may be re-enabled **ONLY when ALL potential writers (Primary A AND any target board `C` that could ever have unlocked the seed) are permanently stopped, AND a credible conservative upper bound exists covering all used/reserved leaves and all three watermarks (`block_slot`, `source_epoch`, `target_epoch`), AND all leaves and all three watermarks have been atomically merged into Standby B BEFORE signing is enabled**. Note: a dead target board does NOT prove it never signed before dying, and chain telemetry + margin or finalized epoch + margin CANNOT bound unbroadcast signatures or locally pre-reserved leaves. **If either condition fails, Standby B MUST remain locked or the operator MUST perform Key Rotation / Voluntary Exit.** M-of-N quorum provides high-risk human authorization and audit logging ONLY—it **NEVER** substitutes for missing cryptographic history proof. |

### 4.2 Consensus & Builder Duty-Type Verification Matrix

The signing duty types listed in the table below across `EIP-8483`, `EIP-8530` (L26 duty-mapping categories; concrete numerical offsets / `R2`/`R3` bands shown below are illustrative `arm-tz-eth-signer-v5` `v0.5.0-rc.4` [`docs/ARCHITECTURE_V5.md`](../ARCHITECTURE_V5.md) conventions, not fixed numerical formulas in `EIP-8530` prose), `EIP-8558`, and `EIP-7732` are verified individually under Two-Axis Orthogonal Fencing. Note that [`crates/tz-v5/src/policy.rs`](../../crates/tz-v5/src/policy.rs) (L98) also defines a fixed-leaf slot offset `Duty::Aggregate(s) => (s, 1)` (`SLOT + 8*slot + 1`); `EIP-8558` PQ Orbit has no standalone XMSS aggregator signing duty, and if `Duty::Aggregate` is enabled in a specific fixed-leaf configuration, it is subject to the same slot-fencing (`floor_B * SPE`) and Section 4.1.1 atomic used-leaf merge constraints as the other fixed-leaf duties in the table below:

| Duty Type | Slashing / Equivocation Risk | Axis 1 Leaf Rule | Axis 2 Temporal Fence | Special Preconditions & Upstream Spec Notes |
| :--- | :--- | :--- | :--- | :--- |
| **1. FFG Attestations** (`source_epoch`, `target_epoch`) | **Slashable** (Double Vote, Surround Vote) | Orbit (`EIP-8558`): `L_A ∩ L_B = ∅`; Fixed (`EIP-8530` L26 target-epoch mapping; e.g., `v0.5.0-rc.4` `ATT + target`) | A: `t <= E_1` (`A1`); B: `s >= source_floor_B` & `t >= target_floor_B` (`B1`) | Pauses fail-closed on B if `justified_epoch < source_floor_B` during non-finality (Theorem 3). |
| **2. Block Proposals** (`slot`) | **Slashable** (Double Proposal) | Orbit: `L_A ∩ L_B = ∅`; Fixed (`EIP-8530` L26 slot+type mapping; e.g., `v0.5.0-rc.4` `SLOT + 8*slot + 0`) | A: `sl <= (E_1 + 1)*SPE - 1` (`A2`); B: `sl >= block_slot_floor_B` (`B2`) | **VRF/RANDAO Precondition**: Under `EIP-8530` (L30) / `EIP-8558` (L45), each proposal also requires a deterministic VRF reveal for that **`slot`** (Merkle tree with one leaf per slot committing to a per-slot secret value). Because VRF evaluation is deterministic per `(vrf_sk, slot)` and stateless, **both A and B MUST hold the identical VRF seed** (provisioned together during pairing) and MUST enforce the exact same `block_slot_floor` fence so no two blocks are ever proposed for the same slot. Remains live on B during non-finality! |
| **3. PTC Votes & Proposer Preferences** (`slot`) | Non-slashable consensus / ePBS liveness duties (**leaf reuse still fatal!**) | Orbit: `L_A ∩ L_B = ∅`; Fixed (`EIP-8530` L26 slot+type mapping; e.g., `v0.5.0-rc.4` `SLOT + 8*slot + {2,3}`) | Timeout failover: persisted `floor_B * SPE` on B.<br>Fixed-leaf tombstone: **MUST obey Section 4.1.1** (never unlock solely from `max_blk_A + 1`). | Explicitly NOT transferred in `EIP-8559` JSON (`EIPS/eip-8559.md@a38a2ca2`, **L237**). Under Arbitrary-leaf (`EIP-8558`), `L_A ∩ L_B = ∅` eliminates leaf reuse; under Fixed-leaf (`EIP-8530`), Section 4.1.1 is mandatory. |
| **4. Builder Bids & Execution Payload Envelopes** (`slot`) | Non-slashable protocol-level, but equivocating bids/envelopes risk builder stake penalties & reputation; **leaf reuse fatal** | Orbit: `L_A ∩ L_B = ∅`; Fixed (`EIP-8530` L26 bid range + slot+type; e.g., `v0.5.0-rc.4` disjoint `R3` sub-bands + `SLOT + 8*slot + 4`) | Timeout failover: slot fence `(A2)/(B2)`.<br>Fixed-leaf tombstone: **MUST obey Section 4.1.1** (`EIP-8559` **L237** does not transfer envelopes). | Builder role (`EIP-8483` 40 B `pq_data`) rejects `BlockProposal`/`Attestation` (`PolicyViolation`, zero leaf burn). |
| **5. Voluntary Exits & `EIP-8205` Preregistrations** | Irreversible lifecycle actions (leaf reuse fatal) | Orbit: `L_A ∩ L_B = ∅`; Fixed (`EIP-8530` L26 general-purpose range; e.g., `v0.5.0-rc.4` disjoint `R2` sub-bands) | **Admin-Gated Only** (require M-of-N admin quorum, never auto-triggered by Standby B) | **Upstream PR `#13038` Note**: `EIP-8558@59cd5a73` currently includes XMSS voluntary exits and `EIP-8205` preregistrations, but in-flight PR `#13038` proposes removing both from `EIP-8558`. Keeping them M-of-N admin-gated isolates HA fencing from that churn. |
| **6. `EIP-8483` Registration PoP** (`80 B` Validator / `40 B` Builder) | One-time onboarding; leaf reuse fatal (`leafcheck` `leaf_twice` / `unrecorded`) | Burned atomically on Primary A (e.g., leaf `0 ∈ L_A`, or agreed arbitrary unused leaf `∈ L_A`) **before** pairing/activation | Pre-operational ceremony only; Standby B never signs `EIP-8483` PoP | **Upstream PoP-Leaf Alignment**: `EIP-8483` allows signing registration PoP at an arbitrary unused leaf, whereas `EIP-8558` (L55) assumes PoP was signed at `leaf 0` (so subsequent signing starts at `leaf 1`). Deployments MUST agree on the PoP leaf before onboarding and durably record the actual burned PoP leaf in `U_base` and EIP-8559 `used_leaf_ranges` prior to consensus duties. |

### 4.3 Quantitative Economics & 10-Year eMMC RPMB Endurance Analysis

**Unified Model Parameters (Exact, Python-Verified)**:
- `SECONDS_PER_SLOT = 12 s`, `SLOTS_PER_EPOCH = 32`, `SECONDS_PER_EPOCH = 384 s` (`6.4` min)
- `EPOCHS_PER_YEAR = 365.25 × 86,400 / 384 = 82,181.25` epochs/year; **10-Year Horizon = `821,812.5` epochs = `26,298,000` slots**
- **Unified Early-Renewal Cadence (`Δ = W / 2`)**: Primary A renews its lease by `Δ = W / 2` epochs whenever its remaining lease reaches `W / 2` epochs, keeping remaining lease strictly inside `[W/2, W]` epochs at every normal instant:
  - 10-year renewal count = `ceil(821,812.5 / (W / 2))` -> **`821,813` (`W=2`), `410,907` (`W=4`), `205,454` (`W=8`), `102,727` (`W=16`)**.
  - Expected remaining lease `0.75 × W` holds **only under the assumption that failure arrival time induces a uniform distribution of remaining lease over `[W/2, W]`**.
- **Exact Timeout-Failover Downtime Bounds & Explicit Preconditions**:
  - Assume Primary A fails in epoch `e_0` immediately after a timely renewal (`lease_max_A = e_0 + W`, `floor_B = e_0 + W + 1`):
    - **Block Proposals**: Standby B resumes at epoch `e_0 + W + 1` (slot `(e_0 + W + 1) × 32`). Missed epochs are **`W`** full epochs excluding `e_0` (`e_0 + 1 .. e_0 + W`), or **`W + 1`** epochs (`(W + 1) × 6.4` min) **including the triggering epoch `e_0`** if A failed before its slot in `e_0`.
    - **FFG Attestations (ONLY under normal finality `J = t - 1` and timely renewal)**: Standby B requires `s_B >= e_0 + W + 1`, so earliest valid `(s_B, t_B)` is `(e_0 + W + 1, e_0 + W + 2)`. Missed epochs are **`W + 1`** full epochs excluding `e_0`, or **`W + 2`** epochs (`(W + 2) × 6.4` min) **including `e_0`**. **Under non-finality (`J < floor_B`), Theorem 3 guarantees there is NO deterministic upper bound on attestation recovery latency** without a tombstone.
- **Scenario-Mean Economic Loss Rate** *(modeling scenario mean, NOT worst-case upper bound—inactivity leak penalties or high-value MEV proposals can exceed this)*:
  - Assuming `3.0%` APR and `1.85×` base-epoch opportunity cost (`1.0×` missed reward + `0.85×` offline penalty):
    - **Core Validator (`8,192 ETH`, `EIP-8558 MAX_EFFECTIVE_BALANCE_PQ`)**: `8,192 × 0.03 / 82,181.25 × 1.85 = 0.005532 ETH/epoch`
    - **Orbit Validator (`32 ETH` representative, `EIP-8558` L93 scaled expected value)**: `32 × 0.03 / 82,181.25 × 1.85 = 0.000022 ETH/epoch`
- **eMMC RPMB Write-Amplification & Counter Space Semantics**:
  - All storage capacities use **binary IEC units (`MiB = 2^20 B`, `GiB = 2^30 B`)**; each RPMB frame is `256 B`.
  - **`% u32::MAX` Conservative Modeling Assumption**: Counting **1 RPMB write-counter increment per 256-byte frame** is a **conservative modeling assumption**—in JEDEC eMMC RPMB, a single multi-frame authenticated write command does not necessarily increment the hardware write counter once per frame. Furthermore, `% u32::MAX` denotes only the fraction of JEDEC's 32-bit RPMB monotonic write-counter space (`u32::MAX = 4,294,967,295`); **physical silicon eMMC/NAND erase-cycle endurance and hardware lifetime have NOT been empirically measured.**
  - **Proposed `LeaseV5` Dedicated Ping-Pong Object (`3` frames / `768 B` per renewal)** *(proposed RFC extension, NOT yet implemented in `crates/tz-v5`)*: `LeaseV5` (`1f`) + `ManifestV5` (`1f`) + `AnchorV5` (`1f`).
  - **Existing `SwmTableV5` Full-Snapshot Commit (`19` frames / `4,864 B` per renewal)** *(measured on live QEMU OP-TEE 4.11.0)*: `SWM_v5` (`17f`) + `ManifestV5` (`1f`) + `AnchorV5` (`1f`).

#### Lease Step `W` Quantitative Comparison Table (10-Year Horizon, Unified `Δ = W/2` Cadence)

| `W` (ep) | `Δ = W/2` (ep) | Block Downtime excl./incl. `e_0` (ep / max min) | Attest Downtime excl./incl. `e_0`, `J=t-1` (ep / max min) | Max Core `8,192 ETH` Scenario Loss (`W+2` ep) | Max Orbit `32 ETH` Scenario Loss (`W+2` ep) | 10-Yr Renewals (`ceil(821,812.5/Δ)`) | Proposed `LeaseV5` `3f` Frames / `MiB` / `% u32::MAX` | Existing `SwmTableV5` `19f` Frames / `MiB` / `% u32::MAX` |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **2** | `1` | `2..3` / `19.2 m` | `3..4` / `25.6 m` | `0.0221 ETH` | `0.000086 ETH` | `821,813` | `2,465,439` / `601.91 MiB` / `0.05740%` | `15,614,447` / `3,812.12 MiB` / `0.36355%` |
| **4** | `2` | `4..5` / `32.0 m` | `5..6` / `38.4 m` | `0.0332 ETH` | `0.000130 ETH` | `410,907` | `1,232,721` / `300.96 MiB` / `0.02870%` | `7,807,233` / `1,906.06 MiB` / `0.18178%` |
| **8** | `4` | `8..9` / `57.6 m` | `9..10` / `64.0 m` | `0.0553 ETH` | `0.000216 ETH` | `205,454` | `616,362` / `150.48 MiB` / `0.01435%` | `3,903,626` / `953.03 MiB` / `0.09089%` |
| **16** | `8` | `16..17` / `108.8 m` | `17..18` / `115.2 m` | `0.0996 ETH` | `0.000389 ETH` | `102,727` | `308,181` / `75.24 MiB` / `0.00718%` | `1,951,813` / `476.52 MiB` / `0.04544%` |

#### Expected 10-Year Block Proposals & 1- vs. 48-Validator Operational RPMB Writes (Consistent Methodology)

Per **`EIP-8558@59cd5a73` L69 & L107**, block proposers are drawn from **all active unslashed candidates weighted by effective balance** (whether in Core or Orbit). Over 10 years (`26,298,000` slots), the exact expected proposal count for a validator with effective balance `balance` is:

```text
E[proposals_10y] = 26,298,000 * balance / total_candidate_balance
```

Under an illustrative modeling assumption of `total_candidate_balance = 36,000,000 ETH`, an `8,192 ETH` Core validator expects **`~5,984.3`** proposals/10y (`32 ETH` Orbit validator: **`~23.38`** proposals/10y). Note that both the proposer count above (`EIP-8558` L69/L107) and Orbit scaled reward/attestation sampling (`EIP-8558` L93) are **random-sampling expectations**, NOT deterministic 10-year realized duty counts. Comparing 10-year unbatched operational signing commits at `19` frames/commit (`SwmTableV5`) on the exact same basis (showing BOTH excluding proposals and including proposals):

| Deployment (Unbatched `19f/commit`) | Excl. Proposals: Commits / Frames / `GiB` / `% u32::MAX` | Incl. Proposals (`5,984`/val @ `36M ETH` total): Commits / Frames / `GiB` / `% u32::MAX` |
| :--- | :--- | :--- |
| **1 Core Validator (`8,192 ETH`)** | `821,813` / `15,614,447` / `3.723 GiB` / `0.3636%` | `827,797` / `15,728,143` / `3.750 GiB` / `0.3662%` |
| **48 Core Validators (`48 × 8,192 ETH`)** | `39,447,024` / `749,493,456` / `178.693 GiB` / `17.4505%` | `39,734,256` / `754,950,864` / `179.994 GiB` / `17.5776%` |

**Economic Asymmetry, Modeling Assumptions & Recommended Defaults**:
- **Slashing Asymmetry (No Double-Counting)**: For an `8,192 ETH` Core validator at `W = 4`, the scenario-mean worst-case direct timeout-failover loss (`W + 2 = 6` epochs incl. `e_0`) is **`0.033194 ETH`** (`0.00041%` of stake). Compared strictly against Electra's minimum **initial slashing penalty** of `8,192 / 4,096 = 2.0 ETH`, the ratio is **`60.25×`**; under correlated slashing, total loss is capped at the validator's effective balance of **`8,192 ETH`** (`246,791×`, capped at effective balance—NOT `2.0 + 8,192`).
- **Why Proposed `LeaseV5` (`3f`) Matters**: Replacing `19f` full-table rewrites with the proposed `3f` `LeaseV5` object cuts lease-renewal RPMB write amplification by **`6.33×` (`84.2%` reduction)**, keeping 10-year Standby B renewal writes at **`300.96 MiB`** (`W = 4`, `0.02870%` of `u32::MAX`) or **`150.48 MiB`** (`W = 8`, `0.01435%` of `u32::MAX`). *(Modeling assumption / reference order of magnitude: against an illustrative `120 GiB` industrial SLC/pSLC eMMC endurance budget, `300.96 MiB` is `~0.24%` and `150.48 MiB` is `~0.12%`; slot-level batching for 48-validator boards is likewise a modeling assumption that can reduce commit count by up to an order of magnitude depending on duty clustering, not an empirically benchmarked figure.)*
- **Recommended Defaults**:
  - **Core Validators (`<= 8,192 ETH`)**: **`W = 4` epochs (`Δ = 2`)** (`4..5` ep / `<= 32.0 min` block, `5..6` ep / `<= 38.4 min` normal-finality attestation failover, `0.0332 ETH` scenario-mean loss, `0.02870%` `u32::MAX` counter space over 10y with proposed `LeaseV5`).
  - **Orbit Validators**: **`W = 8` epochs (`Δ = 4`)** (`8..9` ep / `<= 57.6 min` block, `9..10` ep / `<= 64.0 min` normal-finality attestation failover, `0.000216 ETH` scenario-mean expected loss at `32 ETH`, halving Standby `LeaseV5` writes to `150.48 MiB` over 10y).

### 4.4 Unfiltered 5-Dimensional Comparative Matrix

> **Benchmarking Disclaimer**: Latency, operational ergonomics, and cost figures for DVT, Cloud TEE, and Hardware Wallet SE alternatives below are **modeling assumptions / reference orders of magnitude** for architectural comparison, NOT controlled side-by-side empirical benchmarks.

| Dimension | **This RFC (Two-Axis Fenced OP-TEE/RPMB HA)** | Single-Board + Manual EIP-8559 Tombstone | DVT (`Obol` / `SSV`) *(reference order of magnitude)* | Cloud TEE (`AWS Nitro` + KMS) *(reference order of magnitude)* | Hardware Wallet SE (`Ledger`-class) *(reference order of magnitude)* |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. `leanXMSS` Leaf-Reuse & Slashing Safety** | **Mathematical zero** across partitions (`L_A ∩ L_B = ∅` + Source-Floor Fencing, TLC-verified for Arbitrary-leaf `EIP-8558`) | Zero (single writer), relies on human handover discipline on failure | **Incompatible with standard single-key `leanXMSS`** without expensive MPC/STARK threshold WOTS+C or multi-key protocol changes | Weak rollback root (no local enclave monotonic counter; relies on KMS/IAM + hypervisor) | Strong physical SE NVM, but no automated active-standby failover |
| **2. Unattended Failover Latency** | **`32–64 min`** automated timeout (`W=4..8`, normal finality), or **immediate** with tombstone | Hours to days (manual operator intervention + board swap) | Seconds (for BLS today); N/A for stateful `leanXMSS` without protocol redesign | Minutes (via KMS re-authorization), subject to cloud region / IAM outages | Manual only (hours; physical confirmation) |
| **3. Non-Finality Behavior** | **Honest CAP tradeoff**: blocks stay live; attestations pause fail-closed until `J >= floor_B` or tombstone | Full liveness if single board is healthy; 0 liveness if board fails | Attestations continue if `>= 2/3` DVT nodes stay live (BLS only) | Depends on external lock service (split-brain risk if KMS/DB lags) | Manual; unsuitable for high-uptime consensus |
| **4. Physical Trust Root & Sovereignty** | **Self-hosted ARM TrustZone + eMMC RPMB** (open-source TA, zero cloud vendor lock-in; silicon decapsulation out of scope; QEMU uses `RPMB_EMU=1`, not silicon eMMC) | Self-hosted ARM TrustZone + eMMC RPMB | Distributed across N operators (reduces single-host risk, adds coordination surface) | **AWS Nitro Hypervisor + AWS KMS + AWS Root Account** (zero physical sovereignty) | Vendor closed-source SE OS + manufacturer Root CA |
| **5. Complexity & Cost** | 2 low-cost ARM boards (reference order of magnitude: `~$200–$400` total) + simple point-to-point lease relay | 1 board + cold spare (lowest complexity, highest downtime) | High (`4–7` nodes, BFT consensus + DKG + fee overhead) | Recurring cloud + KMS + Nitro instance cost | Low hardware cost, poor operational ergonomics for unattended staking |

---

## 5. Pitfall 5 — 1-to-1 Formal Verification Mapping (`formal/rfc/FencedHA.tla`)

[`formal/rfc/FencedHA.tla`](../../formal/rfc/FencedHA.tla) (executed via `formal/rfc/check_rfc.sh`, `tla2tools.jar v1.7.4`, SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`) mechanically verifies **only the bounded state transitions and 8 safety invariants (`TypeOK` plus 7 protocol/event invariants) explicitly enumerated in Section 5** for the **Arbitrary-leaf (`EIP-8558`) disjoint-partition model**, explicitly excluding dead-board no-tombstone recovery (Path 3), fine-grained RPMB write/readback fault semantics, real wall-clock physical timeouts, and general temporal liveness (see Section 5.4).

### 5.1 Positive Exhaustive Verification (`FaultMode = "None"`, `-workers 1 -coverage 1`)

- **Model Parameters**: `InitLeaseMaxA = 2`, `MaxEpoch = 4`, `SPE = 2` (slots `0..9`), `MaxSeq = 1`, `MaxStep = 2` (variable positive renewal step `step \in 1..2`), `MaxDutiesPerBoard = 1`, `AttRoots = {"R1", "R2"}`.
- **Upgraded Model Fidelity**: Explicit `currentEpoch` and `justifiedEpoch` (stagnation models non-finality), attestation signing roots (`AttRoots`), split asynchronous `PrimaryFreezeTombstone` -> `StandbyApplyTombstone`, both-board `CrashOrRebootA`/`CrashOrRebootB` wiping volatile RAM (`aPendingReq`/`bVolatileCache`) while preserving RPMB, and `receiptPool` drop (`NetworkDropReceipt`) + idempotent redelivery (`StandbyResendCachedReceipt`, blocked by Rule `B3` once `bActive = TRUE`).
- **Exhaustive Result**: `exit = 0`, **`2,099,241` generated states**, **`527,972` distinct states**, graph depth **`25`**, **0 errors** across all **8 invariants** (`TypeOK`, `NoLeafReuse`, `NoDoubleProposal`, `NoDoubleVote`, `NoSurroundVote`, `DisjointActiveEpochLeases`, `MonotonicLeaseHandshake`, and event invariant `NoResendAfterActivation == ~resendAfterActive`, non-vacuously checked alongside `StandbyResendCachedReceipt` firing `1,360` distinct / `12,320` total hits).
- **Non-Vacuity Action Coverage (`17/17` normal protocol actions `> 0`)**:
  - `ChainAdvanceEpoch`: `25,395:178,224` | `ChainAdvanceJustified`: `13,555:386,836` | `PrimaryPropose`: `62:1,920`
  - `PrimaryAttest`: `142:3,240` | `PrimaryRequestLeaseRenewal`: `272:5,372` | `StandbyAdvanceLease`: `272:1,360`
  - `StandbyResendCachedReceipt`: `1,360:12,320` | `NetworkDropReceipt`: `2,492:206,316` | `PrimaryCommitLeaseRenewal`: `544:8,408`
  - `StandbyActivateByTimeout`: `5,392:26,544` | `StandbyPropose`: `17,058:45,852` | `StandbyAttest`: `33,460:68,152`
  - `StandbyRefuseNonFinalityAttest`: `3,072:22,288` | `PrimaryFreezeTombstone`: `11,735:43,718` | `StandbyApplyTombstone`: `16,418:32,746`
  - `CrashOrRebootA`: `126,596:527,972` | `CrashOrRebootB`: `270,146:527,972` | `ReplayStaleLeaseReceipt` (fault-only): `0:0`

### 5.2 Reachability Probes (6/6 Proven Reachable, `exit = 12`)

| Probe Config | Violated Negated Invariant | Shortest Deterministic Counterexample Trace (Witness Path) |
| :--- | :--- | :--- |
| `reachability/Reach1_LeaseRenewal.cfg` | `NeverReachedLeaseRenewal` | `S1:Initial -> S2:PrimaryRequestLeaseRenewal -> S3:StandbyAdvanceLease -> S4:PrimaryCommitLeaseRenewal` (`289` distinct states) |
| `reachability/Reach2_FailoverAttest.cfg` | `NeverReachedFailoverAttest` | `S1:Initial -> S2:ChainAdvanceEpoch -> S3:ChainAdvanceEpoch -> S4:ChainAdvanceEpoch -> S5:ChainAdvanceJustified -> S6:ChainAdvanceJustified -> S7:ChainAdvanceJustified -> S8:StandbyActivateByTimeout -> S9:StandbyAttest` (`14,468` distinct states; timeout failover without tombstone) |
| `reachability/Reach3_NonFinalityRefusal.cfg` | `NeverReachedNonFinalityRefusal` | `S1:Initial -> S2:ChainAdvanceEpoch -> S3:ChainAdvanceEpoch -> S4:StandbyActivateByTimeout -> S5:StandbyRefuseNonFinalityAttest` (`353` distinct states) |
| `reachability/Reach4_NonFinalityBlock.cfg` | `NeverReachedNonFinalityBlock` | `S1:Initial -> S2:ChainAdvanceEpoch -> S3:ChainAdvanceEpoch -> S4:StandbyActivateByTimeout -> S5:StandbyRefuseNonFinalityAttest -> S6:StandbyPropose` (`1,131` distinct states) |
| `reachability/Reach5_TombstoneRecover.cfg` | `NeverReachedTombstoneFreezeCrashApply` | `S1:Initial -> S2:PrimaryFreezeTombstone -> S3:CrashOrRebootA -> S4:StandbyApplyTombstone` (`325` distinct states; split freeze -> crash -> apply) |
| `reachability/Reach6_Crash.cfg` | `NeverReachedCrashAndResend` | `S1:Initial -> S2:PrimaryRequestLeaseRenewal -> S3:StandbyAdvanceLease -> S4:NetworkDropReceipt -> S5:CrashOrRebootB -> S6:CrashOrRebootB -> S7:StandbyResendCachedReceipt` (`6,429` distinct states; drop -> B crash/reboot -> RPMB resend) |

### 5.3 Planted-Fault Negative Controls (5/5 Caught at Exact Target Invariant, `exit = 12`)

| RFC Pitfall / Rule | Fault Config (`formal/rfc/faults/`) | Exact Caught Invariant | Counterexample Trace Summary |
| :--- | :--- | :--- | :--- |
| **Pitfall 2 (Rule B1 Source-Floor)** | `Fault1_NoSourceFloor.cfg` | `Error: Invariant NoSurroundVote is violated.` | `S1:Initial -> S2:ChainAdvanceEpoch -> S3:ChainAdvanceJustified -> S4:PrimaryAttest -> S5:ChainAdvanceEpoch -> S6:StandbyActivateByTimeout -> S7:StandbyAttest` (`3,638` distinct states; B signs `(0, 3)` surrounding A's `(1, 2)`!) |
| **Pitfall 3 (Standby-First Order)** | `Fault2_RenewPrimaryBeforeStandbyAdvance.cfg` | `Error: Invariant DisjointActiveEpochLeases is violated.` | `S1:Initial -> S2:PrimaryRequestLeaseRenewal` (`8` distinct states; `leaseMaxA >= floorB = 3`!) |
| **Pitfall 1 (Axis 1 Disjoint Leaves)** | `Fault3_OverlappingLeafPartitions.cfg` | `Error: Invariant NoLeafReuse is violated.` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryFreezeTombstone -> S4:StandbyApplyTombstone -> S5:StandbyPropose` (`761` distinct states; both A and B burn leaf `0`!) |
| **Pitfall 3 (Monotonic `seq` Check)** | `Fault4_ReplayStaleLeaseReceipt.cfg` | `Error: Invariant MonotonicLeaseHandshake is violated.` | `S1:Initial -> S2:PrimaryRequestLeaseRenewal -> S3:StandbyAdvanceLease -> S4:PrimaryCommitLeaseRenewal -> S5:ReplayStaleLeaseReceipt` (`960` distinct states; stale `seq=1` receipt accepted!) |
| **Pitfall 2 / 4 (Rule B2 Slot Boundary)** | `Fault5_SlotBoundaryOffByOne.cfg` | `Error: Invariant NoDoubleProposal is violated.` | `S1:Initial -> S2:ChainAdvanceEpoch -> S3:PrimaryPropose -> S4:StandbyActivateByTimeout -> S5:StandbyPropose` (`476` distinct states; both A and B propose slot `5` = `floorB * SPE - 1`!) |

### 5.4 Trusted Assumptions & Explicit Non-Claims

1. **Arbitrary-Leaf Scope Only**: `FencedHA.tla` formally verifies the **Arbitrary-leaf (`EIP-8558`)** disjoint-partition model. It does **NOT** claim formal verification of **Fixed-leaf (`EIP-8530`)** non-proposal duties (PTC, Proposer Preferences, Payload Envelopes — governed by Section 4.1.1) or **dead-board no-tombstone recovery** (Recovery Path 3 — governed by Section 4.1.2).
2. **Idealized Cryptography**: SHA-256 collision resistance, Ed25519 EUF-CMA unforgeability (`pk_A`, `pk_B`), and `leanXMSS` one-time WOTS+C security are assumed; concrete cryptography is tested separately via `bindings-v0.26.0` vectors and `verify_eip8559_ext.py`.
3. **Atomic Hardware RPMB Commits**: Single-object `AnchorV5` writes with readback are modeled as atomic with monotonic hardware counter; physical silicon eMMC durability and bus glitching lie outside symbolic TLC scope.
4. **Bounded Horizon & Explicit Model Abstractions**: TLC verification with `InitLeaseMaxA = 2`, `MaxEpoch = 4`, `SPE = 2`, `MaxSeq = 1`, `MaxStep = 2`, `MaxDutiesPerBoard = 1`, `AttRoots = {"R1", "R2"}` strictly covers **interactions within this bounded finite model**—it does **NOT** claim formal machine proof over unbounded executions or every concrete implementation path. Specifically, the model makes the following explicit abstractions:
   - `StandbyActivateByTimeout` omits any real trusted physical timeout deadline / wall-clock trigger (conservatively permitting activation at any epoch while `~bCrashed /\ ~bActive`, which over-approximates premature split-brain activation for safety);
   - `PrimaryCommitLeaseRenewal` enforces `rcpt.seq = aSeq + 1` and `rcpt.newFloor - 1 > leaseMaxA` without matching volatile `aPendingReq.targetMax` or explicit cryptographic request nonces field-by-field;
   - `reqs` is abstracted as a monotonically growing persistent set of signed `LeaseRenewRequest` messages (conservatively allowing arbitrary replay/reordering);
   - Short-trace reachability probes (`NeverReached*`) and finite state-space model checking establish bounded safety and finite witness reachability only—they do **NOT** imply general temporal liveness (unbounded progress under fairness); unbounded-epoch and multi-duty intra-board monotonicity rely on the algebraic proof in Theorem 2 rather than TLC.

---

## 6. Reproduction

```bash
TLA2TOOLS_CACHE_DIR=~/.cache/tz-v5-formal bash ./formal/rfc/check_rfc.sh
```
