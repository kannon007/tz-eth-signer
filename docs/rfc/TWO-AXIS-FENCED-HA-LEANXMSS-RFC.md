# Two-Axis Orthogonal Fenced High-Availability Architecture for Stateful `leanXMSS` Ethereum Validators

> **Status**: Original Architecture RFC — Local Review Draft (DO NOT publish externally without maintainer sign-off)
> **Formal Model**: [`formal/rfc/FencedHA.tla`](../../formal/rfc/FencedHA.tla) (`176,637` distinct states, `12/12` TLC checks PASS)
> **Companion Specification**: [`docs/rfc/EIP-8559-HARDWARE-HANDOVER-EXTENSION.md`](EIP-8559-HARDWARE-HANDOVER-EXTENSION.md)
> **License**: `MIT OR Apache-2.0`

---

## 中文导读（Executive Summary）

以太坊后量子共识（`EIP-8483` / `EIP-8530` / `EIP-8558`）将共识签名替换为有状态哈希签名 **`leanXMSS`**。每个叶索引都是一次性密钥（OTS），同一叶签两份不同消息即可被伪造；与此同时，即便叶索引绝不复用，分叉/脑裂双活节点仍会触发以太坊共识层四类罚没（双提议、双投票、A 环绕 B、B 环绕 A）。

本 RFC 提出面向双硬件签名器（主板 A + 备板 B）的**双轴正交硬围栏高可用架构（Two-Axis Orthogonal Fenced HA）**，并经 `formal/rfc/FencedHA.tla` 穷举模型检验（`453,077` 生成状态、`176,637` 去重状态、11 个正常动作 100% 覆盖、6 个可达性探针全通、5 个植入缺陷 100% 精确捕获）：

1. **陷阱 1（单轴叶分区双签）**：给出反例证明“仅切分叶区间 `L_A ∩ L_B = ∅`”无法阻断共识层双签，必须正交叠加 Axis 1（互不相交叶分区）与 Axis 2（单调递增 `EpochLease` 时间围栏）。
2. **陷阱 2（仅限 Target 的 FFG 环绕投票）**：给出具体反例 `s_B=104 < s_A=105 < t_A=108 < t_B=111`，提出 **Source-Floor Fencing** 规则 `(A1)(A2)(B1)(B2)(B3 单向激活互斥锁)`，并给出定理 2 四类罚没不可能性的完整数学证明。
3. **陷阱 3（续租竞态与防 DoS）**：设计 **Standby-First 两阶段租约握手**（主板签名 `LeaseRenewRequest` 防主机/网络 DoS -> 备板写前落盘并签发 `D_receipt` -> 主板严格单调 `seq = a_seq + 1` 推进），覆盖丢包、断电、重放、网络分区全分支。
4. **陷阱 4（CAP 边界、全职责核实与 10 年定量寿命）**：证明定理 3（异步无终局切换下的安全性-活性不可兼得边界），明确三条恢复路径（尤其墓碑快速解锁将 `block_slot_floor_B' = max_block_slot_A + 1` 与 `max_target_A` 解耦），逐项核实 6 类共识/构建者职责，给出经 Python 复核的 `W = 2/4/8/16` 经济损耗与 10 年 eMMC RPMB 磨损对比（Core `8,192 ETH` 推荐 `W = 4`，Orbit 推荐 `W = 8`；明确标注 3 帧 `LeaseV5` 为本 RFC 拟议扩展结构而非既有 `crates/tz-v5` 代码），并呈现五维无滤镜横向对比矩阵。
5. **陷阱 5（形式化验证 1-to-1 映射）**：将协议规则与定理逐一映射到 `formal/rfc/FencedHA.tla` 实跑数据与 5 个反例轨迹。

---

## 0. Specification Alignment Note

To maintain byte-level accuracy against upstream Ethereum post-quantum drafts as of December 2026:

| Reference | Pinned Commit | Public Key | `pq_data` | Signature | Alignment Note |
| :--- | :--- | ---: | ---: | ---: | :--- |
| **`EIP-8483`** (`EIPS/eip-8483.md`) | `7107043e221513e888054c266b6fb0b1b53b7c1d` (`2026-12-26`, `hegota-devnet-2`, 671 lines) | **40 B** (`P \|\| root`, `20+20 B`) | **80 B** (Validator) / **40 B** (Builder) | **2,264 B** | Authoritative on-chain contract pinning `ethereum/lean-xmss@v0.2` (`85ea0cc2`, `h=32, v=80, w=4, T=160`, 20 B Keccak). |
| **`ERC-8519`** / **`leanVM bindings-v0.26.0`** / **`arm-tz-eth-signer-v5`** | `e4675586` / `5693a0f8` / `58b778ea` | **40 B** | **80 B** / **40 B** | **2,264 B** | Byte-for-byte identical to `EIP-8483@7107043e`. |
| **`EIP-8558`** (`EIPS/eip-8558.md`) | `59cd5a7324ec3d5e34d87223ebe98cd248e4f762` (`2026-12-28`, 213 lines) | 36 B *(lagging prose, L51)* | 72 B *(lagging prose, L51)* | 1,894 B *(lagging prose, L21)* | Defines `CORE_SIZE = 6,144`, `ORBIT_SIZE = 2,048`, `MAX_EFFECTIVE_BALANCE_PQ = 8,192 ETH`. Key/sig prose lags `EIP-8483@7107043e`; in-flight PR `#13038` proposes removing XMSS preregistrations and voluntary exits from the draft. |
| **`EIP-8559`** (`EIPS/eip-8559.md`) | `a38a2ca2e7cd25b32281c1c55eeccc290a2e77f8` (`2026-12-16`, 270 lines) | 32 B *(example, L156/L182)* | N/A | N/A | Example pubkeys await upstream PR `#12996` alignment to 40 B. |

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
  - Under **Orbit mode (`EIP-8558`, arbitrary leaf selection)**: parity striping (`L_A = 2k`, `L_B = 2k + 1`) or half-space partitioning (`L_A = [0, 2^31 - 1]`, `L_B = [2^31, 2^32 - 1]`) gives each board `2^31` independent leaves (`> 26,000` years at `1` signature/epoch) with zero cross-board leaf coordination ever needed.
  - Under **Fixed mode (`EIP-8530`, deterministic slot/epoch-mapped leaf coordinates)**: because the consensus layer pins each duty `(slot, type)` or `(target_epoch)` to a single leaf coordinate, Axis 1 is satisfied implicitly **by Axis 2** (disjoint epoch/slot ranges map to strictly disjoint fixed leaf coordinates), while general/bid cursors (`R2`/`R3`) use disjoint sub-bands `L_A ∩ L_B = ∅`.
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
  1. `b_active == TRUE` (Board B has transitioned from Standby to Active),
  2. `0 <= s_B < t_B`,
  3. **Source-Floor Fence**: `s_B >= source_floor_B` and `t_B >= target_floor_B` (where under timeout failover `source_floor_B = target_floor_B = floor_B`),
  4. Local EIP-3076 monotonicity: `s_B >= max_src_B` and `t_B > max_tgt_B`.
- **(B2) Standby Block Proposal Rule**: Standby B may sign block proposal at slot `sl_B` ONLY IF:
  1. `b_active == TRUE`,
  2. `sl_B >= block_slot_floor_B` (where under timeout failover `block_slot_floor_B = floor_B * SPE`),
  3. Local EIP-3076 monotonicity: `sl_B > max_blk_B`.
- **(B3) One-Way Standby Activation Mutex**:
  - While `b_active == FALSE`, Standby B refuses ALL consensus signing duties (`B1`/`B2`) and ONLY processes authenticated `LeaseRenewRequest`s advancing `floor_B`.
  - Transitioning `b_active: FALSE -> TRUE` is **irreversible** without an administrative re-pairing ceremony (after Primary A is confirmed revoked or dead). Once `b_active == TRUE`, Standby B **permanently refuses all future `LeaseRenewRequest`s** and never emits another `D_receipt`, freezing `floor_B` (and thus capping `lease_max_A < floor_B` forever on Primary A).

### 2.3 Theorem 2 (Complete Slashing Impossibility Across All Four Classes)

**Theorem 2.** Assume Primary A and Standby B enforce `(A1)(A2)(B1)(B2)(B3)` and preserve `DisjointActiveEpochLeases`: `(~a_revoked) => (lease_max_A < floor_B)` (with `block_slot_floor_B = floor_B * SPE` on timeout failover, or `block_slot_floor_B = max_blk_A + 1`, `source_floor_B = max_src_A`, `target_floor_B = max_tgt_A + 1` upon permanent `a_revoked = TRUE` tombstone unlock). Then **no execution**—even under arbitrary network partitions, message drops, reorgs, crashes, or split-brain activation—can produce:
1. a **Double Proposal**,
2. a **Double Vote**,
3. an **A-surrounds-B** vote, or
4. a **B-surrounds-A** vote.

**Proof.**

*Intra-board safety*: By `(A1)/(A2)` and `(B1)/(B2)`, any two blocks signed by the same board satisfy `sl_1 < sl_2` (no intra-board double proposal). Any two attestations `(s_1, t_1)` before `(s_2, t_2)` signed by the same board satisfy `s_1 <= s_2` and `t_1 < t_2`: hence `t_1 != t_2` (no double vote), `~(t_2 < t_1)` (earlier cannot surround later), and `~(s_2 < s_1)` (later cannot surround earlier).

*Cross-board safety — Case 1: Timeout / Split-Brain Failover (`~tombstone_unlocked`)*:
Let `F = floor_B` at the moment B transitions `b_active: FALSE -> TRUE`. By `(B3)`, B never issues any `D_receipt` after activation, so every `lease_max_A` ever held by A (before, during, or after B's activation) satisfies `lease_max_A < F`, i.e., `lease_max_A <= F - 1`.
1. **No Double Proposal**: Every block slot `sl_A` signed by A satisfies `sl_A <= (lease_max_A + 1) * SPE - 1 <= F * SPE - 1`. Every block slot `sl_B` signed by B satisfies `sl_B >= F * SPE`. Therefore `sl_A < sl_B`; `sl_A = sl_B` is impossible.
2. **No Double Vote**: Every attestation `(s_A, t_A)` signed by A satisfies `t_A <= lease_max_A <= F - 1`. Every attestation `(s_B, t_B)` signed by B satisfies `F <= s_B < t_B`. Therefore `t_A < F < t_B`; `t_A = t_B` is impossible.
3. **No A-surrounds-B (`s_A < s_B < t_B < t_A`)**: Requires `t_B < t_A`, contradicting `t_A < F < t_B`. Impossible.
4. **No B-surrounds-A (`s_B < s_A < t_A < t_B`)**: Requires `s_B < s_A`. By `(A1)`, `s_A < t_A <= lease_max_A < F`. By `(B1)` Source-Floor Fencing, `F <= s_B`. Hence `s_A < F <= s_B`, contradicting `s_B < s_A`. Impossible.

*Cross-board safety — Case 2: Tombstone Fast-Unlock (`a_revoked = TRUE`)*:
Because A durably commits permanent revocation before emitting its tombstone, A signs zero duties after exporting exact final watermarks `(max_blk_A, max_src_A, max_tgt_A)`. Every past block of A satisfies `sl_A <= max_blk_A`, and B enforces `sl_B >= max_blk_A + 1 > sl_A` (No Double Proposal). Every past vote of A satisfies `s_A <= max_src_A` and `t_A <= max_tgt_A`, while B enforces `s_B >= max_src_A >= s_A` (blocking B-surrounds-A) and `t_B >= max_tgt_A + 1 > t_A` (blocking Double Vote and A-surrounds-B). Q.E.D.

---

## 3. Pitfall 3 — Standby-First 2-Phase Lease Handshake Protocol

### 3.1 Pairing Identity & Anti-DoS `LeaseRenewRequest`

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

**Anti-DoS Requirement**: An untrusted host or network adversary MUST NOT be able to forge renewal requests to push Standby B's `floor_B` arbitrarily far into the future (which would cause a permanent liveness DoS upon failover). Therefore, **Phase 0** requires Primary A to sign every renewal request inside its Secure World TCB:

```text
D_req = SHA-256(
    ASCII("TZ-HA-RENEW-REQ-V1")
    || pair_id(32 B)
    || uint64_be(seq)                  // MUST equal a_seq + 1
    || uint64_be(target_lease_max_A)   // MUST equal lease_max_A + W (bounded step W <= W_max)
)
sig_A = Ed25519_Sign(sk_A, D_req)
```

Standby B additionally enforces a hard step cap `target_lease_max_A - (floor_B - 1) <= W_max` (e.g., `W_max = 16` epochs), bounding blast radius even if `LeaseRenewRequest` messages are replayed out of band.

### 3.2 Two-Phase Commit Order (Standby Advances First!)

```mermaid
sequenceDiagram
    participant A as Primary Board A (S-EL0 + RPMB)
    participant N as Untrusted Host / Network
    participant B as Standby Board B (S-EL0 + RPMB)

    Note over A,B: Precondition: ~a_revoked, ~b_active, lease_max_A < floor_B, a_seq == b_seq == k
    A->>A: Check epoch >= lease_max_A - H; sign D_req(seq=k+1, target=lease_max_A+W)
    A->>N: LeaseRenewRequest(seq=k+1, target, sig_A)
    N->>B: Deliver LeaseRenewRequest
    B->>B: Verify ~b_active (Rule B3), sig_A under pk_A, seq == b_seq+1, step <= W_max
    B->>B: Phase 1 DURABLE WRITE-AHEAD: commit floor_B'=target+1, block_slot_floor_B'=(target+1)*SPE, b_seq'=k+1 to RPMB + readback
    B->>B: Sign D_receipt(pair_id, gvr, len||pubkey, pk_A, pk_B, seq=k+1, new_floor_B)
    B->>N: LeaseRenewReceipt(seq=k+1, new_floor_B, sig_B)
    N->>A: Deliver LeaseRenewReceipt
    A->>A: Verify ~a_revoked, sig_B under pk_B, seq == a_seq+1, new_floor_B - 1 > lease_max_A
    A->>A: Phase 2 DURABLE COMMIT: commit lease_max_A'=new_floor_B-1, a_seq'=k+1 to RPMB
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
    || uint64_be(new_floor_B)              // 8 bytes committed Standby epoch floor
)
sig_B = Ed25519_Sign(sk_B, D_receipt)
```

Notice why **Phase 1 MUST commit on Standby B BEFORE Phase 2 commits on Primary A**: at the intermediate instant between Phase 1 and Phase 2, `lease_max_A` is still the old value while `floor_B` has already increased (`lease_max_A < old_floor_B < new_floor_B`). The safety gap temporarily *widens* (`DisjointActiveEpochLeases` holds at every single atomic step). Reversing the order immediately violates `DisjointActiveEpochLeases` (verified by `Fault2_RenewPrimaryBeforeStandbyAdvance`).

### 3.3 Exhaustive Failure-Mode & Recovery State Machine

| Failure Scenario | State on A (`a_seq`, `lease_max_A`) | State on B (`b_seq`, `floor_B`, `b_active`) | Deterministic Recovery & Safety Proof |
| :--- | :--- | :--- | :--- |
| **`LeaseRenewRequest` dropped** | `(k, L)` | `(k, L+1, FALSE)` | A idempotently re-sends identical `(seq=k+1, target=L+W)` until receipt arrives or `lease_max_A` expires. Zero state mutation. |
| **Power loss on B before Phase 1 RPMB commit** | `(k, L)` | `(k, L+1, FALSE)` | Rebooted B reloads `(k, L+1)` from RPMB; A's retry succeeds cleanly. |
| **Power loss on B after Phase 1 commit, or `D_receipt` dropped** | `(k, L)` | `(k+1, L+W+1, FALSE)` | B caches last committed `(b_seq, floor_B)` in RPMB. When A retries `(seq=k+1, target=L+W)`, B recognizes idempotent duplicate `seq == b_seq && target+1 == floor_B` and re-signs `D_receipt` **without writing RPMB again**. Safety invariant `L < L+W+1` held throughout. |
| **Power loss on A after Phase 2 commit** | `(k+1, L+W)` | `(k+1, L+W+1, FALSE)` | Rebooted A reloads `(k+1, L+W)` from RPMB; fully synchronized. |
| **Network adversary replays stale `D_receipt` (`seq <= a_seq`)** | `(k+1, L+W)` | `(k+1, L+W+1, *)` | A enforces strict `rcpt.seq == a_seq + 1` and `new_floor_B - 1 > lease_max_A`; stale receipt is rejected with 0 RPMB writes (verified by `Fault4_ReplayStaleLeaseReceipt`). |
| **Network partition while A still alive; B activates failover** | `(k, L)` | `(k, L+1, TRUE)` | B flips `b_active = TRUE` (`B3`), rejecting any future `LeaseRenewRequest`. A continues safely up to `epoch <= L` and stops at `L + 1`; B starts proposing at slot `(L + 1) * SPE` and attesting once `source_epoch >= L + 1`. Zero overlap, zero slashing. |

---

## 4. Pitfall 4 — CAP Boundary Theorem, Duty Matrix, Economics & 10-Year RPMB Wear

### 4.1 Theorem 3 (CAP Boundary for Asynchronous Stateful Failover)

**Theorem 3 (Asynchronous Non-Finality Failover Trilemma).** Consider an asynchronous network where Primary A and Standby B cannot communicate after epoch `E_0` (`lease_max_A = E_0`, `floor_B = E_0 + 1`). Suppose Ethereum consensus enters a non-finality episode such that the latest justified checkpoint remains `J < E_0 + 1` for `k >= 1` epochs after `E_0`. Then **no deterministic failover protocol** without out-of-band proof of A's revocation can simultaneously guarantee:
1. **Zero Surround-Vote Slashing**, and
2. **Uninterrupted FFG Attestation Liveness** on Standby B during epochs `t >= E_0 + 1` while `J < E_0 + 1`.

**Proof (Indistinguishability).** Consider two executions indistinguishable to Standby B after `E_0`:
- *Execution 1*: Primary A crashed silently at epoch `E_0 - 2` having signed nothing since `(J, E_0 - 2)`.
- *Execution 2*: Primary A was merely partitioned (still alive!) and at epoch `E_0` honestly signed attestation `(s_A = J + 1, t_A = E_0)` on a momentarily justified branch (note `J < J + 1 < E_0 <= lease_max_A`).

Because Standby B receives no messages from Primary A in either execution, B's local state is identical. If B signs an attestation `(s_B = J, t_B = E_0 + 1)` to preserve attestation liveness in Execution 1, then in Execution 2 B also signs `(J, E_0 + 1)`, which strictly surrounds A's honest vote `(J + 1, E_0)` (`J < J + 1 < E_0 < E_0 + 1`), causing an immediate Casper FFG slashing. Therefore B MUST refuse attestations whenever `s_B < source_floor_B` (preserving safety at the cost of attestation liveness during non-finality) unless an authenticated revocation proof from A breaks the indistinguishability. Q.E.D.

#### Three Recovery Paths Under Theorem 3

| Path | Trigger Condition | Block Proposal Liveness | Attestation Liveness | Safety Guarantee & Decoupled Slot Floor |
| :--- | :--- | :--- | :--- | :--- |
| **Path 1 — Tombstone Fast-Unlock** | Primary A is reachable (or recoverable via physical console) and executes EIP-8559 `source_frozen: true` permanent `F3` revocation. | **Immediate** (`slot >= max_block_slot_A + 1`) | **Immediate** (`s >= max_src_A`, `t >= max_tgt_A + 1`), **even during non-finality**! | `block_slot_floor_B' = max_block_slot_A + 1` is **explicitly decoupled from `max_tgt_A`**! If A proposed a block at slot `5` (epoch `2`) while `max_tgt_A = 1`, deriving slot floor from `(max_tgt_A + 1) * SPE = 4` would allow a double proposal at slot `5`; decoupling to `max_block_slot_A + 1 = 6` closes that hole unconditionally. |
| **Path 2 — Natural Finality / Timeout Failover** | Primary A is unreachable (crash or partition); no tombstone. | **Resumes at `slot >= floor_B * SPE` even during non-finality!** (`reachedNonFinalityBlock`) | Pauses safely while `J < floor_B` (`reachedNonFinalityRefusal`, 0 leaf burn); resumes automatically once finality reaches `J >= floor_B`. | Guaranteed 0 slashing by Theorem 2. Crucially, Standby B STILL proposes blocks during non-finality (contributing directly to restoring chain liveness and finality!). |
| **Path 3 — M-of-N Dead-Board Emergency Recovery** | Primary A is physically destroyed (fire/hardware death) during an extended multi-day non-finality event. | Immediate after M-of-N quorum + elevated `block_slot_floor_B`. | Immediate after M-of-N quorum + operator-confirmed dead-board skip-ahead & watermark elevation. | Matches `EmergencySkipAheadRecoverV25` (`--confirm-dead-board-no-tombstone`); requires human out-of-band confirmation that A is physically destroyed. |

### 4.2 Complete Consensus & Builder Duty-Type Verification Matrix

Every signing duty defined across `EIP-8483`, `EIP-8530`, `EIP-8558`, and `EIP-7732` is verified individually under Two-Axis Orthogonal Fencing:

| Duty Type | Slashing / Equivocation Risk | Axis 1 Leaf Rule | Axis 2 Temporal Fence | Special Preconditions & Upstream Spec Notes |
| :--- | :--- | :--- | :--- | :--- |
| **1. FFG Attestations** (`source_epoch`, `target_epoch`) | **Slashable** (Double Vote, Surround Vote) | Orbit: `L_A ∩ L_B = ∅`; Fixed: `ATT + target` | A: `t <= lease_max_A` (`A1`); B: `s >= source_floor_B` & `t >= target_floor_B` (`B1`) | Pauses fail-closed on B if `justified_epoch < source_floor_B` during non-finality (Theorem 3). |
| **2. Block Proposals** (`slot`) | **Slashable** (Double Proposal) | Orbit: `L_A ∩ L_B = ∅`; Fixed: `SLOT + 8*slot + 0` | A: `sl <= (lease_max_A + 1)*SPE - 1` (`A2`); B: `sl >= block_slot_floor_B` (`B2`) | **VRF/RANDAO Precondition**: Under `EIP-8530`/`EIP-8558`, each proposal also requires a deterministic VRF reveal for the slot's epoch. Because VRF evaluation is deterministic per `(vrf_sk, epoch)` and stateless, **both A and B MUST hold the identical VRF seed** (provisioned together during pairing) and MUST enforce the exact same `block_slot_floor` fence so no two blocks are ever proposed for the same slot. Remains live on B during non-finality! |
| **3. PTC Votes & Proposer Preferences** (`slot`) | Non-slashable consensus / ePBS liveness duties (leaf reuse still fatal!) | Orbit: `L_A ∩ L_B = ∅`; Fixed: `SLOT + 8*slot + {2,3}` | Same slot fence as Block Proposals (`sl <= (lease_max_A+1)*SPE - 1` on A; `sl >= block_slot_floor_B` on B) | Not transferred in EIP-8559 JSON (`EIP-8559` L223), so Axis 2 slot fencing prevents redundant duplicate emissions across failover while Axis 1 guarantees zero leaf reuse. |
| **4. Builder Bids & Execution Payload Envelopes** (`slot`) | Non-slashable protocol-level, but equivocating bids/envelopes risk builder stake penalties & reputation; leaf reuse fatal | Orbit: `L_A ∩ L_B = ∅`; Fixed: disjoint `R3` bid sub-bands + `SLOT + 8*slot + 4` | Slot fence `(A2)/(B2)` for payload envelopes and slot-scoped bids | Builder role (`EIP-8483` 40 B `pq_data`) rejects `BlockProposal`/`Attestation` (`PolicyViolation`, zero leaf burn). |
| **5. Voluntary Exits & `EIP-8205` Preregistrations** | Irreversible lifecycle actions (leaf reuse fatal) | Orbit: `L_A ∩ L_B = ∅`; Fixed: disjoint `R2` general sub-bands | **Admin-Gated Only** (require M-of-N admin quorum, never auto-triggered by Standby B) | **Upstream PR `#13038` Note**: `EIP-8558@59cd5a73` currently includes XMSS voluntary exits and `EIP-8205` preregistrations, but in-flight PR `#13038` proposes removing both from `EIP-8558`. Keeping them M-of-N admin-gated isolates HA fencing from that churn. |
| **6. `EIP-8483` Registration PoP** (`80 B` Validator / `40 B` Builder) | One-time onboarding; leaf reuse fatal (`leafcheck` `leaf_twice` / `unrecorded`) | Burned atomically on Primary A (e.g., leaf `0 ∈ L_A`) **before** pairing/activation | Pre-operational ceremony only; Standby B never signs `EIP-8483` PoP | Recorded immediately in `U_base` and exported in EIP-8559 `used_leaf_ranges` prior to consensus duties. |

### 4.3 Quantitative Economics & 10-Year eMMC RPMB Endurance Analysis

**Model Parameters (Exact, Python-Verified)**:
- `SECONDS_PER_SLOT = 12 s`, `SLOTS_PER_EPOCH = 32`, `SECONDS_PER_EPOCH = 384 s` (`6.4` min)
- `EPOCHS_PER_YEAR = 365.25 × 86,400 / 384 = 82,181.25` epochs/year; **10-Year Horizon = `821,812.5` epochs**
- Lease renewal trigger headroom `H = 1` epoch before `lease_max_A` expiry -> right after a renewal of step `W`, worst-case remaining primary lease is `W + 1` epochs:
  - Worst-case **Block Proposal** downtime (timeout failover): `W + 1` epochs = `(W + 1) × 6.4` min
  - Worst-case **FFG Attestation** downtime (normal finality `J = t - 1`): `W + 2` epochs = `(W + 2) × 6.4` min
- Economic opportunity cost per missed epoch (at `3.0%` APR, combining `1.0×` missed reward + `0.85×` offline penalty = `1.85×` base epoch reward):
  - **Core Validator (`8,192 ETH`, `EIP-8558 MAX_EFFECTIVE_BALANCE_PQ`)**: `8,192 × 0.03 / 82,181.25 × 1.85 = 0.005532 ETH/epoch`
  - **Orbit Validator (`32 ETH` representative)**: `32 × 0.03 / 82,181.25 × 1.85 = 0.000022 ETH/epoch` (expected value across orbit sampling)
- **eMMC RPMB Write-Amplification Comparison** (256-byte RPMB data frames; 32-bit hardware RPMB counter ceiling `u32::MAX = 4,294,967,295`):
  - **Proposed `LeaseV5` Dedicated Ping-Pong Object (`3` frames / `768 B` per renewal)** *(proposed RFC extension, not yet in `crates/tz-v5`)*: `LeaseV5` (`1` frame, `<= 256 B`) + `ManifestV5` (`1` frame) + `AnchorV5` (`1` frame).
  - **Existing `SwmTableV5` Full-Snapshot Commit (`19` frames / `4,864 B` per renewal)** *(measured on live QEMU OP-TEE 4.11.0)*: `SWM_v5` (`17` frames) + `ManifestV5` (`1` frame) + `AnchorV5` (`1` frame).

#### Lease Step `W` Quantitative Comparison Table (10-Year Horizon)

| `W` (epochs) | Max Block Downtime (ep / min) | Max Attest Downtime (ep / min) | Max Core `8,192 ETH` Loss (ETH) | Max Orbit `32 ETH` Loss (ETH) | 10-Yr Renewals (`ceil(821,812.5/W)`) | `LeaseV5` `3f` Frames / MB / `% u32::MAX` | `SwmTableV5` `19f` Frames / MB / `% u32::MAX` |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **2** | `3` / `19.2 m` | `4` / `25.6 m` | `0.0221 ETH` | `0.000086 ETH` | `410,907` | `1,232,721` / `300.96 MB` / `0.02870%` | `7,807,233` / `1,906.06 MB` / `0.18178%` |
| **4** | `5` / `32.0 m` | `6` / `38.4 m` | `0.0332 ETH` | `0.000130 ETH` | `205,454` | `616,362` / `150.48 MB` / `0.01435%` | `3,903,626` / `953.03 MB` / `0.09089%` |
| **8** | `9` / `57.6 m` | `10` / `64.0 m` | `0.0553 ETH` | `0.000216 ETH` | `102,727` | `308,181` / `75.24 MB` / `0.00718%` | `1,951,813` / `476.52 MB` / `0.04544%` |
| **16** | `17` / `108.8 m` | `18` / `115.2 m` | `0.0996 ETH` | `0.000389 ETH` | `51,364` | `154,092` / `37.62 MB` / `0.00359%` | `975,916` / `238.26 MB` / `0.02272%` |

**Operational Signing Context & Recommendations**:
- **Slashing Asymmetry**: Even a worst-case timeout failover for a max-balance `8,192 ETH` Core validator at `W = 4` costs **`0.0332 ETH`** (`0.00041%` of stake), compared to an immediate minimum slashing penalty of `8,192 / 4,096 = 2.0 ETH` plus correlation slashing up to `8,192 ETH` and forced exit—a **`> 60×` to `> 240,000×`** economic asymmetry favoring hard safety fencing.
- **Operational Signing Wear**: Over 10 years, `1` Core validator signs `~846,812` duties (`821,812` attestations + `~25,000` proposals) = `16,089,428` frames (`3.836 GB`, `0.3746%` of `u32::MAX`) at `19f/commit`. Even an extreme unbatched `48`-Core-validator board (`39,447,000` commits) consumes `749,493,000` frames (`178.69 GB`, `17.45%` of `u32::MAX`); batching by slot reduces that by an order of magnitude.
- **Why `LeaseV5` (`3f`) Matters**: Replacing `19f` full-table rewrites with a dedicated `3f` `LeaseV5` object cuts lease-renewal RPMB write amplification by **`6.33×` (`84.2%` reduction)**, keeping 10-year Standby B renewal writes at just **`150.48 MB`** (`W = 4`) or **`75.24 MB`** (`W = 8`)—under `0.13%` of a typical `120 GiB` industrial SLC/pSLC RPMB endurance budget.
- **Recommended Defaults**:
  - **Core Validators (`<= 8,192 ETH`)**: **`W = 4` epochs** (`<= 32.0 min` block / `<= 38.4 min` attestation timeout failover, `<= 0.0332 ETH` worst-case loss, `0.01435%` `u32::MAX` RPMB counter over 10 years with `LeaseV5`).
  - **Orbit Validators**: **`W = 8` epochs** (`<= 64.0 min` worst-case timeout failover, negligible `0.000216 ETH` expected loss at `32 ETH`, halving Standby RPMB writes to `75.24 MB` over 10 years).

### 4.4 Unfiltered 5-Dimensional Comparative Matrix

| Dimension | **This RFC (Two-Axis Fenced OP-TEE/RPMB HA)** | Single-Board + Manual EIP-8559 Tombstone | DVT (`Obol` / `SSV`) | Cloud TEE (`AWS Nitro` + KMS) | Hardware Wallet SE (`Ledger`-class) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. `leanXMSS` Leaf-Reuse & Slashing Safety** | **Mathematical zero** across partitions (`L_A ∩ L_B = ∅` + Source-Floor Fencing, TLC-verified) | Zero (single writer), relies on human handover discipline on failure | **Unproven / incompatible with standard single-key `leanXMSS`** (threshold hash-based WOTS+C requires expensive MPC/STARK or multi-key protocol change) | Weak rollback root (no local enclave monotonic counter; relies on KMS/IAM + hypervisor) | Strong physical SE NVM, but no automated active-standby failover |
| **2. Unattended Failover Latency** | **`32–64 min`** automated timeout (`W=4..8`), or **immediate** with tombstone | Hours to days (manual operator intervention + board swap) | Seconds (for BLS today), N/A for stateful `leanXMSS` without protocol redesign | Minutes (via KMS re-authorization), subject to cloud region / IAM outages | Manual only (hours; physical button confirmation) |
| **3. Non-Finality Behavior** | **Honest CAP tradeoff**: blocks stay live; attestations pause fail-closed until `J >= floor_B` or tombstone | Full liveness if single board is healthy; 0 liveness if board fails | Attestations continue if `>= 2/3` DVT nodes stay live (BLS only) | Depends on external lock service (split-brain risk if KMS/DB lags) | Manual; unsuitable for high-uptime consensus |
| **4. Physical Trust Root & Sovereignty** | **Self-hosted ARM TrustZone + eMMC RPMB** (100% open-source TA, zero cloud vendor lock-in; silicon decapsulation out of scope) | Self-hosted ARM TrustZone + eMMC RPMB | Distributed across N operators (reduces single-host risk, adds network/operator coordination surface) | **AWS Nitro Hypervisor + AWS KMS + AWS Root Account** (zero physical sovereignty) | Vendor closed-source SE OS + manufacturer Root CA |
| **5. Complexity & Cost** | 2 low-cost ARM boards (`~$200–$400` total) + simple point-to-point lease relay | 1 board + cold spare (lowest complexity, highest downtime) | High (`4–7` nodes, BFT consensus + DKG + fee overhead) | Recurring cloud + KMS + Nitro instance cost | Low hardware cost, unacceptable operational ergonomics for unattended staking |

---

## 5. Pitfall 5 — 1-to-1 Formal Verification Mapping (`formal/rfc/FencedHA.tla`)

Every protocol rule, recovery path, and adversarial fault mode in Sections 1–4 is mechanically verified in [`formal/rfc/FencedHA.tla`](../../formal/rfc/FencedHA.tla) via `formal/rfc/check_rfc.sh` (`tla2tools.jar v1.7.4`, SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`).

### 5.1 Positive Exhaustive Verification (`FaultMode = "None"`, `-coverage 1`)

- **Model Parameters**: `InitLeaseMaxA = 2`, `MaxEpoch = 4`, `SPE = 2` (slots `0..9`), `MaxSeq = 2`, `MaxDutiesPerBoard = 2`.
- **Exhaustive Result**: `exit = 0`, **`453,077` generated states**, **`176,637` distinct states**, graph depth **`14`**, **0 errors** across all 7 invariants (`TypeOK`, `NoLeafReuse`, `NoDoubleProposal`, `NoDoubleVote`, `NoSurroundVote`, `DisjointActiveEpochLeases`, `MonotonicLeaseHandshake`).
- **Non-Vacuity Action Coverage (`11/11` normal protocol actions `> 0`)**:
  - `PrimaryPropose`: `73:13,256` | `PrimaryAttest`: `122:8,764` | `PrimaryRequestLeaseRenewal`: `146:6,654`
  - `StandbyAdvanceLease`: `146:438` | `PrimaryCommitLeaseRenewal`: `146:1,484` | `StandbyActivateByTimeout`: `634:1,902`
  - `StandbyPropose`: `18,902:126,018` | `StandbyAttest`: `35,647:109,371` | `StandbyRefuseNonFinalityAttest`: `2,428:7,284`
  - `TombstoneFastRecover`: `634:1,268` | `CrashOrReboot`: `117,758:176,637` | `ReplayStaleLeaseReceipt` (fault-only): `0:0`

### 5.2 Reachability Probes (6/6 Proven Reachable, `exit = 12`)

| Probe Config | Violated Negated Invariant | Shortest Counterexample Trace (Witness Path) |
| :--- | :--- | :--- |
| `reachability/Reach1_LeaseRenewal.cfg` | `NeverReachedLeaseRenewal` | `S1:Initial -> S2:PrimaryRequestLeaseRenewal -> S3:StandbyAdvanceLease -> S4:PrimaryCommitLeaseRenewal` |
| `reachability/Reach2_FailoverAttest.cfg` | `NeverReachedFailoverAttest` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryPropose -> S4:StandbyActivateByTimeout -> S5:StandbyAttest` |
| `reachability/Reach3_NonFinalityRefusal.cfg` | `NeverReachedNonFinalityRefusal` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryPropose -> S4:StandbyActivateByTimeout -> S5:StandbyRefuseNonFinalityAttest` |
| `reachability/Reach4_NonFinalityBlock.cfg` | `NeverReachedNonFinalityBlock` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryPropose -> S4:StandbyActivateByTimeout -> S5:StandbyRefuseNonFinalityAttest -> S6:StandbyPropose` |
| `reachability/Reach5_TombstoneRecover.cfg` | `NeverReachedTombstoneRecover` | `S1:Initial -> S2:PrimaryPropose -> S3:TombstoneFastRecover` |
| `reachability/Reach6_Crash.cfg` | `NeverReachedCrash` | `S1:Initial -> S2:CrashOrReboot` |

### 5.3 Planted-Fault Negative Controls (5/5 Caught at Exact Target Invariant, `exit = 12`)

| RFC Pitfall / Rule | Fault Config (`formal/rfc/faults/`) | Exact Caught Invariant | Counterexample Trace Summary |
| :--- | :--- | :--- | :--- |
| **Pitfall 2 (Rule B1 Source-Floor)** | `Fault1_NoSourceFloor.cfg` | `Error: Invariant NoSurroundVote is violated.` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryAttest -> S4:StandbyActivateByTimeout -> S5:StandbyAttest` (`1,824` distinct states; B signs `(0, 3)` surrounding A's `(1, 2)`!) |
| **Pitfall 3 (Standby-First Order)** | `Fault2_RenewPrimaryBeforeStandbyAdvance.cfg` | `Error: Invariant DisjointActiveEpochLeases is violated.` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryPropose -> S4:PrimaryRequestLeaseRenewal` (`24` distinct states; `leaseMaxA = 3 == floorB = 3`!) |
| **Pitfall 1 (Axis 1 Disjoint Leaves)** | `Fault3_OverlappingLeafPartitions.cfg` | `Error: Invariant NoLeafReuse is violated.` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryPropose -> S4:TombstoneFastRecover -> S5:StandbyPropose` (`120` distinct states; both A and B burn leaf `0`!) |
| **Pitfall 3 (Monotonic `seq` Check)** | `Fault4_ReplayStaleLeaseReceipt.cfg` | `Error: Invariant MonotonicLeaseHandshake is violated.` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryPropose -> S4:PrimaryRequestLeaseRenewal -> S5:StandbyAdvanceLease -> S6:PrimaryCommitLeaseRenewal -> S7:ReplayStaleLeaseReceipt` (`2,121` distinct states; stale `seq=1` receipt accepted!) |
| **Pitfall 2 / 4 (Rule B2 Slot Boundary)** | `Fault5_SlotBoundaryOffByOne.cfg` | `Error: Invariant NoDoubleProposal is violated.` | `S1:Initial -> S2:PrimaryPropose -> S3:PrimaryPropose -> S4:StandbyActivateByTimeout -> S5:StandbyPropose` (`789` distinct states; both A and B propose slot `5` = `floorB * SPE - 1`!) |

### 5.4 Trusted Assumptions & Scope Boundaries

1. **Idealized Cryptography**: SHA-256 collision resistance, Ed25519 EUF-CMA unforgeability (`pk_A`, `pk_B`), and `leanXMSS` one-time WOTS+C security are assumed; concrete cryptography is tested separately via `bindings-v0.26.0` vectors and `verify_eip8559_ext.py`.
2. **Atomic Hardware RPMB Commits**: Single-object `AnchorV5` writes are modeled as atomic with monotonic hardware counter; physical silicon eMMC durability and bus glitching lie outside symbolic TLC scope.
3. **Bounded Horizon**: `MaxEpoch = 4`, `MaxSeq = 2`, `SPE = 2`, `MaxDutiesPerBoard = 2` exhaustively verify all protocol interactions; general unbounded-epoch correctness follows directly from the algebraic induction in Theorem 2.

---

## 6. Reproduction

```bash
TLA2TOOLS_CACHE_DIR=~/.cache/tz-v5-formal bash ./formal/rfc/check_rfc.sh
```
