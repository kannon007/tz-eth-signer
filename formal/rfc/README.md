# `formal/rfc/` — TLA+ / TLC Formal Verification for Two-Axis Orthogonal Fenced HA (`leanXMSS`)

Bounded exhaustive state-space verification of the **Two-Axis Orthogonal Fenced High-Availability (HA)** protocol specified in [`docs/rfc/TWO-AXIS-FENCED-HA-LEANXMSS-RFC.md`](../../docs/rfc/TWO-AXIS-FENCED-HA-LEANXMSS-RFC.md), checked with TLA+ TLC (`tla2tools.jar v1.7.4`, SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`).

## 1. Model Parameters, Fidelity & Explicit Scope Boundaries (`FencedHA.tla`)

- **Constants**: `InitLeaseMaxA = 2`, `MaxEpoch = 4`, `SPE = 2` (slots `0..9`), `MaxSeq = 1`, `MaxStep = 2` (variable positive renewal step `step \in 1..2`), `MaxDutiesPerBoard = 1`, `AttRoots = {"R1", "R2"}`, `FaultMode` (`"None"` plus 5 planted-fault modes).
- **Chain Clock & FFG Justification**: Explicit `currentEpoch \in 1..MaxEpoch` (`ChainAdvanceEpoch`) and `justifiedEpoch \in 0..MaxEpoch` (`ChainAdvanceJustified`, with `justifiedEpoch <= currentEpoch`). `justifiedEpoch` may stagnate while `currentEpoch` advances, modeling real Inactivity Leak / non-finality episodes.
- **Axis 1 (Arbitrary-Leaf Disjoint Partitions)**: Primary Board A allocates strictly even leaves (`L_A = {0, 2, ...}`), Standby Board B allocates strictly odd leaves (`L_B = {1, 3, ...}`), enforcing `L_A ∩ L_B = ∅`.
- **Axis 2 (Epoch-Lease + Source-Floor Fencing)**:
  - Primary A enforces `(A1)` FFG attestations (`s <= justifiedEpoch`, `s < t = currentEpoch <= leaseMaxA`, local monotonicity, signing root `r \in AttRoots`) and `(A2)` block proposals (`sl \in CurrentEpochSlots`, `sl <= (leaseMaxA + 1) * SPE - 1`).
  - Standby B enforces `(B1)` Source-Floor Fencing (`s <= justifiedEpoch`, `s >= sourceFloorB`, `t = currentEpoch >= targetFloorB`, signing root `r \in AttRoots`), `(B2)` block proposals (`sl >= blockSlotFloorB`), and `(B3)` one-way failover activation mutex (`bActive = TRUE` permanently overrides both new lease renewals AND idempotent cached receipt re-emission).
  - **Standby-First 2-Phase Lease Handshake with Volatile/Durable Split & Packet Loss**: `PrimaryRequestLeaseRenewal` (variable step `1..MaxStep`, volatile `aPendingReq`) -> `StandbyAdvanceLease` (durable RPMB `floorB`/`bSeq` write-ahead before emitting `D_receipt` into `receiptPool`) -> `NetworkDropReceipt` (packet loss) / `CrashOrRebootB` (wipes volatile `bVolatileCache`, retains RPMB) -> `StandbyResendCachedReceipt` (idempotent redelivery from durable RPMB iff `~bActive`) -> `PrimaryCommitLeaseRenewal` (strict monotonic `seq = aSeq + 1`).
  - **Split Asynchronous Tombstone & Both-Board Crash/Reboot**: `PrimaryFreezeTombstone` (A atomically persists `aRevoked = TRUE` and emits `aTombstone`) and `StandbyApplyTombstone` (B asynchronously verifies and applies `aTombstone`, setting decoupled `blockSlotFloorB = maxBlk + 1`) are two separate transitions allowing arbitrary crashes/reboots (`CrashOrRebootA`, `CrashOrRebootB`) and epoch advances in between.
  - **Non-Finality Refusal**: `StandbyRefuseNonFinalityAttest` checks an actual candidate vote `(s, currentEpoch)` satisfying `s <= justifiedEpoch < sourceFloorB` and `currentEpoch >= targetFloorB` and refuses with zero leaf burn while `StandbyPropose` keeps block proposals live.
- **Explicit Scope Boundaries & Modeling Abstractions (NOT Modeled / NOT Claimed)**:
  - **Bounded Model Scope Only**: Exhaustive TLC verification applies strictly to interactions within this bounded state-space model (`InitLeaseMaxA = 2`, `MaxEpoch = 4`, `SPE = 2`, `MaxSeq = 1`, `MaxStep = 2`, `MaxDutiesPerBoard = 1`, `AttRoots = {"R1", "R2"}`); it does **not** prove unbounded executions or cover every concrete implementation path.
  - Models the **Arbitrary-leaf (`EIP-8558`)** disjoint-partition design; does **NOT** formally verify **Fixed-leaf (`EIP-8530`)** non-proposal duties (PTC votes, Proposer Preferences, Execution Payload Envelopes) or **dead-board no-tombstone recovery** (Recovery Path 3).
  - `StandbyActivateByTimeout` omits any real trusted physical timeout deadline or wall-clock trigger (`~bCrashed /\ ~bActive` permits activation at any epoch — conservatively stronger for safety by covering premature split-brain activation, while abstracting away physical timeout triggers).
  - `PrimaryCommitLeaseRenewal` checks `rcpt.seq = aSeq + 1` and `rcpt.newFloor - 1 > leaseMaxA` without matching volatile `aPendingReq.targetMax` or explicit cryptographic request nonces field-by-field.
  - Persistent request-set abstraction: `reqs` is modeled as a monotonically growing network set of signed `LeaseRenewRequest` messages (conservatively allowing arbitrary replay and reordering of prior requests).
  - Finite model checking and short-trace reachability probes (`NeverReached*`) establish bounded safety and finite witness reachability only; they do **NOT** prove general temporal liveness (unbounded progress under fairness).

## 2. 18 Actions & Non-Vacuity Coverage (`FaultMode = "None"`, `-workers 1 -coverage 1`)

In `FaultMode = "None"`, single-worker deterministic TLC explores **2,099,241 generated states / 527,972 distinct states** (depth `25`, exit `0`, zero invariant violations) and `check_rfc.sh` machine-asserts that `distinct_states >= 500` and all **17 normal protocol actions** have trigger count `> 0`:

| # | Action | Role | Normal-Mode Coverage (`distinct:total`) |
| ---: | :--- | :--- | ---: |
| 1 | `ChainAdvanceEpoch` | Advance wall-clock `currentEpoch` (may leave `justifiedEpoch` behind) | `25,395 : 178,224` |
| 2 | `ChainAdvanceJustified` | Advance FFG `justifiedEpoch` up to `currentEpoch` | `13,555 : 386,836` |
| 3 | `PrimaryPropose` | Primary A block proposal in `currentEpoch` within `leaseMaxA` (`A2`) | `62 : 1,920` |
| 4 | `PrimaryAttest` | Primary A FFG attestation (`s <= justifiedEpoch`, `r \in AttRoots`, `A1`) | `142 : 3,240` |
| 5 | `PrimaryRequestLeaseRenewal` | Primary A signed `LeaseRenewRequest` (Phase 0, step `1..MaxStep`) | `272 : 5,372` |
| 6 | `StandbyAdvanceLease` | Standby B durable write-ahead `floorB` advance + `D_receipt` (Phase 1) | `272 : 1,360` |
| 7 | `StandbyResendCachedReceipt` | Standby B idempotent receipt redelivery from RPMB (blocked once `B3` fires) | `1,360 : 12,320` |
| 8 | `NetworkDropReceipt` | Untrusted network drops an in-flight `D_receipt` from `receiptPool` | `2,492 : 206,316` |
| 9 | `PrimaryCommitLeaseRenewal` | Primary A fresh `D_receipt` verification + `leaseMaxA` advance (Phase 2) | `544 : 8,408` |
| 10 | `StandbyActivateByTimeout` | Standby B one-way failover mutex activation (`B3`, incl. split-brain) | `5,392 : 26,544` |
| 11 | `StandbyPropose` | Standby B block proposal above `blockSlotFloorB` (`B2`, live in non-finality) | `17,058 : 45,852` |
| 12 | `StandbyAttest` | Standby B FFG attestation with Source-Floor Fencing (`B1`, `r \in AttRoots`) | `33,460 : 68,152` |
| 13 | `StandbyRefuseNonFinalityAttest` | Non-finality fail-safe refusal on concrete `(s <= justifiedEpoch < sourceFloorB)` | `3,072 : 22,288` |
| 14 | `PrimaryFreezeTombstone` | Split Phase 1: A atomically persists `aRevoked = TRUE` and emits `aTombstone` | `11,735 : 43,718` |
| 15 | `StandbyApplyTombstone` | Split Phase 2: B asynchronously verifies & applies `aTombstone` (`maxBlk + 1`) | `16,418 : 32,746` |
| 16 | `CrashOrRebootA` | Primary A crash/reboot (clears volatile `aPendingReq`, retains RPMB) | `126,596 : 527,972` |
| 17 | `CrashOrRebootB` | Standby B crash/reboot (clears volatile `bVolatileCache`, retains RPMB) | `270,146 : 527,972` |
| 18 | `ReplayStaleLeaseReceipt` | Planted Fault 4 only (`FaultMode = "ReplayStaleLeaseReceipt"`) | `0 : 0` (expected in `"None"`) |

## 3. 8 Verified Safety Invariants

1. `TypeOK` — Well-typed state variables (including `resendAfterActive \in BOOLEAN`), clock monotonicity (`justifiedEpoch <= currentEpoch`), and bounds.
2. `NoLeafReuse` — `\A l \in Leaves : leafUseCount[l] <= 1`.
3. `NoDoubleProposal` — `\A sl \in Slots : slotPropCount[sl] <= 1`.
4. `NoDoubleVote` — `\A v1, v2 \in signedAtts : (v1[3] = v2[3]) => (v1[1] = v2[1] /\ v1[2] = v2[2] /\ v1[4] = v2[4])`.
5. `NoSurroundVote` — `\A v1, v2 \in signedAtts : ~(v1[2] < v2[2] /\ v2[3] < v1[3])`.
6. `DisjointActiveEpochLeases` — `(~aRevoked) => (leaseMaxA < floorB)`.
7. `MonotonicLeaseHandshake` — `~staleReceiptAccepted /\ aSeq <= bSeq /\ (bActive => bSeq = bSeqAtActivation)`.
8. `NoResendAfterActivation` — `~resendAfterActive`, where ghost boolean `resendAfterActive` starts `FALSE` and updates as `resendAfterActive' = resendAfterActive \/ bActive` inside `StandbyResendCachedReceipt` (non-vacuous because `StandbyResendCachedReceipt` fires `1,360` distinct / `12,320` total transitions in `FaultMode = "None"`, while guard `~bActive` enforces Rule `(B3)` permanently overriding cached receipt re-emission).

## 4. 6 Reachability Probes (`reachability/` & `FencedHA_Reachability.cfg`)

Each negated reachability invariant (`NeverReached*`) MUST terminate TLC with `exit 12`, proving none of the 6 protocol milestones is vacuously unreachable:

- `reachability/Reach1_LeaseRenewal.cfg` -> violates `NeverReachedLeaseRenewal` (`S1:Initial -> S2:PrimaryRequestLeaseRenewal -> S3:StandbyAdvanceLease -> S4:PrimaryCommitLeaseRenewal`, `289` distinct states)
- `reachability/Reach2_FailoverAttest.cfg` -> violates `NeverReachedFailoverAttest` (`S1:Initial -> S2:ChainAdvanceEpoch -> S3:ChainAdvanceEpoch -> S4:ChainAdvanceEpoch -> S5:ChainAdvanceJustified -> S6:ChainAdvanceJustified -> S7:ChainAdvanceJustified -> S8:StandbyActivateByTimeout -> S9:StandbyAttest`, `14,468` distinct states; timeout failover without tombstone)
- `reachability/Reach3_NonFinalityRefusal.cfg` -> violates `NeverReachedNonFinalityRefusal` (`S1:Initial -> S2:ChainAdvanceEpoch -> S3:ChainAdvanceEpoch -> S4:StandbyActivateByTimeout -> S5:StandbyRefuseNonFinalityAttest`, `353` distinct states)
- `reachability/Reach4_NonFinalityBlock.cfg` -> violates `NeverReachedNonFinalityBlock` (`S1:Initial -> S2:ChainAdvanceEpoch -> S3:ChainAdvanceEpoch -> S4:StandbyActivateByTimeout -> S5:StandbyRefuseNonFinalityAttest -> S6:StandbyPropose`, `1,131` distinct states)
- `reachability/Reach5_TombstoneRecover.cfg` -> violates `NeverReachedTombstoneFreezeCrashApply` (`S1:Initial -> S2:PrimaryFreezeTombstone -> S3:CrashOrRebootA -> S4:StandbyApplyTombstone`, `325` distinct states; split freeze -> crash -> apply)
- `reachability/Reach6_Crash.cfg` -> violates `NeverReachedCrashAndResend` (`S1:Initial -> S2:PrimaryRequestLeaseRenewal -> S3:StandbyAdvanceLease -> S4:NetworkDropReceipt -> S5:CrashOrRebootB -> S6:CrashOrRebootB -> S7:StandbyResendCachedReceipt`, `6,429` distinct states; receipt drop -> B crash/reboot wiping volatile cache -> idempotent resend from RPMB)

## 5. 5 Planted-Fault Negative Controls (`faults/`)

Each single-defect fault config MUST terminate TLC with `exit 12` and hit its exact target safety invariant (without tripping `TypeOK` or any unrelated invariant first):

| Config | Injected Defect | Exact Caught Invariant | Distinct States |
| :--- | :--- | :--- | ---: |
| `faults/Fault1_NoSourceFloor.cfg` | Omit `s >= sourceFloorB` on Standby B attestations | `Error: Invariant NoSurroundVote is violated.` | `3,638` |
| `faults/Fault2_RenewPrimaryBeforeStandbyAdvance.cfg` | Primary A advances `leaseMaxA` before Standby B advances `floorB` | `Error: Invariant DisjointActiveEpochLeases is violated.` | `8` |
| `faults/Fault3_OverlappingLeafPartitions.cfg` | Standby B starts at overlapping leaf `0` (`L_A ∩ L_B != ∅`) | `Error: Invariant NoLeafReuse is violated.` | `761` |
| `faults/Fault4_ReplayStaleLeaseReceipt.cfg` | Primary A accepts a replayed stale `D_receipt` (`seq <= aSeq`) | `Error: Invariant MonotonicLeaseHandshake is violated.` | `960` |
| `faults/Fault5_SlotBoundaryOffByOne.cfg` | Standby B uses `blockSlotFloorB - 1` (`floorB * SPE - 1`) | `Error: Invariant NoDoubleProposal is violated.` | `476` |

## 6. Reproduction & Isolated Cleanup

Requires Java 17+, `bash`, `curl`, and `sha256sum` (or `shasum` / `python3`):

```bash
TLA2TOOLS_CACHE_DIR=~/.cache/tz-v5-formal bash ./formal/rfc/check_rfc.sh
```

> Notes:
> 1. `check_rfc.sh` creates an exclusive per-run temporary directory via `RUN_STATES_DIR="$(mktemp -d ...)"`, invokes TLC from `cd "${RUN_STATES_DIR}"` using absolute `.tla`/`.cfg` paths, `-DTLA-Library`, and per-case `-metadir "${RUN_STATES_DIR}/meta_<name>"`, **without** passing TLC's `-cleanup` flag, and removes ONLY `"${RUN_STATES_DIR}"` on exit (guaranteeing any pre-existing `${SCRIPT_DIR}/states/` directory is never created, modified, or deleted).
> 2. `check_rfc.sh` selects `-Dtlc2.tool.fp.FPSet.impl=tlc2.tool.fp.LSBDiskFPSet` to avoid an upstream `tla2tools.jar v1.7.4` `MSBDiskFPSet.checkFPs()` `BigDecimal` division-by-zero bug on large state spaces while preserving full exhaustive fingerprint checking.

## 7. License

Dual-licensed under `MIT OR Apache-2.0`.
