# `formal/rfc/` — TLA+ / TLC Formal Verification for Two-Axis Orthogonal Fenced HA (`leanXMSS`)

Bounded exhaustive state-space verification of the **Two-Axis Orthogonal Fenced High-Availability (HA)** protocol specified in [`docs/rfc/TWO-AXIS-FENCED-HA-LEANXMSS-RFC.md`](../../docs/rfc/TWO-AXIS-FENCED-HA-LEANXMSS-RFC.md), checked with TLA+ TLC (`tla2tools.jar v1.7.4`, SHA-256 `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88`).

## 1. Model Parameters & Scope (`FencedHA.tla`)

- **Constants**: `InitLeaseMaxA = 2`, `MaxEpoch = 4`, `SPE = 2` (slots `0..9`), `MaxSeq = 2`, `FaultMode` (`"None"` plus 5 planted-fault modes).
- **Axis 1 (Disjoint Leaf Partitions)**: Primary Board A allocates strictly even leaves (`L_A = {0, 2, ...}`), Standby Board B allocates strictly odd leaves (`L_B = {1, 3, ...}`), enforcing `L_A ∩ L_B = ∅`.
- **Axis 2 (Epoch-Lease + Source-Floor Fencing)**:
  - Primary A enforces `(A1)` FFG attestations `0 <= s < t <= leaseMaxA` with local monotonicity, and `(A2)` block proposals `sl <= (leaseMaxA + 1) * SPE - 1`.
  - Standby B enforces `(B1)` Source-Floor Fencing `s >= sourceFloorB /\ t >= targetFloorB`, `(B2)` block proposals `sl >= blockSlotFloorB`, and `(B3)` one-way failover activation mutex (`bActive = TRUE` permanently blocks all future `StandbyAdvanceLease` renewals).
  - **Standby-First 2-Phase Lease Handshake**: `PrimaryRequestLeaseRenewal` -> `StandbyAdvanceLease` (durable write-ahead before emitting signed `D_receipt`) -> `PrimaryCommitLeaseRenewal` (strict monotonic `seq = aSeq + 1`).
  - **CAP Recovery & Non-Finality**: `StandbyRefuseNonFinalityAttest` refuses attestations when justified checkpoint `s < sourceFloorB` (0 leaves burned) while `StandbyPropose` maintains block proposal liveness (`reachedNonFinalityBlock`); `TombstoneFastRecover` models Recovery Path 1 with permanent `aRevoked = TRUE` and decoupled `blockSlotFloorB' = maxBlkA + 1` (independent of `maxTgtA`); `CrashOrReboot` models durable-RPMB crash/reboot survival (including post-revocation power cycles).

## 2. 12 Actions & Non-Vacuity Coverage (`FaultMode = "None"`, `-coverage 1`)

In `FaultMode = "None"`, TLC explores **453,077 generated states / 176,637 distinct states** (depth `14`, exit `0`, zero invariant violations) and `check_rfc.sh` machine-asserts that `distinct_states >= 500` and all **11 normal protocol actions** have trigger count `> 0`:

| # | Action | Role | Normal-Mode Coverage (`distinct:total`) |
| ---: | :--- | :--- | ---: |
| 1 | `PrimaryPropose` | Primary A block proposal within `leaseMaxA` (`A2`) | `73 : 13,256` |
| 2 | `PrimaryAttest` | Primary A FFG attestation within `leaseMaxA` (`A1`) | `122 : 8,764` |
| 3 | `PrimaryRequestLeaseRenewal` | Primary A signed `LeaseRenewRequest` (Phase 0) | `146 : 6,654` |
| 4 | `StandbyAdvanceLease` | Standby B durable write-ahead `floorB` advance + `D_receipt` (Phase 1) | `146 : 438` |
| 5 | `PrimaryCommitLeaseRenewal` | Primary A fresh `D_receipt` verification + `leaseMaxA` advance (Phase 2) | `146 : 1,484` |
| 6 | `StandbyActivateByTimeout` | Standby B one-way failover mutex activation (`B3`, safe even under partition) | `634 : 1,902` |
| 7 | `StandbyPropose` | Standby B block proposal above `blockSlotFloorB` (`B2`, live in non-finality) | `18,902 : 126,018` |
| 8 | `StandbyAttest` | Standby B FFG attestation with Source-Floor Fencing (`B1`) | `35,647 : 109,371` |
| 9 | `StandbyRefuseNonFinalityAttest` | Non-finality fail-safe attestation refusal (0 leaf burn) | `2,428 : 7,284` |
| 10 | `TombstoneFastRecover` | Permanent `F3` revocation tombstone unlock (`blockSlotFloorB = maxBlkA + 1`) | `634 : 1,268` |
| 11 | `CrashOrReboot` | Durable-RPMB crash / cold-reboot persistence | `117,758 : 176,637` |
| 12 | `ReplayStaleLeaseReceipt` | Planted Fault 4 only (`FaultMode = "ReplayStaleLeaseReceipt"`) | `0 : 0` (expected in `"None"`) |

## 3. 7 Verified Safety Invariants

1. `TypeOK` — Well-typed state variables and bounds.
2. `NoLeafReuse` — `\A l \in Leaves : leafUseCount[l] <= 1`.
3. `NoDoubleProposal` — `\A sl \in Slots : slotPropCount[sl] <= 1`.
4. `NoDoubleVote` — `\A v1, v2 \in votes : (v1 # v2) => (v1[3] # v2[3])`.
5. `NoSurroundVote` — `\A v1, v2 \in votes : ~(v1[2] < v2[2] /\ v2[3] < v1[3])`.
6. `DisjointActiveEpochLeases` — `(~aRevoked) => (leaseMaxA < floorB)`.
7. `MonotonicLeaseHandshake` — `~staleReceiptAccepted /\ aSeq <= bSeq /\ (bActive => bSeq = bSeqAtActivation)`.

## 4. 6 Reachability Probes (`reachability/` & `FencedHA_Reachability.cfg`)

Each negated reachability invariant (`NeverReached*`) MUST terminate TLC with `exit 12`, proving none of the 6 protocol milestones is vacuously unreachable:

- `reachability/Reach1_LeaseRenewal.cfg` -> violates `NeverReachedLeaseRenewal` (`reachedLeaseRenewal = TRUE`)
- `reachability/Reach2_FailoverAttest.cfg` -> violates `NeverReachedFailoverAttest` (`reachedFailoverAttest = TRUE`)
- `reachability/Reach3_NonFinalityRefusal.cfg` -> violates `NeverReachedNonFinalityRefusal` (`reachedNonFinalityRefusal = TRUE`)
- `reachability/Reach4_NonFinalityBlock.cfg` -> violates `NeverReachedNonFinalityBlock` (`reachedNonFinalityBlock = TRUE`)
- `reachability/Reach5_TombstoneRecover.cfg` -> violates `NeverReachedTombstoneRecover` (`reachedTombstoneRecover = TRUE`)
- `reachability/Reach6_Crash.cfg` -> violates `NeverReachedCrash` (`reachedCrash = TRUE`)

## 5. 5 Planted-Fault Negative Controls (`faults/`)

Each single-defect fault config MUST terminate TLC with `exit 12` and hit its exact target safety invariant (without tripping any unrelated invariant first):

| Config | Injected Defect | Exact Caught Invariant |
| :--- | :--- | :--- |
| `faults/Fault1_NoSourceFloor.cfg` | Omit `s >= sourceFloorB` on Standby B attestations | `Error: Invariant NoSurroundVote is violated.` |
| `faults/Fault2_RenewPrimaryBeforeStandbyAdvance.cfg` | Primary A advances `leaseMaxA` before Standby B advances `floorB` | `Error: Invariant DisjointActiveEpochLeases is violated.` |
| `faults/Fault3_OverlappingLeafPartitions.cfg` | Standby B starts at overlapping leaf `0` (`L_A ∩ L_B != ∅`) | `Error: Invariant NoLeafReuse is violated.` |
| `faults/Fault4_ReplayStaleLeaseReceipt.cfg` | Primary A accepts a replayed stale `D_receipt` (`seq <= aSeq`) | `Error: Invariant MonotonicLeaseHandshake is violated.` |
| `faults/Fault5_SlotBoundaryOffByOne.cfg` | Standby B uses `blockSlotFloorB - 1` (`floorB * SPE - 1`) | `Error: Invariant NoDoubleProposal is violated.` |

## 6. Reproduction

Requires Java 17+, `bash`, `curl`, and `sha256sum` (or `shasum` / `python3`):

```bash
TLA2TOOLS_CACHE_DIR=~/.cache/tz-v5-formal bash ./formal/rfc/check_rfc.sh
```

> Note: `check_rfc.sh` selects `-Dtlc2.tool.fp.FPSet.impl=tlc2.tool.fp.LSBDiskFPSet` to avoid an upstream `tla2tools.jar v1.7.4` `MSBDiskFPSet.checkFPs()` `BigDecimal` division-by-zero bug on 176k+ state spaces while preserving full exhaustive fingerprint checking.

## 7. License

Dual-licensed under `MIT OR Apache-2.0`.
