--------------------------- MODULE V5SingleBoard ---------------------------
(*
 * Formal safety model of a single tz-eth-signer V5 Clean-Slate Secure World
 * board (BootSeal S1..S5, single-anchor atomic A/B commits, cold-reboot crash
 * recovery via classify_disk, permanent F3(RevokedTombstone) handover freeze,
 * and anti-rollback generation monotonicity).
 *
 * Mirrors:
 *   - crates/tz-v5/src/boot_classify.rs (classify_disk, B0/P1..P5/F3)
 *   - crates/tz-v5/src/boot_seal.rs (AnchorV5, ANCHOR_FLAG_REVOKED)
 *   - crates/tz-signer-core/src/v5_store.rs (V5CleanSlateStore::open)
 *   - crates/tz-signer-core/src/v5_commit.rs (commit_snapshot, poison_f3, commit_revocation_anchor)
 *   - crates/tz-signer-core/src/v5_sign.rs (write-ahead burn before WOTS+C sign)
 *
 * MIT OR Apache-2.0
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    FaultMode,   \* "None" | "SignBeforeAnchor"
    MaxLeaf,     \* Highest modeled leaf index (e.g., 3)
    MaxGen       \* Highest modeled AnchorV5 generation (e.g., 5)

VARIABLES
    bootState,          \* "B0"|"P1"|"P2"|"P3"|"P4"|"P5Sealed"|"F3Revoked"|"F3Fault"
    diskAnchorGen,      \* 0..MaxGen (0 = unsealed or revoked tombstone)
    diskAnchorRevoked,  \* BOOLEAN (TRUE iff permanent gen==0 ANCHOR_FLAG_REVOKED written)
    highestCommittedGen,\* Ghost monotonicity tracker of highest active gen ever committed
    activeSide,         \* "A" | "B" active Manifest/SWM ping-pong side pointed to by AnchorV5
    diskSwmNext,        \* 0..(MaxLeaf+1) durable next leaf cursor on RPMB
    stagedNext,         \* 0..(MaxLeaf+1) staged inactive A/B SWM cursor before Anchor flip
    ramSwmNext,         \* 0..(MaxLeaf+1) in-RAM cursor mirrored from durable RPMB
    pendingStage,       \* BOOLEAN (inactive A/B SWM + Manifest written, Anchor not yet flipped)
    dpaStrikes,         \* 0..3 sticky DPA strike counter (3 = ValidatorLockedDpa)
    emittedLeaves,      \* SUBSET (0..MaxLeaf)
    leafEmitCount,      \* [0..MaxLeaf -> 0..2] total signatures ever emitted per leaf
    everRevoked,        \* Ghost flag: TRUE once F3Revoked reached
    signedWhileUnsealed,\* Ghost flag: TRUE if sign ever occurs outside P5Sealed
    rolledBackGen       \* Ghost flag: TRUE if active diskAnchorGen ever drops below highestCommittedGen

vars == <<
    bootState, diskAnchorGen, diskAnchorRevoked, highestCommittedGen, activeSide,
    diskSwmNext, stagedNext, ramSwmNext, pendingStage, dpaStrikes,
    emittedLeaves, leafEmitCount, everRevoked, signedWhileUnsealed, rolledBackGen
>>

BootStates == {"B0", "P1", "P2", "P3", "P4", "P5Sealed", "F3Revoked", "F3Fault"}
Leaves == 0..MaxLeaf
OtherSide(s) == IF s = "A" THEN "B" ELSE "A"

Init ==
    /\ bootState = "B0"
    /\ diskAnchorGen = 0
    /\ diskAnchorRevoked = FALSE
    /\ highestCommittedGen = 0
    /\ activeSide = "A"
    /\ diskSwmNext = 0
    /\ stagedNext = 0
    /\ ramSwmNext = 0
    /\ pendingStage = FALSE
    /\ dpaStrikes = 0
    /\ emittedLeaves = {}
    /\ leafEmitCount = [l \in Leaves |-> 0]
    /\ everRevoked = FALSE
    /\ signedWhileUnsealed = FALSE
    /\ rolledBackGen = FALSE

\* Stepwise BootSeal S1..S5 progression (B0 -> P1 -> P2 -> P3 -> P4 -> P5Sealed).
BootStep ==
    /\ bootState \in {"B0", "P1", "P2", "P3", "P4"}
    /\ IF bootState = "B0" THEN
           /\ bootState' = "P1"
           /\ UNCHANGED <<diskAnchorGen, highestCommittedGen>>
       ELSE IF bootState = "P1" THEN
           /\ bootState' = "P2"
           /\ UNCHANGED <<diskAnchorGen, highestCommittedGen>>
       ELSE IF bootState = "P2" THEN
           /\ bootState' = "P3"
           /\ UNCHANGED <<diskAnchorGen, highestCommittedGen>>
       ELSE IF bootState = "P3" THEN
           /\ bootState' = "P4"
           /\ UNCHANGED <<diskAnchorGen, highestCommittedGen>>
       ELSE
           /\ bootState' = "P5Sealed"
           /\ diskAnchorGen' = 1
           /\ highestCommittedGen' = 1
    /\ UNCHANGED <<
           diskAnchorRevoked, activeSide, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, dpaStrikes, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, rolledBackGen
       >>

\* Stage inactive A/B SWM_v5 + ManifestV5 before atomic AnchorV5 flip (v5_commit.rs).
StageCommit ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ dpaStrikes < 3
    /\ ramSwmNext <= MaxLeaf
    /\ diskAnchorGen < MaxGen
    /\ stagedNext' = ramSwmNext + 1
    /\ pendingStage' = TRUE
    /\ UNCHANGED <<
           bootState, diskAnchorGen, diskAnchorRevoked, highestCommittedGen,
           activeSide, diskSwmNext, ramSwmNext, dpaStrikes, emittedLeaves,
           leafEmitCount, everRevoked, signedWhileUnsealed, rolledBackGen
       >>

\* Atomic AnchorV5 commit (write-ahead leaf burn) strictly BEFORE WOTS+C signing (v5_sign.rs).
CommitAnchorAndSign ==
    /\ bootState = "P5Sealed"
    /\ pendingStage
    /\ dpaStrikes < 3
    /\ ramSwmNext <= MaxLeaf
    /\ diskAnchorGen < MaxGen
    /\ LET leaf == ramSwmNext
       IN  /\ diskAnchorGen' = diskAnchorGen + 1
           /\ highestCommittedGen' = diskAnchorGen + 1
           /\ activeSide' = OtherSide(activeSide)
           /\ diskSwmNext' = stagedNext
           /\ ramSwmNext' = stagedNext
           /\ pendingStage' = FALSE
           /\ emittedLeaves' = emittedLeaves \cup {leaf}
           /\ leafEmitCount' = [leafEmitCount EXCEPT ![leaf] = IF @ < 2 THEN @ + 1 ELSE 2]
    /\ UNCHANGED <<
           bootState, diskAnchorRevoked, stagedNext, dpaStrikes, everRevoked,
           signedWhileUnsealed, rolledBackGen
       >>

\* Atomic DPA strike commit on bad upper_path (increments AnchorV5 gen without burning leaf).
DpaStrikeCommit ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ dpaStrikes < 3
    /\ diskAnchorGen < MaxGen
    /\ dpaStrikes' = dpaStrikes + 1
    /\ diskAnchorGen' = diskAnchorGen + 1
    /\ highestCommittedGen' = diskAnchorGen + 1
    /\ activeSide' = OtherSide(activeSide)
    /\ UNCHANGED <<
           bootState, diskAnchorRevoked, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, rolledBackGen
       >>

\* M-of-N ResetDpaLockout clears sticky 3-strike lockout and commits new AnchorV5 gen.
ResetDpaCommit ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ dpaStrikes = 3
    /\ diskAnchorGen < MaxGen
    /\ dpaStrikes' = 0
    /\ diskAnchorGen' = diskAnchorGen + 1
    /\ highestCommittedGen' = diskAnchorGen + 1
    /\ activeSide' = OtherSide(activeSide)
    /\ UNCHANGED <<
           bootState, diskAnchorRevoked, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, rolledBackGen
       >>

\* Planted Fault 1: emit WOTS+C signature BEFORE AnchorV5 commits on RPMB.
\* A subsequent PowerLossCrash reloads diskSwmNext and re-signs the same leaf.
FaultySignBeforeAnchor ==
    /\ FaultMode = "SignBeforeAnchor"
    /\ bootState = "P5Sealed"
    /\ pendingStage
    /\ dpaStrikes < 3
    /\ ramSwmNext <= MaxLeaf
    /\ LET leaf == ramSwmNext
       IN  /\ emittedLeaves' = emittedLeaves \cup {leaf}
           /\ leafEmitCount' = [leafEmitCount EXCEPT ![leaf] = IF @ < 2 THEN @ + 1 ELSE 2]
           /\ pendingStage' = FALSE
           /\ stagedNext' = diskSwmNext
    /\ UNCHANGED <<
           bootState, diskAnchorGen, diskAnchorRevoked, highestCommittedGen,
           activeSide, diskSwmNext, ramSwmNext, dpaStrikes, everRevoked,
           signedWhileUnsealed, rolledBackGen
       >>

\* Arbitrary power loss & cold reboot: discard RAM + uncommitted inactive A/B writes,
\* then re-classify RPMB via V5CleanSlateStore::open / classify_disk.
PowerLossCrash ==
    /\ pendingStage' = FALSE
    /\ stagedNext' = diskSwmNext
    /\ ramSwmNext' = diskSwmNext
    /\ bootState' =
           IF diskAnchorRevoked THEN "F3Revoked"
           ELSE IF diskAnchorGen >= 1 THEN "P5Sealed"
           ELSE bootState
    /\ UNCHANGED <<
           diskAnchorGen, diskAnchorRevoked, highestCommittedGen, activeSide,
           diskSwmNext, dpaStrikes, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, rolledBackGen
       >>

\* Permanent handover freeze: write gen == 0 ANCHOR_FLAG_REVOKED AnchorV5 -> F3Revoked.
FreezeRevoke ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ diskAnchorGen' = 0
    /\ diskAnchorRevoked' = TRUE
    /\ bootState' = "F3Revoked"
    /\ everRevoked' = TRUE
    /\ UNCHANGED <<
           highestCommittedGen, activeSide, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, dpaStrikes, emittedLeaves, leafEmitCount,
           signedWhileUnsealed, rolledBackGen
       >>

\* Anchor write failure during freeze triggers fail-closed poison_f3 (v5_commit.rs).
FreezeWriteErrorPoison ==
    /\ bootState = "P5Sealed"
    /\ bootState' = "F3Fault"
    /\ pendingStage' = FALSE
    /\ stagedNext' = diskSwmNext
    /\ UNCHANGED <<
           diskAnchorGen, diskAnchorRevoked, highestCommittedGen, activeSide,
           diskSwmNext, ramSwmNext, dpaStrikes, emittedLeaves, leafEmitCount,
           everRevoked, signedWhileUnsealed, rolledBackGen
       >>

\* Stale-generation rollback probe rejected by open_with_active_anchor (no rollback).
StaleGenProbeRejected ==
    /\ bootState = "P5Sealed"
    /\ diskAnchorGen >= 2
    /\ UNCHANGED vars

Next ==
    \/ BootStep
    \/ StageCommit
    \/ CommitAnchorAndSign
    \/ DpaStrikeCommit
    \/ ResetDpaCommit
    \/ FaultySignBeforeAnchor
    \/ PowerLossCrash
    \/ FreezeRevoke
    \/ FreezeWriteErrorPoison
    \/ StaleGenProbeRejected

Spec == Init /\ [][Next]_vars

\* ======================= Safety Invariants =======================

TypeOK ==
    /\ bootState \in BootStates
    /\ diskAnchorGen \in 0..MaxGen
    /\ diskAnchorRevoked \in BOOLEAN
    /\ highestCommittedGen \in 0..MaxGen
    /\ activeSide \in {"A", "B"}
    /\ diskSwmNext \in 0..(MaxLeaf + 1)
    /\ stagedNext \in 0..(MaxLeaf + 1)
    /\ ramSwmNext \in 0..(MaxLeaf + 1)
    /\ pendingStage \in BOOLEAN
    /\ dpaStrikes \in 0..3
    /\ emittedLeaves \subseteq Leaves
    /\ leafEmitCount \in [Leaves -> 0..2]
    /\ everRevoked \in BOOLEAN
    /\ signedWhileUnsealed \in BOOLEAN
    /\ rolledBackGen \in BOOLEAN

NoLeafReuse ==
    \A l \in Leaves : leafEmitCount[l] <= 1

NoUnsealedOperationalSign ==
    /\ ~signedWhileUnsealed
    /\ (bootState \in {"B0", "P1", "P2", "P3", "P4"} => emittedLeaves = {})

RevokedIsPermanent ==
    everRevoked => (bootState = "F3Revoked" /\ diskAnchorRevoked /\ diskAnchorGen = 0)

NoRollbackToStaleGen ==
    /\ ~rolledBackGen
    /\ ((~diskAnchorRevoked /\ bootState = "P5Sealed") => diskAnchorGen = highestCommittedGen)

=============================================================================
