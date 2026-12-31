--------------------------- MODULE V5SingleBoard ---------------------------
(*
 * Formal safety model of a single tz-eth-signer V5 Clean-Slate Secure World
 * board (BootSeal S1..S5, single-anchor atomic A/B commits, cold-reboot crash
 * recovery via classify_disk, 2-phase whole-board freeze bundle persistence +
 * permanent F3(RevokedTombstone) idempotent re-export, retired admin XMSS
 * watermark monotonicity, and anti-rollback generation monotonicity).
 *
 * Mirrors:
 *   - crates/tz-v5/src/boot_classify.rs (classify_disk, B0/P1..P5/F3)
 *   - crates/tz-v5/src/boot_seal.rs (AnchorV5, ANCHOR_FLAG_REVOKED)
 *   - crates/tz-signer-core/src/v5_store.rs (V5CleanSlateStore::open)
 *   - crates/tz-signer-core/src/v5_commit.rs (commit_snapshot, poison_f3, commit_revocation_anchor)
 *   - crates/tz-signer-core/src/v5_handover_freeze.rs (2-phase freeze + CMD_GET_FROZEN_BUNDLE_V25)
 *   - crates/tz-signer-core/src/v5_admin_ops.rs (retired_admin_xmss_watermarks)
 *   - crates/tz-signer-core/src/v5_sign.rs (write-ahead burn before WOTS+C sign)
 *
 * MIT OR Apache-2.0
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    FaultMode,   \* "None" | "SignBeforeAnchor" | "ReexportBeforeRevoke"
    MaxLeaf,     \* Highest modeled leaf index (e.g., 3)
    MaxGen       \* Highest modeled AnchorV5 generation (e.g., 5)

VARIABLES
    bootState,             \* "B0"|"P1"|"P2"|"P3"|"P4"|"P5Sealed"|"F3Revoked"|"F3Fault"
    diskAnchorGen,         \* 0..MaxGen (0 = unsealed or revoked tombstone)
    diskAnchorRevoked,     \* BOOLEAN (TRUE iff permanent gen==0 ANCHOR_FLAG_REVOKED written)
    maxCommittedGen,       \* Monotonic tracker of highest active AnchorV5 gen ever committed
    activeSide,            \* "A" | "B" active Manifest/SWM ping-pong side pointed to by AnchorV5
    diskSwmNext,           \* 0..(MaxLeaf+1) durable next leaf cursor on RPMB
    stagedNext,            \* 0..(MaxLeaf+1) staged inactive A/B SWM cursor before Anchor flip
    ramSwmNext,            \* 0..(MaxLeaf+1) in-RAM cursor mirrored from durable RPMB
    pendingStage,          \* BOOLEAN (inactive A/B SWM + Manifest written, Anchor not yet flipped)
    dpaStrikes,            \* 0..3 sticky DPA strike counter (3 = ValidatorLockedDpa)
    emittedLeaves,         \* SUBSET (0..MaxLeaf)
    leafEmitCount,         \* [0..MaxLeaf -> 0..2] total signatures ever emitted per leaf
    everRevoked,           \* Ghost flag: TRUE once F3Revoked reached
    signedWhileUnsealed,   \* Ghost flag: TRUE if any signing action executes outside P5Sealed
    freezeBundleStaged,    \* BOOLEAN: Phase A V5_OBJ_FREEZE_BUNDLE written to RPMB
    freezeBundleActive,    \* BOOLEAN: durable freeze bundle bound to revoked AnchorV5
    reexported,            \* BOOLEAN: CMD_GET_FROZEN_BUNDLE_V25 returned signed bundle
    reexportedBeforeRevoke,\* Ghost flag: TRUE if re-export occurred without revoked anchor
    adminWatermark,        \* 0..2 persisted admin XMSS watermark across active/retired rotations
    maxAdminWatermark      \* 0..2 ghost monotonic ceiling of adminWatermark

vars == <<
    bootState, diskAnchorGen, diskAnchorRevoked, maxCommittedGen, activeSide,
    diskSwmNext, stagedNext, ramSwmNext, pendingStage, dpaStrikes,
    emittedLeaves, leafEmitCount, everRevoked, signedWhileUnsealed,
    freezeBundleStaged, freezeBundleActive, reexported, reexportedBeforeRevoke,
    adminWatermark, maxAdminWatermark
>>

BootStates == {"B0", "P1", "P2", "P3", "P4", "P5Sealed", "F3Revoked", "F3Fault"}
Leaves == 0..MaxLeaf
OtherSide(s) == IF s = "A" THEN "B" ELSE "A"

Init ==
    /\ bootState = "B0"
    /\ diskAnchorGen = 0
    /\ diskAnchorRevoked = FALSE
    /\ maxCommittedGen = 0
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
    /\ freezeBundleStaged = FALSE
    /\ freezeBundleActive = FALSE
    /\ reexported = FALSE
    /\ reexportedBeforeRevoke = FALSE
    /\ adminWatermark = 0
    /\ maxAdminWatermark = 0

\* Stepwise BootSeal S1..S5 progression (B0 -> P1 -> P2 -> P3 -> P4 -> P5Sealed).
BootStep ==
    /\ bootState \in {"B0", "P1", "P2", "P3", "P4"}
    /\ IF bootState = "B0" THEN
           /\ bootState' = "P1"
           /\ UNCHANGED <<diskAnchorGen, maxCommittedGen>>
       ELSE IF bootState = "P1" THEN
           /\ bootState' = "P2"
           /\ UNCHANGED <<diskAnchorGen, maxCommittedGen>>
       ELSE IF bootState = "P2" THEN
           /\ bootState' = "P3"
           /\ UNCHANGED <<diskAnchorGen, maxCommittedGen>>
       ELSE IF bootState = "P3" THEN
           /\ bootState' = "P4"
           /\ UNCHANGED <<diskAnchorGen, maxCommittedGen>>
       ELSE
           LET nextGen == 1
           IN  /\ bootState' = "P5Sealed"
               /\ diskAnchorGen' = nextGen
               /\ maxCommittedGen' = IF nextGen > maxCommittedGen THEN nextGen ELSE maxCommittedGen
    /\ UNCHANGED <<
           diskAnchorRevoked, activeSide, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, dpaStrikes, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, freezeBundleStaged, freezeBundleActive, reexported,
           reexportedBeforeRevoke, adminWatermark, maxAdminWatermark
       >>

\* Stage inactive A/B SWM_v5 + ManifestV5 before atomic AnchorV5 flip (v5_commit.rs).
StageCommit ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ ~freezeBundleStaged
    /\ dpaStrikes < 3
    /\ ramSwmNext <= MaxLeaf
    /\ diskAnchorGen < MaxGen
    /\ stagedNext' = ramSwmNext + 1
    /\ pendingStage' = TRUE
    /\ UNCHANGED <<
           bootState, diskAnchorGen, diskAnchorRevoked, maxCommittedGen,
           activeSide, diskSwmNext, ramSwmNext, dpaStrikes, emittedLeaves,
           leafEmitCount, everRevoked, signedWhileUnsealed, freezeBundleStaged,
           freezeBundleActive, reexported, reexportedBeforeRevoke,
           adminWatermark, maxAdminWatermark
       >>

\* Atomic AnchorV5 commit (write-ahead leaf burn) strictly BEFORE WOTS+C signing (v5_sign.rs).
CommitAnchorAndSign ==
    /\ bootState = "P5Sealed"
    /\ pendingStage
    /\ dpaStrikes < 3
    /\ ramSwmNext <= MaxLeaf
    /\ diskAnchorGen < MaxGen
    /\ LET leaf == ramSwmNext
           nextGen == diskAnchorGen + 1
       IN  /\ diskAnchorGen' = nextGen
           /\ maxCommittedGen' = IF nextGen > maxCommittedGen THEN nextGen ELSE maxCommittedGen
           /\ activeSide' = OtherSide(activeSide)
           /\ diskSwmNext' = stagedNext
           /\ ramSwmNext' = stagedNext
           /\ pendingStage' = FALSE
           /\ emittedLeaves' = emittedLeaves \cup {leaf}
           /\ leafEmitCount' = [leafEmitCount EXCEPT ![leaf] = IF @ < 2 THEN @ + 1 ELSE 2]
           /\ signedWhileUnsealed' = (signedWhileUnsealed \/ (bootState # "P5Sealed"))
    /\ UNCHANGED <<
           bootState, diskAnchorRevoked, stagedNext, dpaStrikes, everRevoked,
           freezeBundleStaged, freezeBundleActive, reexported, reexportedBeforeRevoke,
           adminWatermark, maxAdminWatermark
       >>

\* Admin rotation preserving retired XMSS high-water marks (v5_admin_ops.rs).
RotateAdminWatermark ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ ~freezeBundleStaged
    /\ diskAnchorGen < MaxGen
    /\ adminWatermark < 2
    /\ LET nextGen == diskAnchorGen + 1
           nextWm == adminWatermark + 1
       IN  /\ diskAnchorGen' = nextGen
           /\ maxCommittedGen' = IF nextGen > maxCommittedGen THEN nextGen ELSE maxCommittedGen
           /\ activeSide' = OtherSide(activeSide)
           /\ adminWatermark' = nextWm
           /\ maxAdminWatermark' = IF nextWm > maxAdminWatermark THEN nextWm ELSE maxAdminWatermark
    /\ UNCHANGED <<
           bootState, diskAnchorRevoked, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, dpaStrikes, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, freezeBundleStaged, freezeBundleActive, reexported,
           reexportedBeforeRevoke
       >>

\* Atomic DPA strike commit on bad upper_path (increments AnchorV5 gen without burning leaf).
DpaStrikeCommit ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ ~freezeBundleStaged
    /\ dpaStrikes < 3
    /\ diskAnchorGen < MaxGen
    /\ LET nextGen == diskAnchorGen + 1
       IN  /\ dpaStrikes' = dpaStrikes + 1
           /\ diskAnchorGen' = nextGen
           /\ maxCommittedGen' = IF nextGen > maxCommittedGen THEN nextGen ELSE maxCommittedGen
           /\ activeSide' = OtherSide(activeSide)
    /\ UNCHANGED <<
           bootState, diskAnchorRevoked, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, freezeBundleStaged, freezeBundleActive, reexported,
           reexportedBeforeRevoke, adminWatermark, maxAdminWatermark
       >>

\* M-of-N ResetDpaLockout clears sticky 3-strike lockout and commits new AnchorV5 gen.
ResetDpaCommit ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ ~freezeBundleStaged
    /\ dpaStrikes = 3
    /\ diskAnchorGen < MaxGen
    /\ LET nextGen == diskAnchorGen + 1
       IN  /\ dpaStrikes' = 0
           /\ diskAnchorGen' = nextGen
           /\ maxCommittedGen' = IF nextGen > maxCommittedGen THEN nextGen ELSE maxCommittedGen
           /\ activeSide' = OtherSide(activeSide)
    /\ UNCHANGED <<
           bootState, diskAnchorRevoked, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, freezeBundleStaged, freezeBundleActive, reexported,
           reexportedBeforeRevoke, adminWatermark, maxAdminWatermark
       >>

\* Planted Fault 1: emit WOTS+C signature BEFORE AnchorV5 commits on RPMB.
FaultySignBeforeAnchor ==
    /\ FaultMode = "SignBeforeAnchor"
    /\ bootState = "P5Sealed"
    /\ pendingStage
    /\ dpaStrikes < 3
    /\ ramSwmNext <= MaxLeaf
    /\ LET leaf == ramSwmNext
       IN  /\ emittedLeaves' = emittedLeaves \cup {leaf}
           /\ leafEmitCount' = [leafEmitCount EXCEPT ![leaf] = IF @ < 2 THEN @ + 1 ELSE 2]
           /\ signedWhileUnsealed' = (signedWhileUnsealed \/ (bootState # "P5Sealed"))
           /\ pendingStage' = FALSE
           /\ stagedNext' = diskSwmNext
    /\ UNCHANGED <<
           bootState, diskAnchorGen, diskAnchorRevoked, maxCommittedGen,
           activeSide, diskSwmNext, ramSwmNext, dpaStrikes, everRevoked,
           freezeBundleStaged, freezeBundleActive, reexported, reexportedBeforeRevoke,
           adminWatermark, maxAdminWatermark
       >>

\* Phase A of 2-phase whole-board freeze: write unsigned V5_OBJ_FREEZE_BUNDLE while still P5Sealed.
StageFreezeBundle ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ ~freezeBundleStaged
    /\ freezeBundleStaged' = TRUE
    /\ UNCHANGED <<
           bootState, diskAnchorGen, diskAnchorRevoked, maxCommittedGen,
           activeSide, diskSwmNext, stagedNext, ramSwmNext, pendingStage,
           dpaStrikes, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, freezeBundleActive, reexported, reexportedBeforeRevoke,
           adminWatermark, maxAdminWatermark
       >>

\* Phase B of whole-board freeze: write permanent gen == 0 ANCHOR_FLAG_REVOKED AnchorV5 -> F3Revoked.
FreezeRevoke ==
    /\ bootState = "P5Sealed"
    /\ ~pendingStage
    /\ freezeBundleStaged
    /\ diskAnchorGen' = 0
    /\ diskAnchorRevoked' = TRUE
    /\ bootState' = "F3Revoked"
    /\ everRevoked' = TRUE
    /\ freezeBundleActive' = TRUE
    /\ UNCHANGED <<
           maxCommittedGen, activeSide, diskSwmNext, stagedNext, ramSwmNext,
           pendingStage, dpaStrikes, emittedLeaves, leafEmitCount,
           signedWhileUnsealed, freezeBundleStaged, reexported, reexportedBeforeRevoke,
           adminWatermark, maxAdminWatermark
       >>

\* Strictly read-only F3 idempotent re-export (CMD_GET_FROZEN_BUNDLE_V25).
\* Planted Fault 6 ("ReexportBeforeRevoke") erroneously permits re-export after Phase A while
\* AnchorV5 is NOT yet revoked!
ReExportFrozenBundle ==
    \/ (/\ bootState = "F3Revoked"
        /\ diskAnchorRevoked
        /\ freezeBundleActive
        /\ reexported' = TRUE
        /\ UNCHANGED <<
               bootState, diskAnchorGen, diskAnchorRevoked, maxCommittedGen,
               activeSide, diskSwmNext, stagedNext, ramSwmNext, pendingStage,
               dpaStrikes, emittedLeaves, leafEmitCount, everRevoked,
               signedWhileUnsealed, freezeBundleStaged, freezeBundleActive,
               reexportedBeforeRevoke, adminWatermark, maxAdminWatermark
           >>)
    \/ (/\ FaultMode = "ReexportBeforeRevoke"
        /\ freezeBundleStaged
        /\ ~diskAnchorRevoked
        /\ reexported' = TRUE
        /\ reexportedBeforeRevoke' = TRUE
        /\ UNCHANGED <<
               bootState, diskAnchorGen, diskAnchorRevoked, maxCommittedGen,
               activeSide, diskSwmNext, stagedNext, ramSwmNext, pendingStage,
               dpaStrikes, emittedLeaves, leafEmitCount, everRevoked,
               signedWhileUnsealed, freezeBundleStaged, freezeBundleActive,
               adminWatermark, maxAdminWatermark
           >>)

\* Arbitrary power loss & cold reboot: discard RAM + uncommitted inactive A/B writes,
\* then re-classify RPMB via V5CleanSlateStore::open / classify_disk.
\* Orphaned Phase A freeze bundle is ignored if AnchorV5 is still active (P5Sealed).
PowerLossCrash ==
    /\ pendingStage' = FALSE
    /\ stagedNext' = diskSwmNext
    /\ ramSwmNext' = diskSwmNext
    /\ bootState' =
           IF diskAnchorRevoked THEN "F3Revoked"
           ELSE IF diskAnchorGen >= 1 THEN "P5Sealed"
           ELSE bootState
    /\ freezeBundleActive' = (diskAnchorRevoked /\ freezeBundleStaged)
    /\ UNCHANGED <<
           diskAnchorGen, diskAnchorRevoked, maxCommittedGen, activeSide,
           diskSwmNext, dpaStrikes, emittedLeaves, leafEmitCount, everRevoked,
           signedWhileUnsealed, freezeBundleStaged, reexported, reexportedBeforeRevoke,
           adminWatermark, maxAdminWatermark
       >>

\* Anchor write failure during freeze triggers fail-closed poison_f3 (v5_commit.rs).
FreezeWriteErrorPoison ==
    /\ bootState = "P5Sealed"
    /\ bootState' = "F3Fault"
    /\ pendingStage' = FALSE
    /\ stagedNext' = diskSwmNext
    /\ UNCHANGED <<
           diskAnchorGen, diskAnchorRevoked, maxCommittedGen, activeSide,
           diskSwmNext, ramSwmNext, dpaStrikes, emittedLeaves, leafEmitCount,
           everRevoked, signedWhileUnsealed, freezeBundleStaged, freezeBundleActive,
           reexported, reexportedBeforeRevoke, adminWatermark, maxAdminWatermark
       >>

Next ==
    \/ BootStep
    \/ StageCommit
    \/ CommitAnchorAndSign
    \/ RotateAdminWatermark
    \/ DpaStrikeCommit
    \/ ResetDpaCommit
    \/ FaultySignBeforeAnchor
    \/ StageFreezeBundle
    \/ FreezeRevoke
    \/ ReExportFrozenBundle
    \/ PowerLossCrash
    \/ FreezeWriteErrorPoison

Spec == Init /\ [][Next]_vars

\* ======================= Safety Invariants =======================

TypeOK ==
    /\ bootState \in BootStates
    /\ diskAnchorGen \in 0..MaxGen
    /\ diskAnchorRevoked \in BOOLEAN
    /\ maxCommittedGen \in 0..MaxGen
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
    /\ freezeBundleStaged \in BOOLEAN
    /\ freezeBundleActive \in BOOLEAN
    /\ reexported \in BOOLEAN
    /\ reexportedBeforeRevoke \in BOOLEAN
    /\ adminWatermark \in 0..2
    /\ maxAdminWatermark \in 0..2

NoLeafReuse ==
    \A l \in Leaves : leafEmitCount[l] <= 1

NoUnsealedOperationalSign ==
    /\ ~signedWhileUnsealed
    /\ (bootState \in {"B0", "P1", "P2", "P3", "P4"} => emittedLeaves = {})

RevokedIsPermanent ==
    everRevoked => (bootState = "F3Revoked" /\ diskAnchorRevoked /\ diskAnchorGen = 0)

NoRollbackToStaleGen ==
    (bootState = "P5Sealed") => (diskAnchorGen >= maxCommittedGen)

FreezeBundleRequiresRevokedAnchor ==
    freezeBundleActive => (diskAnchorRevoked /\ diskAnchorGen = 0 /\ bootState = "F3Revoked")

NoReexportBeforeRevoke ==
    /\ ~reexportedBeforeRevoke
    /\ (reexported => (diskAnchorRevoked /\ freezeBundleActive /\ bootState = "F3Revoked"))

AdminWatermarkMonotonic ==
    adminWatermark >= maxAdminWatermark

=============================================================================
