----------------------------- MODULE FencedHA -----------------------------
(*
 * Formal safety model of Two-Axis Orthogonal Fenced High-Availability (HA)
 * for stateful leanXMSS validators (Primary Board A + Standby Board B).
 *
 * Scope: Models the Arbitrary-Leaf (EIP-8558) disjoint leaf partition design
 *        (L_A = even leaves, L_B = odd leaves). Does NOT formally prove
 *        Fixed-Leaf (EIP-8530) non-proposal duties (PTC / Proposer Preferences
 *        / Payload Envelopes) or dead-board no-tombstone recovery.
 *
 * Axis 1: Disjoint leaf partitions (L_A = even leaves, L_B = odd leaves).
 * Axis 2: Epoch-Lease + Source-Floor Fencing ((A1)(A2)(B1)(B2)(B3)) updated
 *         via Standby-First 2-Phase Lease Handshake with variable positive
 *         step (1..MaxStep) and monotonic sequence numbers, explicit chain
 *         currentEpoch / justifiedEpoch (with non-finality stagnation),
 *         attestation signing roots (AttRoots), split asynchronous
 *         PrimaryFreezeTombstone -> StandbyApplyTombstone, both-board
 *         CrashOrReboot clearing volatile RAM while preserving RPMB state,
 *         and receiptPool drop / idempotent redelivery (blocked once B3 fires).
 *
 * MIT OR Apache-2.0
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    InitLeaseMaxA, \* Initial primary upper epoch bound (e.g., 2)
    MaxEpoch,      \* Highest modeled epoch (e.g., 4)
    SPE,           \* Slots per epoch (e.g., 2)
    MaxSeq,        \* Highest modeled lease renewal sequence number (e.g., 1)
    MaxStep,       \* Maximum positive lease renewal step (e.g., 2)
    FaultMode      \* "None" | "NoSourceFloor" | "RenewPrimaryBeforeStandbyAdvance"
                   \* | "OverlappingLeafPartitions" | "ReplayStaleLeaseReceipt"
                   \* | "SlotBoundaryOffByOne"

VARIABLES
    \* Chain clock & FFG justification state (justifiedEpoch may lag currentEpoch)
    currentEpoch,
    justifiedEpoch,

    \* Axis 1: Monotonic per-board leaf cursors & global per-leaf use counters
    nextLeafA,
    nextLeafB,
    leafUseCount,

    \* Axis 2: Durable RPMB epoch lease & source/target/slot fencing state
    leaseMaxA,          \* Primary A durable inclusive upper epoch lease bound
    floorB,             \* Standby B durable epoch lease floor (leaseMaxA < floorB while ~aRevoked)
    sourceFloorB,       \* Standby B durable FFG source epoch floor (normally = floorB; lowered on tombstone)
    targetFloorB,       \* Standby B durable FFG target epoch floor (normally = floorB; lowered on tombstone)
    blockSlotFloorB,    \* Standby B durable block proposal slot floor (normally = floorB * SPE)

    \* Standby-First 2-Phase Lease Handshake state (durable RPMB + volatile RAM + network pool)
    aSeq,               \* Primary A durable committed lease sequence number
    bSeq,               \* Standby B durable committed lease sequence number
    bSeqAtActivation,   \* Standby B lease sequence frozen when bActive becomes TRUE
    aPendingReq,        \* Primary A volatile RAM inflight request (NoReq or [seq, targetMax])
    bVolatileCache,     \* Standby B volatile RAM last emitted receipt (NoReceipt or [seq, newFloor])
    reqs,               \* Network pool of signed LeaseRenewRequest messages
    receiptPool,        \* Network pool of signed D_receipt messages (subject to drop/reorder/redelivery)
    staleReceiptAccepted,
    resendAfterActive,  \* Ghost event witness: TRUE iff StandbyResendCachedReceipt ever fired while bActive

    \* Board lifecycle, asynchronous tombstone artifact & local EIP-3076 watermarks
    aRevoked,           \* TRUE iff Primary A durably wrote permanent F3 revocation tombstone
    aTombstone,         \* Asynchronous tombstone message emitted by A
    bActive,            \* TRUE iff Standby B activated one-way failover mutex (Rule B3)
    tombstoneUnlocked,  \* TRUE iff Standby B verified & applied aTombstone
    aCrashed,           \* TRUE iff Primary A is currently crashed/powered off
    bCrashed,           \* TRUE iff Standby B is currently crashed/powered off
    maxBlkA,            \* Highest block slot signed by A (-1 = none)
    maxSrcA,            \* Highest FFG source epoch signed by A (-1 = none)
    maxTgtA,            \* Highest FFG target epoch signed by A (-1 = none)
    maxBlkB,            \* Highest block slot signed by B (-1 = none)
    maxSrcB,            \* Highest FFG source epoch signed by B (-1 = none)
    maxTgtB,            \* Highest FFG target epoch signed by B (-1 = none)

    \* Global emitted consensus artifacts (for slashing invariants)
    slotPropCount,      \* [Slots -> 0..2]
    signedAtts,         \* SUBSET ({"A", "B"} \X Epochs \X TargetEpochs \X AttRoots)

    \* Compact non-finality stage (0=none, 1=refused attest, 2=proposed block during non-finality)
    \* plus minimal multi-step path witnesses
    nfStage,
    reachedTombstoneFreezeCrashApply,
    reachedCrashAndResend

vars == <<
    currentEpoch, justifiedEpoch,
    nextLeafA, nextLeafB, leafUseCount,
    leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
    aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
    reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
    aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
    maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
    slotPropCount, signedAtts,
    nfStage, reachedTombstoneFreezeCrashApply, reachedCrashAndResend
>>

MaxDutiesPerBoard == 1
MaxLeafIdx == 2 * MaxDutiesPerBoard - 1 \* 0..1 (A: 0; B: 1)
Leaves == 0..MaxLeafIdx
Epochs == 0..MaxEpoch
TargetEpochs == 1..MaxEpoch
MaxSlot == (MaxEpoch + 1) * SPE - 1
Slots == 0..MaxSlot
Steps == 1..MaxStep
AttRoots == {"R1", "R2"}

NoReq == [seq |-> 0, targetMax |-> 0]
NoReceipt == [seq |-> 0, newFloor |-> 0]
NoTombstone == [present |-> FALSE, maxBlk |-> -1, maxSrc |-> -1, maxTgt |-> -1]

CurrentEpochSlots == (currentEpoch * SPE)..((currentEpoch + 1) * SPE - 1)

DutiesSignedA == nextLeafA \div 2
DutiesSignedB == IF FaultMode = "OverlappingLeafPartitions"
                 THEN nextLeafB \div 2
                 ELSE (nextLeafB - 1) \div 2

Init ==
    /\ currentEpoch = 1
    /\ justifiedEpoch = 0
    /\ nextLeafA = 0
    /\ nextLeafB = IF FaultMode = "OverlappingLeafPartitions" THEN 0 ELSE 1
    /\ leafUseCount = [l \in Leaves |-> 0]
    /\ leaseMaxA = InitLeaseMaxA
    /\ floorB = InitLeaseMaxA + 1
    /\ sourceFloorB = InitLeaseMaxA + 1
    /\ targetFloorB = InitLeaseMaxA + 1
    /\ blockSlotFloorB = (InitLeaseMaxA + 1) * SPE
    /\ aSeq = 0
    /\ bSeq = 0
    /\ bSeqAtActivation = -1
    /\ aPendingReq = NoReq
    /\ bVolatileCache = NoReceipt
    /\ reqs = {}
    /\ receiptPool = {}
    /\ staleReceiptAccepted = FALSE
    /\ resendAfterActive = FALSE
    /\ aRevoked = FALSE
    /\ aTombstone = NoTombstone
    /\ bActive = FALSE
    /\ tombstoneUnlocked = FALSE
    /\ aCrashed = FALSE
    /\ bCrashed = FALSE
    /\ maxBlkA = -1
    /\ maxSrcA = -1
    /\ maxTgtA = -1
    /\ maxBlkB = -1
    /\ maxSrcB = -1
    /\ maxTgtB = -1
    /\ slotPropCount = [sl \in Slots |-> 0]
    /\ signedAtts = {}
    /\ nfStage = 0
    /\ reachedTombstoneFreezeCrashApply = FALSE
    /\ reachedCrashAndResend = FALSE

\* ---------------------------------------------------------------------------
\* Action 1: Chain wall-clock epoch advances (justifiedEpoch may stagnate -> non-finality)
\* ---------------------------------------------------------------------------
ChainAdvanceEpoch ==
    /\ currentEpoch < MaxEpoch
    /\ currentEpoch' = currentEpoch + 1
    /\ UNCHANGED <<
           justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 2: Chain FFG justification advances (justifiedEpoch < currentEpoch)
\* ---------------------------------------------------------------------------
ChainAdvanceJustified ==
    /\ justifiedEpoch < currentEpoch
    /\ justifiedEpoch' = justifiedEpoch + 1
    /\ UNCHANGED <<
           currentEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 3: Primary A proposes a block in currentEpoch within its lease (Rule A2)
\* ---------------------------------------------------------------------------
PrimaryPropose ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ DutiesSignedA < MaxDutiesPerBoard
    /\ \E sl \in CurrentEpochSlots :
        /\ sl <= (leaseMaxA + 1) * SPE - 1
        /\ sl > maxBlkA
        /\ LET l == nextLeafA
           IN  /\ l \in Leaves
               /\ nextLeafA' = l + 2
               /\ leafUseCount' = [leafUseCount EXCEPT ![l] = IF @ < 2 THEN @ + 1 ELSE 2]
               /\ maxBlkA' = sl
               /\ slotPropCount' = [slotPropCount EXCEPT ![sl] = IF @ < 2 THEN @ + 1 ELSE 2]
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafB, leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 4: Primary A signs an FFG attestation for t = currentEpoch (Rule A1)
\* Explicitly checks s <= justifiedEpoch, s < t, and records signing root r \in AttRoots.
\* ---------------------------------------------------------------------------
PrimaryAttest ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ DutiesSignedA < MaxDutiesPerBoard
    /\ currentEpoch \in TargetEpochs
    /\ currentEpoch <= leaseMaxA
    /\ currentEpoch > maxTgtA
    /\ \E s \in Epochs, r \in AttRoots :
        /\ s <= justifiedEpoch
        /\ s < currentEpoch
        /\ s >= maxSrcA
        /\ LET l == nextLeafA
           IN  /\ l \in Leaves
               /\ nextLeafA' = l + 2
               /\ leafUseCount' = [leafUseCount EXCEPT ![l] = IF @ < 2 THEN @ + 1 ELSE 2]
               /\ maxSrcA' = s
               /\ maxTgtA' = currentEpoch
               /\ signedAtts' = signedAtts \cup {<<"A", s, currentEpoch, r>>}
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafB, leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxBlkB, maxSrcB, maxTgtB, slotPropCount,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 5: Primary A signs & emits a LeaseRenewRequest (anti-DoS Phase 0)
\* Supports variable positive step (1..MaxStep, bounded by MaxEpoch).
\* Planted Fault 2: prematurely advances leaseMaxA BEFORE Standby B advances.
\* ---------------------------------------------------------------------------
PrimaryRequestLeaseRenewal ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ aSeq < MaxSeq
    /\ aPendingReq = NoReq
    /\ ~(\E r \in reqs : r.seq = aSeq + 1)
    /\ \E step \in Steps :
        /\ leaseMaxA + step <= MaxEpoch
        /\ LET req == [seq |-> aSeq + 1, targetMax |-> leaseMaxA + step]
           IN  /\ aPendingReq' = req
               /\ reqs' = reqs \cup {req}
               /\ IF FaultMode = "RenewPrimaryBeforeStandbyAdvance" THEN
                      leaseMaxA' = leaseMaxA + step
                  ELSE
                      UNCHANGED leaseMaxA
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, bVolatileCache, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 6: Standby B durably advances floorB BEFORE emitting D_receipt (Phase 1)
\* Strictly enforces ~bActive (Rule B3) and bounded positive step (1..MaxStep).
\* ---------------------------------------------------------------------------
StandbyAdvanceLease ==
    /\ ~bCrashed
    /\ ~bActive
    /\ \E req \in reqs :
        /\ req.seq = bSeq + 1
        /\ req.targetMax + 1 > floorB
        /\ req.targetMax + 1 <= floorB + MaxStep
        /\ LET newFloor == req.targetMax + 1
               rcpt == [seq |-> req.seq, newFloor |-> newFloor]
           IN  /\ floorB' = newFloor
               /\ sourceFloorB' = newFloor
               /\ targetFloorB' = newFloor
               /\ blockSlotFloorB' = newFloor * SPE
               /\ bSeq' = req.seq
               /\ bVolatileCache' = rcpt
               /\ receiptPool' = receiptPool \cup {rcpt}
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, aSeq, bSeqAtActivation, aPendingReq, reqs, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 7: Standby B idempotently re-emits receipt from durable RPMB after
\* network drop or B reboot. Rule (B3) PERMANENTLY overrides redelivery (~bActive)!
\* ---------------------------------------------------------------------------
StandbyResendCachedReceipt ==
    /\ ~bCrashed
    /\ ~bActive
    /\ bSeq > 0
    /\ \E req \in reqs :
        /\ req.seq = bSeq
        /\ req.targetMax + 1 = floorB
        /\ LET rcpt == [seq |-> bSeq, newFloor |-> floorB]
           IN  /\ rcpt \notin receiptPool
               /\ bVolatileCache' = rcpt
               /\ receiptPool' = receiptPool \cup {rcpt}
               /\ resendAfterActive' = (resendAfterActive \/ bActive)
               /\ reachedCrashAndResend' = (reachedCrashAndResend \/ bVolatileCache = NoReceipt)
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, reqs, staleReceiptAccepted,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply
       >>

\* ---------------------------------------------------------------------------
\* Action 8: Untrusted network drops an in-flight D_receipt from receiptPool
\* ---------------------------------------------------------------------------
NetworkDropReceipt ==
    /\ \E rcpt \in receiptPool :
        /\ receiptPool' = receiptPool \ {rcpt}
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 9: Primary A verifies fresh D_receipt and commits leaseMaxA (Phase 2)
\* ---------------------------------------------------------------------------
PrimaryCommitLeaseRenewal ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ \E rcpt \in receiptPool :
        /\ rcpt.seq = aSeq + 1
        /\ rcpt.newFloor - 1 > leaseMaxA
        /\ leaseMaxA' = rcpt.newFloor - 1
        /\ aSeq' = rcpt.seq
        /\ aPendingReq' = NoReq
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           bSeq, bSeqAtActivation, bVolatileCache, reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 10: Standby B activates one-way failover mutex (Rule B3)
\* Permitted at any epoch (models worst-case premature split-brain activation).
\* ---------------------------------------------------------------------------
StandbyActivateByTimeout ==
    /\ ~bCrashed
    /\ ~bActive
    /\ bActive' = TRUE
    /\ bSeqAtActivation' = bSeq
    /\ bVolatileCache' = NoReceipt
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, aPendingReq, reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 11: Standby B proposes a block in currentEpoch above blockSlotFloorB (Rule B2)
\* Planted Fault 5: off-by-one slot boundary allows floorB * SPE - 1.
\* ---------------------------------------------------------------------------
StandbyPropose ==
    /\ ~bCrashed
    /\ bActive
    /\ DutiesSignedB < MaxDutiesPerBoard
    /\ \E sl \in CurrentEpochSlots :
        /\ sl > maxBlkB
        /\ IF FaultMode = "SlotBoundaryOffByOne" /\ ~tombstoneUnlocked /\ blockSlotFloorB > 0 THEN
               sl >= blockSlotFloorB - 1
           ELSE
               sl >= blockSlotFloorB
        /\ LET l == nextLeafB
           IN  /\ l \in Leaves
               /\ nextLeafB' = l + 2
               /\ leafUseCount' = [leafUseCount EXCEPT ![l] = IF @ < 2 THEN @ + 1 ELSE 2]
               /\ maxBlkB' = sl
               /\ slotPropCount' = [slotPropCount EXCEPT ![sl] = IF @ < 2 THEN @ + 1 ELSE 2]
               /\ nfStage' = IF nfStage = 1 THEN 2 ELSE nfStage
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxSrcB, maxTgtB, signedAtts,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 12: Standby B signs an FFG attestation for t = currentEpoch (Rule B1)
\* Explicitly checks s <= justifiedEpoch, s < t, and records signing root r \in AttRoots.
\* Planted Fault 1: omits sourceFloorB check, enabling surround vote against A.
\* ---------------------------------------------------------------------------
StandbyAttest ==
    /\ ~bCrashed
    /\ bActive
    /\ DutiesSignedB < MaxDutiesPerBoard
    /\ currentEpoch \in TargetEpochs
    /\ currentEpoch >= targetFloorB
    /\ currentEpoch > maxTgtB
    /\ \E s \in Epochs, r \in AttRoots :
        /\ s <= justifiedEpoch
        /\ s < currentEpoch
        /\ (FaultMode = "NoSourceFloor" \/ s >= sourceFloorB)
        /\ s >= maxSrcB
        /\ LET l == nextLeafB
           IN  /\ l \in Leaves
               /\ nextLeafB' = l + 2
               /\ leafUseCount' = [leafUseCount EXCEPT ![l] = IF @ < 2 THEN @ + 1 ELSE 2]
               /\ maxSrcB' = s
               /\ maxTgtB' = currentEpoch
               /\ signedAtts' = signedAtts \cup {<<"B", s, currentEpoch, r>>}
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, slotPropCount,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 13: Non-finality fail-safe refusal on Standby B
\* Explicitly witnesses a real candidate vote (s, currentEpoch) with
\* s <= justifiedEpoch < sourceFloorB and currentEpoch >= targetFloorB, refusing with 0 leaf burn.
\* ---------------------------------------------------------------------------
StandbyRefuseNonFinalityAttest ==
    /\ ~bCrashed
    /\ bActive
    /\ ~tombstoneUnlocked
    /\ nfStage = 0
    /\ currentEpoch \in TargetEpochs
    /\ currentEpoch >= targetFloorB
    /\ justifiedEpoch < sourceFloorB
    /\ \E s \in Epochs :
        /\ s <= justifiedEpoch
        /\ s < sourceFloorB
        /\ s < currentEpoch
    /\ nfStage' = 1
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 14 (Split Phase 1): Primary A atomically writes permanent F3 tombstone
\* to RPMB and emits asynchronous aTombstone artifact (B has NOT received it yet!).
\* ---------------------------------------------------------------------------
PrimaryFreezeTombstone ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ aRevoked' = TRUE
    /\ aPendingReq' = NoReq
    /\ aTombstone' = [present |-> TRUE, maxBlk |-> maxBlkA, maxSrc |-> maxSrcA, maxTgt |-> maxTgtA]
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 15 (Split Phase 2): Standby B asynchronously receives & verifies
\* aTombstone, lowering FFG floors and setting decoupled blockSlotFloorB = maxBlk + 1.
\* ---------------------------------------------------------------------------
StandbyApplyTombstone ==
    /\ ~bCrashed
    /\ ~tombstoneUnlocked
    /\ aTombstone.present
    /\ bActive' = TRUE
    /\ tombstoneUnlocked' = TRUE
    /\ bSeqAtActivation' = IF bActive THEN bSeqAtActivation ELSE bSeq
    /\ bVolatileCache' = NoReceipt
    /\ sourceFloorB' = IF aTombstone.maxSrc >= 0 THEN aTombstone.maxSrc ELSE 0
    /\ targetFloorB' = IF aTombstone.maxTgt >= 0 THEN aTombstone.maxTgt + 1 ELSE 1
    /\ blockSlotFloorB' = IF aTombstone.maxBlk >= 0 THEN aTombstone.maxBlk + 1 ELSE 0
    /\ reachedTombstoneFreezeCrashApply' = (reachedTombstoneFreezeCrashApply \/ aCrashed)
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, aSeq, bSeq, aPendingReq,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 16: Primary A crash/reboot (clears volatile aPendingReq; keeps RPMB)
\* ---------------------------------------------------------------------------
CrashOrRebootA ==
    /\ aCrashed' = ~aCrashed
    /\ aPendingReq' = NoReq
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, bVolatileCache,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 17: Standby B crash/reboot (clears volatile bVolatileCache; keeps RPMB)
\* ---------------------------------------------------------------------------
CrashOrRebootB ==
    /\ bCrashed' = ~bCrashed
    /\ bVolatileCache' = NoReceipt
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq,
           reqs, receiptPool, staleReceiptAccepted, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

\* ---------------------------------------------------------------------------
\* Action 18 (Planted Fault 4 only): Primary A erroneously accepts a replayed
\* stale D_receipt (rcpt.seq <= aSeq) instead of enforcing strict seq = aSeq + 1.
\* ---------------------------------------------------------------------------
ReplayStaleLeaseReceipt ==
    /\ FaultMode = "ReplayStaleLeaseReceipt"
    /\ ~aRevoked
    /\ ~aCrashed
    /\ \E rcpt \in receiptPool :
        /\ rcpt.seq <= aSeq
        /\ staleReceiptAccepted' = TRUE
    /\ UNCHANGED <<
           currentEpoch, justifiedEpoch,
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, aPendingReq, bVolatileCache,
           reqs, receiptPool, resendAfterActive,
           aRevoked, aTombstone, bActive, tombstoneUnlocked, aCrashed, bCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, signedAtts,
           nfStage,
           reachedTombstoneFreezeCrashApply, reachedCrashAndResend
       >>

Next ==
    \/ ChainAdvanceEpoch
    \/ ChainAdvanceJustified
    \/ PrimaryPropose
    \/ PrimaryAttest
    \/ PrimaryRequestLeaseRenewal
    \/ StandbyAdvanceLease
    \/ StandbyResendCachedReceipt
    \/ NetworkDropReceipt
    \/ PrimaryCommitLeaseRenewal
    \/ StandbyActivateByTimeout
    \/ StandbyPropose
    \/ StandbyAttest
    \/ StandbyRefuseNonFinalityAttest
    \/ PrimaryFreezeTombstone
    \/ StandbyApplyTombstone
    \/ CrashOrRebootA
    \/ CrashOrRebootB
    \/ ReplayStaleLeaseReceipt

Spec == Init /\ [][Next]_vars

\* ======================= Safety Invariants (8) =======================

ReqSet == [seq : 1..MaxSeq, targetMax : (InitLeaseMaxA + 1)..MaxEpoch]
ReceiptSet == [seq : 1..MaxSeq, newFloor : (InitLeaseMaxA + 2)..(MaxEpoch + 1)]
TombstoneSet == [present : BOOLEAN, maxBlk : -1..MaxSlot, maxSrc : -1..MaxEpoch, maxTgt : -1..MaxEpoch]

TypeOK ==
    /\ currentEpoch \in 1..MaxEpoch
    /\ justifiedEpoch \in 0..MaxEpoch
    /\ justifiedEpoch <= currentEpoch
    /\ nextLeafA \in 0..(MaxLeafIdx + 2)
    /\ nextLeafB \in 0..(MaxLeafIdx + 2)
    /\ leafUseCount \in [Leaves -> 0..2]
    /\ leaseMaxA \in InitLeaseMaxA..(MaxEpoch + 1)
    /\ floorB \in (InitLeaseMaxA + 1)..(MaxEpoch + 1)
    /\ sourceFloorB \in 0..(MaxEpoch + 1)
    /\ targetFloorB \in 1..(MaxEpoch + 1)
    /\ blockSlotFloorB \in 0..((MaxEpoch + 1) * SPE)
    /\ aSeq \in 0..MaxSeq
    /\ bSeq \in 0..MaxSeq
    /\ bSeqAtActivation \in -1..MaxSeq
    /\ aPendingReq \in (ReqSet \cup {NoReq})
    /\ bVolatileCache \in (ReceiptSet \cup {NoReceipt})
    /\ reqs \subseteq ReqSet
    /\ receiptPool \subseteq ReceiptSet
    /\ staleReceiptAccepted \in BOOLEAN
    /\ resendAfterActive \in BOOLEAN
    /\ aRevoked \in BOOLEAN
    /\ aTombstone \in TombstoneSet
    /\ bActive \in BOOLEAN
    /\ tombstoneUnlocked \in BOOLEAN
    /\ aCrashed \in BOOLEAN
    /\ bCrashed \in BOOLEAN
    /\ maxBlkA \in -1..MaxSlot
    /\ maxSrcA \in -1..MaxEpoch
    /\ maxTgtA \in -1..MaxEpoch
    /\ maxBlkB \in -1..MaxSlot
    /\ maxSrcB \in -1..MaxEpoch
    /\ maxTgtB \in -1..MaxEpoch
    /\ slotPropCount \in [Slots -> 0..2]
    /\ signedAtts \subseteq ({"A", "B"} \X Epochs \X TargetEpochs \X AttRoots)
    /\ nfStage \in 0..2
    /\ reachedTombstoneFreezeCrashApply \in BOOLEAN
    /\ reachedCrashAndResend \in BOOLEAN

NoLeafReuse ==
    \A l \in Leaves : leafUseCount[l] <= 1

NoDoubleProposal ==
    \A sl \in Slots : slotPropCount[sl] <= 1

NoDoubleVote ==
    \A v1, v2 \in signedAtts :
        (v1[3] = v2[3]) => (v1[1] = v2[1] /\ v1[2] = v2[2] /\ v1[4] = v2[4])

NoSurroundVote ==
    \A v1, v2 \in signedAtts : ~(v1[2] < v2[2] /\ v2[3] < v1[3])

DisjointActiveEpochLeases ==
    (~aRevoked) => (leaseMaxA < floorB)

MonotonicLeaseHandshake ==
    /\ ~staleReceiptAccepted
    /\ aSeq <= bSeq
    /\ bActive => (bSeq = bSeqAtActivation)

NoResendAfterActivation ==
    ~resendAfterActive

\* ======================= Reachability Probes (Negated) =======================

NeverReachedLeaseRenewal == ~(aSeq > 0)
NeverReachedFailoverAttest == ~(~tombstoneUnlocked /\ \E v \in signedAtts : v[1] = "B")
NeverReachedNonFinalityRefusal == (nfStage = 0)
NeverReachedNonFinalityBlock == (nfStage < 2)
NeverReachedTombstoneFreezeCrashApply == ~reachedTombstoneFreezeCrashApply
NeverReachedCrashAndResend == ~reachedCrashAndResend

=============================================================================
