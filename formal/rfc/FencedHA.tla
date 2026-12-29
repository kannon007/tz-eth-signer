----------------------------- MODULE FencedHA -----------------------------
(*
 * Formal safety model of Two-Axis Orthogonal Fenced High-Availability (HA)
 * for stateful leanXMSS validators (Primary Board A + Standby Board B).
 *
 * Axis 1: Disjoint leaf partitions (L_A = even leaves, L_B = odd leaves).
 * Axis 2: Epoch-Lease + Source-Floor Fencing ((A1)(A2)(B1)(B2)(B3)) updated
 *         via Standby-First 2-Phase Lease Handshake with monotonic sequence
 *         numbers, plus Tombstone Fast-Unlock (decoupled block slot floor),
 *         non-finality fail-safe refusal (while preserving block liveness),
 *         and durable-RPMB crash/reboot resilience.
 *
 * MIT OR Apache-2.0
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    InitLeaseMaxA, \* Initial primary upper epoch bound (e.g., 2)
    MaxEpoch,      \* Highest modeled epoch (e.g., 4)
    SPE,           \* Slots per epoch (e.g., 2)
    MaxSeq,        \* Highest modeled lease renewal sequence number (e.g., 2)
    FaultMode      \* "None" | "NoSourceFloor" | "RenewPrimaryBeforeStandbyAdvance"
                   \* | "OverlappingLeafPartitions" | "ReplayStaleLeaseReceipt"
                   \* | "SlotBoundaryOffByOne"

VARIABLES
    \* Axis 1: Monotonic per-board leaf cursors & global per-leaf use counters
    nextLeafA,
    nextLeafB,
    leafUseCount,

    \* Axis 2: Epoch lease & source/target/slot fencing state
    leaseMaxA,          \* Primary A durable inclusive upper epoch lease bound
    floorB,             \* Standby B durable epoch lease floor (leaseMaxA < floorB while ~aRevoked)
    sourceFloorB,       \* Standby B durable FFG source epoch floor (normally = floorB; lowered on tombstone)
    targetFloorB,       \* Standby B durable FFG target epoch floor (normally = floorB; lowered on tombstone)
    blockSlotFloorB,    \* Standby B durable block proposal slot floor (normally = floorB * SPE)

    \* Standby-First 2-Phase Lease Handshake state
    aSeq,               \* Primary A durable committed lease sequence number
    bSeq,               \* Standby B durable committed lease sequence number
    bSeqAtActivation,   \* Standby B lease sequence frozen when bActive becomes TRUE
    reqs,               \* Pending LeaseRenewRequest messages: {[seq |-> s, targetMax |-> m]}
    receipts,           \* Signed D_receipt messages from B: {[seq |-> s, newFloor |-> f]}
    staleReceiptAccepted,

    \* Board lifecycle & local EIP-3076 watermarks
    aRevoked,           \* TRUE iff Primary A wrote permanent F3 revocation tombstone
    bActive,            \* TRUE iff Standby B activated one-way failover mutex (Rule B3)
    tombstoneUnlocked,  \* TRUE iff Standby B unlocked via Primary A's revocation tombstone
    aCrashed,           \* TRUE iff Primary A is currently crashed/powered off
    maxBlkA,            \* Highest block slot signed by A (-1 = none)
    maxSrcA,            \* Highest FFG source epoch signed by A (-1 = none)
    maxTgtA,            \* Highest FFG target epoch signed by A (-1 = none)
    maxBlkB,            \* Highest block slot signed by B (-1 = none)
    maxSrcB,            \* Highest FFG source epoch signed by B (-1 = none)
    maxTgtB,            \* Highest FFG target epoch signed by B (-1 = none)

    \* Global emitted consensus artifacts (for slashing invariants)
    slotPropCount,      \* [Slots -> 0..2]
    votes,              \* SUBSET ({"A", "B"} \X Epochs \X TargetEpochs)

    \* Non-vacuity reachability ghost flags
    reachedLeaseRenewal,
    reachedFailoverAttest,
    reachedNonFinalityRefusal,
    reachedNonFinalityBlock,
    reachedTombstoneRecover,
    reachedCrash

vars == <<
    nextLeafA, nextLeafB, leafUseCount,
    leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
    aSeq, bSeq, bSeqAtActivation, reqs, receipts, staleReceiptAccepted,
    aRevoked, bActive, tombstoneUnlocked, aCrashed,
    maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
    slotPropCount, votes,
    reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
    reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
>>

MaxDutiesPerBoard == 2
MaxLeafIdx == 2 * MaxDutiesPerBoard - 1 \* 0..3 (A: 0,2; B: 1,3)
Leaves == 0..MaxLeafIdx
Epochs == 0..MaxEpoch
TargetEpochs == 1..MaxEpoch
MaxSlot == (MaxEpoch + 1) * SPE - 1
Slots == 0..MaxSlot

DutiesSignedA == nextLeafA \div 2
DutiesSignedB == IF FaultMode = "OverlappingLeafPartitions"
                 THEN nextLeafB \div 2
                 ELSE (nextLeafB - 1) \div 2

Init ==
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
    /\ reqs = {}
    /\ receipts = {}
    /\ staleReceiptAccepted = FALSE
    /\ aRevoked = FALSE
    /\ bActive = FALSE
    /\ tombstoneUnlocked = FALSE
    /\ aCrashed = FALSE
    /\ maxBlkA = -1
    /\ maxSrcA = -1
    /\ maxTgtA = -1
    /\ maxBlkB = -1
    /\ maxSrcB = -1
    /\ maxTgtB = -1
    /\ slotPropCount = [sl \in Slots |-> 0]
    /\ votes = {}
    /\ reachedLeaseRenewal = FALSE
    /\ reachedFailoverAttest = FALSE
    /\ reachedNonFinalityRefusal = FALSE
    /\ reachedNonFinalityBlock = FALSE
    /\ reachedTombstoneRecover = FALSE
    /\ reachedCrash = FALSE

\* ---------------------------------------------------------------------------
\* Action 1: Primary A proposes a block within its active epoch lease (Rule A2)
\* ---------------------------------------------------------------------------
PrimaryPropose ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ DutiesSignedA < MaxDutiesPerBoard
    /\ \E sl \in Slots :
        /\ sl <= (leaseMaxA + 1) * SPE - 1
        /\ sl > maxBlkA
        /\ LET l == nextLeafA
           IN  /\ l \in Leaves
               /\ nextLeafA' = l + 2
               /\ leafUseCount' = [leafUseCount EXCEPT ![l] = IF @ < 2 THEN @ + 1 ELSE 2]
               /\ maxBlkA' = sl
               /\ slotPropCount' = [slotPropCount EXCEPT ![sl] = IF @ < 2 THEN @ + 1 ELSE 2]
    /\ UNCHANGED <<
           nextLeafB, leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, reqs, receipts, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB, votes,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 2: Primary A signs an FFG attestation within its lease (Rule A1)
\* ---------------------------------------------------------------------------
PrimaryAttest ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ DutiesSignedA < MaxDutiesPerBoard
    /\ \E s \in Epochs, t \in TargetEpochs :
        /\ s < t
        /\ t <= leaseMaxA
        /\ s >= maxSrcA
        /\ t > maxTgtA
        /\ LET l == nextLeafA
           IN  /\ l \in Leaves
               /\ nextLeafA' = l + 2
               /\ leafUseCount' = [leafUseCount EXCEPT ![l] = IF @ < 2 THEN @ + 1 ELSE 2]
               /\ maxSrcA' = s
               /\ maxTgtA' = t
               /\ votes' = votes \cup {<<"A", s, t>>}
    /\ UNCHANGED <<
           nextLeafB, leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, reqs, receipts, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxBlkB, maxSrcB, maxTgtB, slotPropCount,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 3: Primary A signs & emits a LeaseRenewRequest (anti-DoS Phase 0)
\* Planted Fault 2: prematurely advances leaseMaxA BEFORE Standby B advances.
\* ---------------------------------------------------------------------------
PrimaryRequestLeaseRenewal ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ aSeq < MaxSeq
    /\ leaseMaxA < MaxEpoch
    /\ LET req == [seq |-> aSeq + 1, targetMax |-> leaseMaxA + 1]
       IN  /\ req \notin reqs
           /\ reqs' = reqs \cup {req}
           /\ IF FaultMode = "RenewPrimaryBeforeStandbyAdvance" THEN
                  leaseMaxA' = leaseMaxA + 1
              ELSE
                  UNCHANGED leaseMaxA
    /\ UNCHANGED <<
           nextLeafA, nextLeafB, leafUseCount,
           floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, receipts, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, votes,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 4: Standby B durably advances floorB BEFORE emitting D_receipt (Phase 1)
\* Refused once bActive = TRUE (Rule B3 one-way activation mutex).
\* ---------------------------------------------------------------------------
StandbyAdvanceLease ==
    /\ ~bActive
    /\ \E req \in reqs :
        /\ req.seq = bSeq + 1
        /\ req.targetMax + 1 > floorB
        /\ LET newFloor == req.targetMax + 1
               rcpt == [seq |-> req.seq, newFloor |-> newFloor]
           IN  /\ floorB' = newFloor
               /\ sourceFloorB' = newFloor
               /\ targetFloorB' = newFloor
               /\ blockSlotFloorB' = newFloor * SPE
               /\ bSeq' = req.seq
               /\ receipts' = receipts \cup {rcpt}
    /\ UNCHANGED <<
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, aSeq, bSeqAtActivation, reqs, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, votes,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 5: Primary A verifies fresh D_receipt and advances leaseMaxA (Phase 2)
\* ---------------------------------------------------------------------------
PrimaryCommitLeaseRenewal ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ \E rcpt \in receipts :
        /\ rcpt.seq = aSeq + 1
        /\ rcpt.newFloor - 1 > leaseMaxA
        /\ leaseMaxA' = rcpt.newFloor - 1
        /\ aSeq' = rcpt.seq
        /\ reachedLeaseRenewal' = TRUE
    /\ UNCHANGED <<
           nextLeafA, nextLeafB, leafUseCount,
           floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           bSeq, bSeqAtActivation, reqs, receipts, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, votes,
           reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 6: Standby B activates one-way failover mutex (Rule B3)
\* Safe even during network partition when Primary A is still alive!
\* ---------------------------------------------------------------------------
StandbyActivateByTimeout ==
    /\ ~bActive
    /\ bActive' = TRUE
    /\ bSeqAtActivation' = bSeq
    /\ UNCHANGED <<
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, reqs, receipts, staleReceiptAccepted,
           aRevoked, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, votes,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 7: Standby B proposes a block above blockSlotFloorB (Rule B2)
\* Planted Fault 5: off-by-one slot boundary allows floorB * SPE - 1.
\* ---------------------------------------------------------------------------
StandbyPropose ==
    /\ bActive
    /\ DutiesSignedB < MaxDutiesPerBoard
    /\ \E sl \in Slots :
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
               /\ reachedNonFinalityBlock' = (reachedNonFinalityBlock \/ reachedNonFinalityRefusal)
    /\ UNCHANGED <<
           nextLeafA, leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, reqs, receipts, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxSrcB, maxTgtB, votes,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 8: Standby B signs an FFG attestation enforcing Source-Floor (Rule B1)
\* Planted Fault 1: omits sourceFloorB check, enabling surround vote against A.
\* ---------------------------------------------------------------------------
StandbyAttest ==
    /\ bActive
    /\ DutiesSignedB < MaxDutiesPerBoard
    /\ \E s \in Epochs, t \in TargetEpochs :
        /\ s < t
        /\ t >= targetFloorB
        /\ (FaultMode = "NoSourceFloor" \/ s >= sourceFloorB)
        /\ s >= maxSrcB
        /\ t > maxTgtB
        /\ LET l == nextLeafB
           IN  /\ l \in Leaves
               /\ nextLeafB' = l + 2
               /\ leafUseCount' = [leafUseCount EXCEPT ![l] = IF @ < 2 THEN @ + 1 ELSE 2]
               /\ maxSrcB' = s
               /\ maxTgtB' = t
               /\ votes' = votes \cup {<<"B", s, t>>}
               /\ reachedFailoverAttest' = TRUE
    /\ UNCHANGED <<
           nextLeafA, leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, reqs, receipts, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, slotPropCount,
           reachedLeaseRenewal, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 9: Non-finality fail-safe refusal on Standby B
\* When justified checkpoint s < sourceFloorB during non-finality, B refuses
\* to attest (zero leaf burn) while still permitting block proposals (Action 7).
\* ---------------------------------------------------------------------------
StandbyRefuseNonFinalityAttest ==
    /\ bActive
    /\ ~tombstoneUnlocked
    /\ sourceFloorB > 0
    /\ sourceFloorB <= MaxEpoch
    /\ ~reachedNonFinalityRefusal
    /\ reachedNonFinalityRefusal' = TRUE
    /\ UNCHANGED <<
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, reqs, receipts, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, votes,
           reachedLeaseRenewal, reachedFailoverAttest,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 10: Recovery Path 1 — Permanent F3 Tombstone Fast-Unlock
\* Primary A writes permanent revocation tombstone, exporting (maxBlkA, maxSrcA,
\* maxTgtA); Standby B decouples blockSlotFloorB = maxBlkA + 1 from maxTgtA.
\* ---------------------------------------------------------------------------
TombstoneFastRecover ==
    /\ ~aRevoked
    /\ ~aCrashed
    /\ ~bActive
    /\ aRevoked' = TRUE
    /\ bActive' = TRUE
    /\ tombstoneUnlocked' = TRUE
    /\ bSeqAtActivation' = bSeq
    /\ sourceFloorB' = IF maxSrcA >= 0 THEN maxSrcA ELSE 0
    /\ targetFloorB' = IF maxTgtA >= 0 THEN maxTgtA + 1 ELSE 1
    /\ blockSlotFloorB' = IF maxBlkA >= 0 THEN maxBlkA + 1 ELSE 0
    /\ reachedTombstoneRecover' = TRUE
    /\ UNCHANGED <<
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, aSeq, bSeq, reqs, receipts, staleReceiptAccepted,
           aCrashed, maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, votes,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedCrash
       >>

\* ---------------------------------------------------------------------------
\* Action 11: Primary A crash or clean reboot from durable RPMB state
\* (Remains enabled after aRevoked to prove revocation survives power cycles.)
\* ---------------------------------------------------------------------------
CrashOrReboot ==
    /\ aCrashed' = ~aCrashed
    /\ reachedCrash' = TRUE
    /\ UNCHANGED <<
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, reqs, receipts, staleReceiptAccepted,
           aRevoked, bActive, tombstoneUnlocked,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, votes,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover
       >>

\* ---------------------------------------------------------------------------
\* Action 12 (Planted Fault 4 only): Primary A erroneously accepts a replayed
\* stale D_receipt (r.seq <= aSeq) instead of enforcing strict seq = aSeq + 1.
\* ---------------------------------------------------------------------------
ReplayStaleLeaseReceipt ==
    /\ FaultMode = "ReplayStaleLeaseReceipt"
    /\ ~aRevoked
    /\ ~aCrashed
    /\ \E rcpt \in receipts :
        /\ rcpt.seq <= aSeq
        /\ staleReceiptAccepted' = TRUE
    /\ UNCHANGED <<
           nextLeafA, nextLeafB, leafUseCount,
           leaseMaxA, floorB, sourceFloorB, targetFloorB, blockSlotFloorB,
           aSeq, bSeq, bSeqAtActivation, reqs, receipts,
           aRevoked, bActive, tombstoneUnlocked, aCrashed,
           maxBlkA, maxSrcA, maxTgtA, maxBlkB, maxSrcB, maxTgtB,
           slotPropCount, votes,
           reachedLeaseRenewal, reachedFailoverAttest, reachedNonFinalityRefusal,
           reachedNonFinalityBlock, reachedTombstoneRecover, reachedCrash
       >>

Next ==
    \/ PrimaryPropose
    \/ PrimaryAttest
    \/ PrimaryRequestLeaseRenewal
    \/ StandbyAdvanceLease
    \/ PrimaryCommitLeaseRenewal
    \/ StandbyActivateByTimeout
    \/ StandbyPropose
    \/ StandbyAttest
    \/ StandbyRefuseNonFinalityAttest
    \/ TombstoneFastRecover
    \/ CrashOrReboot
    \/ ReplayStaleLeaseReceipt

Spec == Init /\ [][Next]_vars

\* ======================= Safety Invariants (7) =======================

TypeOK ==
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
    /\ staleReceiptAccepted \in BOOLEAN
    /\ aRevoked \in BOOLEAN
    /\ bActive \in BOOLEAN
    /\ tombstoneUnlocked \in BOOLEAN
    /\ aCrashed \in BOOLEAN
    /\ maxBlkA \in -1..MaxSlot
    /\ maxSrcA \in -1..MaxEpoch
    /\ maxTgtA \in -1..MaxEpoch
    /\ maxBlkB \in -1..MaxSlot
    /\ maxSrcB \in -1..MaxEpoch
    /\ maxTgtB \in -1..MaxEpoch
    /\ slotPropCount \in [Slots -> 0..2]
    /\ votes \subseteq ({"A", "B"} \X Epochs \X TargetEpochs)
    /\ reachedLeaseRenewal \in BOOLEAN
    /\ reachedFailoverAttest \in BOOLEAN
    /\ reachedNonFinalityRefusal \in BOOLEAN
    /\ reachedNonFinalityBlock \in BOOLEAN
    /\ reachedTombstoneRecover \in BOOLEAN
    /\ reachedCrash \in BOOLEAN

NoLeafReuse ==
    \A l \in Leaves : leafUseCount[l] <= 1

NoDoubleProposal ==
    \A sl \in Slots : slotPropCount[sl] <= 1

NoDoubleVote ==
    \A v1, v2 \in votes : (v1 # v2) => (v1[3] # v2[3])

NoSurroundVote ==
    \A v1, v2 \in votes : ~(v1[2] < v2[2] /\ v2[3] < v1[3])

DisjointActiveEpochLeases ==
    (~aRevoked) => (leaseMaxA < floorB)

MonotonicLeaseHandshake ==
    /\ ~staleReceiptAccepted
    /\ aSeq <= bSeq
    /\ bActive => (bSeq = bSeqAtActivation)

\* ======================= Reachability Probes (Negated) =======================

NeverReachedLeaseRenewal == ~reachedLeaseRenewal
NeverReachedFailoverAttest == ~reachedFailoverAttest
NeverReachedNonFinalityRefusal == ~reachedNonFinalityRefusal
NeverReachedNonFinalityBlock == ~reachedNonFinalityBlock
NeverReachedTombstoneRecover == ~reachedTombstoneRecover
NeverReachedCrash == ~reachedCrash

=============================================================================
