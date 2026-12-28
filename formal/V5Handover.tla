----------------------------- MODULE V5Handover -----------------------------
(*
 * Formal multi-board safety model of tz-eth-signer V5 target-board-bound
 * handover (attest_schema_version = 2, TZ-EIP8559-TARGET-V5, permanent F3
 * revocation anchor with readback verification before DeviceAttest signing,
 * 4 boards: BoardA, BoardB, BoardC_v2, BoardC_v1, 3-way tamper + v1 downgrade
 * attacks, and dead-board EmergencySkipAheadRecoverV25).
 *
 * Mirrors:
 *   - crates/tz-v5/src/handover.rs (HANDOVER_ATTEST_SCHEMA_VERSION = 2,
 *       compute_target_bound_transfer_id, compute_handover_attestation_digest)
 *   - crates/tz-signer-core/src/v5_commit.rs (commit_revocation_anchor)
 *   - crates/tz-signer-core/src/v5_handover.rs (execute_eip8559_export_v5,
 *       verify_frozen_tombstone_proof, execute_eip8559_import_v5)
 *   - crates/tz-signer-core/src/v5_recovery.rs (execute_import_validator_v5,
 *       execute_emergency_skip_ahead_v5)
 *
 * MIT OR Apache-2.0
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    FaultMode,   \* "None" | "ReadbackFailStillSigns" | "SkipTargetOrV1Downgrade" | "UnlockLockedWithoutTombstone"
    MaxLeaf      \* Highest modeled leaf index (e.g., 2)

VARIABLES
    boardStatus,             \* [Boards -> {"P5Sealed", "F3Revoked"}]
    slotState,               \* [Boards -> {"Active","HandoverLocked","UnlockedByTombstone","UnlockedByEmergencySkip","Revoked"}]
    boardNextLeaf,           \* [Boards -> 0..(MaxLeaf + 1)]
    signedBy,                \* [Leaves -> SUBSET Boards]
    leafSignCount,           \* [Leaves -> 0..3]
    readbackFailed,          \* BOOLEAN: Board A anchor readback failed during freeze
    signedAfterReadbackFail, \* Ghost flag: TRUE iff attestation issued after readback failure
    signedWhileLocked,       \* Ghost flag: TRUE iff any board signed while HandoverLocked
    tombstoneUnlockedBoards, \* SUBSET Boards unlocked via UnlockedByTombstone
    bundlePresent,           \* BOOLEAN: frozen v2 handover bundle emitted by Board A
    bundleExportedNext,      \* 0..(MaxLeaf + 1): closed prefix exported in frozen bundle
    bundleTarget,            \* "None" | "BoardB"
    bundleSchema,            \* 0 | 1 | 2
    tamperAttempts           \* SUBSET {"UntouchedReplay","ForgedTransferId","ForgedReceipt","V1Downgrade"}

vars == <<
    boardStatus, slotState, boardNextLeaf, signedBy, leafSignCount,
    readbackFailed, signedAfterReadbackFail, signedWhileLocked,
    tombstoneUnlockedBoards, bundlePresent, bundleExportedNext,
    bundleTarget, bundleSchema, tamperAttempts
>>

Boards == {"BoardA", "BoardB", "BoardC_v2", "BoardC_v1"}
Replacements == {"BoardB", "BoardC_v2", "BoardC_v1"}
SlotStates == {"Active", "HandoverLocked", "UnlockedByTombstone", "UnlockedByEmergencySkip", "Revoked"}
TamperKinds == {"UntouchedReplay", "ForgedTransferId", "ForgedReceipt", "V1Downgrade"}
Leaves == 0..MaxLeaf

Max2(a, b) == IF a >= b THEN a ELSE b

Init ==
    /\ boardStatus = [b \in Boards |-> "P5Sealed"]
    /\ slotState = [b \in Boards |-> IF b = "BoardA" THEN "Active" ELSE "HandoverLocked"]
    /\ boardNextLeaf = [b \in Boards |-> 0]
    /\ signedBy = [l \in Leaves |-> {}]
    /\ leafSignCount = [l \in Leaves |-> 0]
    /\ readbackFailed = FALSE
    /\ signedAfterReadbackFail = FALSE
    /\ signedWhileLocked = FALSE
    /\ tombstoneUnlockedBoards = {}
    /\ bundlePresent = FALSE
    /\ bundleExportedNext = 0
    /\ bundleTarget = "None"
    /\ bundleSchema = 0
    /\ tamperAttempts = {}

\* Board A signs next leaf while Active & P5Sealed.
BoardASign ==
    /\ boardStatus["BoardA"] = "P5Sealed"
    /\ slotState["BoardA"] = "Active"
    /\ boardNextLeaf["BoardA"] <= MaxLeaf
    /\ LET l == boardNextLeaf["BoardA"]
       IN  /\ boardNextLeaf' = [boardNextLeaf EXCEPT !["BoardA"] = l + 1]
           /\ signedBy' = [signedBy EXCEPT ![l] = @ \cup {"BoardA"}]
           /\ leafSignCount' = [leafSignCount EXCEPT ![l] = IF @ < 3 THEN @ + 1 ELSE 3]
    /\ UNCHANGED <<
           boardStatus, slotState, readbackFailed, signedAfterReadbackFail,
           signedWhileLocked, tombstoneUnlockedBoards, bundlePresent,
           bundleExportedNext, bundleTarget, bundleSchema, tamperAttempts
       >>

\* Board A freezes targeting Board B: commit gen==0 tombstone -> readback OK -> sign v2 bundle.
BoardAFreezeSuccess ==
    /\ boardStatus["BoardA"] = "P5Sealed"
    /\ slotState["BoardA"] = "Active"
    /\ ~bundlePresent
    /\ ~readbackFailed
    /\ boardStatus' = [boardStatus EXCEPT !["BoardA"] = "F3Revoked"]
    /\ slotState' = [slotState EXCEPT !["BoardA"] = "Revoked"]
    /\ bundlePresent' = TRUE
    /\ bundleExportedNext' = boardNextLeaf["BoardA"]
    /\ bundleTarget' = "BoardB"
    /\ bundleSchema' = 2
    /\ UNCHANGED <<
           boardNextLeaf, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, tombstoneUnlockedBoards,
           tamperAttempts
       >>

\* Board A freeze readback verification fails after commit_revocation_anchor locks RAM to F3.
\* Normal mode fails closed (no attestation); Fault2 erroneously still signs the bundle.
BoardAFreezeReadbackFail ==
    /\ boardStatus["BoardA"] = "P5Sealed"
    /\ slotState["BoardA"] = "Active"
    /\ ~bundlePresent
    /\ ~readbackFailed
    /\ boardStatus' = [boardStatus EXCEPT !["BoardA"] = "F3Revoked"]
    /\ slotState' = [slotState EXCEPT !["BoardA"] = "Revoked"]
    /\ readbackFailed' = TRUE
    /\ IF FaultMode = "ReadbackFailStillSigns" THEN
           /\ signedAfterReadbackFail' = TRUE
           /\ bundlePresent' = TRUE
           /\ bundleExportedNext' = boardNextLeaf["BoardA"]
           /\ bundleTarget' = "BoardB"
           /\ bundleSchema' = 2
       ELSE
           /\ signedAfterReadbackFail' = FALSE
           /\ bundlePresent' = FALSE
           /\ UNCHANGED <<bundleExportedNext, bundleTarget, bundleSchema>>
    /\ UNCHANGED <<
           boardNextLeaf, signedBy, leafSignCount, signedWhileLocked,
           tombstoneUnlockedBoards, tamperAttempts
       >>

\* Legitimate Board B verifies target_device_pk == pk_B, schema == 2, receipt, and Ed25519 sig.
BoardBUnlockByTombstone ==
    /\ bundlePresent
    /\ bundleTarget = "BoardB"
    /\ bundleSchema = 2
    /\ boardStatus["BoardB"] = "P5Sealed"
    /\ slotState["BoardB"] = "HandoverLocked"
    /\ slotState' = [slotState EXCEPT !["BoardB"] = "UnlockedByTombstone"]
    /\ boardNextLeaf' = [boardNextLeaf EXCEPT !["BoardB"] = Max2(@, bundleExportedNext)]
    /\ tombstoneUnlockedBoards' = tombstoneUnlockedBoards \cup {"BoardB"}
    /\ UNCHANGED <<
           boardStatus, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, bundlePresent,
           bundleExportedNext, bundleTarget, bundleSchema, tamperAttempts
       >>

\* 3-way tamper + v1 downgrade attacks on BoardC_v2 and BoardC_v1.
\* Normal mode rejects all 4 with 0 RPMB writes; Fault3 skips target/v1 validation.
BoardCTamperOrDowngrade(kind) ==
    /\ kind \in TamperKinds
    /\ bundlePresent
    /\ kind \notin tamperAttempts
    /\ tamperAttempts' = tamperAttempts \cup {kind}
    /\ IF FaultMode = "SkipTargetOrV1Downgrade" /\ kind \in {"UntouchedReplay", "V1Downgrade"} THEN
           LET victim == IF kind = "V1Downgrade" THEN "BoardC_v1" ELSE "BoardC_v2"
           IN  /\ slotState[victim] = "HandoverLocked"
               /\ slotState' = [slotState EXCEPT ![victim] = "UnlockedByTombstone"]
               /\ boardNextLeaf' = [boardNextLeaf EXCEPT ![victim] = Max2(@, bundleExportedNext)]
               /\ tombstoneUnlockedBoards' = tombstoneUnlockedBoards \cup {victim}
       ELSE
           /\ UNCHANGED <<slotState, boardNextLeaf, tombstoneUnlockedBoards>>
    /\ UNCHANGED <<
           boardStatus, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, bundlePresent,
           bundleExportedNext, bundleTarget, bundleSchema
       >>

\* Dead-board / mistyped-target-key M-of-N emergency skip-ahead recovery on Board B
\* once Board A is confirmed permanently F3Revoked (advances past Board A's used leaves).
BoardBSkipAheadRecover ==
    /\ boardStatus["BoardA"] = "F3Revoked"
    /\ boardStatus["BoardB"] = "P5Sealed"
    /\ slotState["BoardB"] = "HandoverLocked"
    /\ slotState' = [slotState EXCEPT !["BoardB"] = "UnlockedByEmergencySkip"]
    /\ boardNextLeaf' = [boardNextLeaf EXCEPT !["BoardB"] = Max2(@, boardNextLeaf["BoardA"])]
    /\ UNCHANGED <<
           boardStatus, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, tombstoneUnlockedBoards,
           bundlePresent, bundleExportedNext, bundleTarget, bundleSchema, tamperAttempts
       >>

\* Any unlocked replacement board signs its next unburned leaf.
UnlockedBoardSign(b) ==
    /\ b \in Replacements
    /\ boardStatus[b] = "P5Sealed"
    /\ slotState[b] \in {"UnlockedByTombstone", "UnlockedByEmergencySkip"}
    /\ boardNextLeaf[b] <= MaxLeaf
    /\ LET l == boardNextLeaf[b]
       IN  /\ boardNextLeaf' = [boardNextLeaf EXCEPT ![b] = l + 1]
           /\ signedBy' = [signedBy EXCEPT ![l] = @ \cup {b}]
           /\ leafSignCount' = [leafSignCount EXCEPT ![l] = IF @ < 3 THEN @ + 1 ELSE 3]
    /\ UNCHANGED <<
           boardStatus, slotState, readbackFailed, signedAfterReadbackFail,
           signedWhileLocked, tombstoneUnlockedBoards, bundlePresent,
           bundleExportedNext, bundleTarget, bundleSchema, tamperAttempts
       >>

\* Planted Fault 4: allow a HandoverLocked board to sign without verified tombstone unlock.
FaultySignWhileLocked(b) ==
    /\ FaultMode = "UnlockLockedWithoutTombstone"
    /\ b \in {"BoardB", "BoardC_v2"}
    /\ slotState[b] = "HandoverLocked"
    /\ boardNextLeaf[b] <= MaxLeaf
    /\ LET l == boardNextLeaf[b]
       IN  /\ signedWhileLocked' = TRUE
           /\ boardNextLeaf' = [boardNextLeaf EXCEPT ![b] = l + 1]
           /\ signedBy' = [signedBy EXCEPT ![l] = @ \cup {b}]
           /\ leafSignCount' = [leafSignCount EXCEPT ![l] = IF @ < 3 THEN @ + 1 ELSE 3]
    /\ UNCHANGED <<
           boardStatus, slotState, readbackFailed, signedAfterReadbackFail,
           tombstoneUnlockedBoards, bundlePresent, bundleExportedNext,
           bundleTarget, bundleSchema, tamperAttempts
       >>

\* Post-freeze terminal quiescence once all modeled leaves & probes are exhausted.
Quiescent ==
    /\ boardStatus["BoardA"] = "F3Revoked"
    /\ UNCHANGED vars

Next ==
    \/ BoardASign
    \/ BoardAFreezeSuccess
    \/ BoardAFreezeReadbackFail
    \/ BoardBUnlockByTombstone
    \/ \E k \in TamperKinds : BoardCTamperOrDowngrade(k)
    \/ BoardBSkipAheadRecover
    \/ \E b \in Replacements : UnlockedBoardSign(b)
    \/ \E b \in {"BoardB", "BoardC_v2"} : FaultySignWhileLocked(b)
    \/ Quiescent

Spec == Init /\ [][Next]_vars

\* ======================= Safety Invariants =======================

TypeOK ==
    /\ boardStatus \in [Boards -> {"P5Sealed", "F3Revoked"}]
    /\ slotState \in [Boards -> SlotStates]
    /\ boardNextLeaf \in [Boards -> 0..(MaxLeaf + 1)]
    /\ signedBy \in [Leaves -> SUBSET Boards]
    /\ leafSignCount \in [Leaves -> 0..3]
    /\ readbackFailed \in BOOLEAN
    /\ signedAfterReadbackFail \in BOOLEAN
    /\ signedWhileLocked \in BOOLEAN
    /\ tombstoneUnlockedBoards \subseteq Boards
    /\ bundlePresent \in BOOLEAN
    /\ bundleExportedNext \in 0..(MaxLeaf + 1)
    /\ bundleTarget \in {"None", "BoardB"}
    /\ bundleSchema \in {0, 1, 2}
    /\ tamperAttempts \subseteq TamperKinds

NoCrossBoardLeafReuse ==
    \A l \in Leaves : leafSignCount[l] <= 1 /\ Cardinality(signedBy[l]) <= 1

SingleTargetTombstoneUnlock ==
    tombstoneUnlockedBoards \subseteq {"BoardB"} /\ Cardinality(tombstoneUnlockedBoards) <= 1

NoSigningWhileHandoverLocked ==
    ~signedWhileLocked

ReadbackFailNeverSignsAttestation ==
    ~signedAfterReadbackFail /\ (readbackFailed => ~bundlePresent)

=============================================================================
