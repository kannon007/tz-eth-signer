----------------------------- MODULE V5Handover -----------------------------
(*
 * Formal multi-board, multi-slot safety model of tz-eth-signer V5 native EIP-8559 #13059
 * target-board-bound handover (Slots = {0, 1}, attest_schema_version = "1",
 * EIP-8559-TARGET-BIND-V1, EIP-8559-HANDOVER-V1 per-slot H_handover[i],
 * TZ-SIGNER-ADMIN-V6 hardware-bound admin domain, 2-phase permanent F3 revocation with
 * post-reboot idempotent re-export, 4 boards: BoardA, BoardB, BoardC_v2, BoardC_v1,
 * tamper + schema-0 downgrade + StripTargetBinding + cross-board admin replay attacks,
 * and dead-board EmergencySkipAheadRecoverV25).
 *
 * Mirrors:
 *   - crates/tz-v5/src/handover.rs (ATTEST_SCHEMA_VERSION_V1 = 1, EIP-8559-HANDOVER-V1)
 *   - crates/tz-signer-core/src/crypto/admin_auth_v25.rs (TZ-SIGNER-ADMIN-V6)
 *   - crates/tz-signer-core/src/v5_handover_freeze.rs (2-phase TZF2 freeze + F3 re-export)
 *   - crates/tz-signer-core/src/v5_handover.rs (verify_frozen_tombstone_proof)
 *   - crates/tz-signer-core/src/v5_recovery.rs (EmergencySkipAheadRecoverV25)
 *
 * MIT OR Apache-2.0
 *)
EXTENDS Integers, FiniteSets

CONSTANTS
    FaultMode,   \* "None" | "ReadbackFailStillSigns" | "SkipTargetOrV1Downgrade" | "UnlockLockedWithoutTombstone" | "CrossBoardAdminReplay"
    MaxLeaf      \* Highest modeled leaf index per slot (e.g., 1)

VARIABLES
    boardStatus,             \* [Boards -> {"P5Sealed", "F3Revoked"}]
    slotState,               \* [Boards -> [Slots -> SlotStates]]
    boardNextLeaf,           \* [Boards -> [Slots -> 0..(MaxLeaf + 1)]]
    signedBy,                \* [Slots -> [Leaves -> SUBSET Boards]]
    leafSignCount,           \* [Slots -> [Leaves -> 0..3]]
    readbackFailed,          \* BOOLEAN: Board A anchor readback failed during freeze
    signedAfterReadbackFail, \* Ghost flag: TRUE iff attestation issued after readback failure
    signedWhileLocked,       \* Ghost flag: TRUE iff any board signed while HandoverLocked
    tombstoneUnlockedBoards, \* SUBSET Boards unlocked via UnlockedByTombstone
    emergencyUnlockedBoards, \* SUBSET Boards unlocked via UnlockedByEmergencySkip
    bundleOnDisk,            \* BOOLEAN: durable Phase-A V5_OBJ_FREEZE_BUNDLE persisted on Board A
    bundlePresent,           \* BOOLEAN: signed #13059 schema-1 frozen handover bundle available
    bundleExportedNext,      \* [Slots -> 0..(MaxLeaf + 1)]: closed prefix per slot in frozen bundle
    bundleTarget,            \* "None" | "BoardB"
    bundleSchema,            \* 0 | 1 (0 = absent/downgraded, 1 = EIP-8559 #13059 attest_schema_version "1")
    tamperAttempts,          \* SUBSET TamperKinds
    adminReplayTried         \* BOOLEAN: Board C attempted cross-board TZ-SIGNER-ADMIN-V6 replay

vars == <<
    boardStatus, slotState, boardNextLeaf, signedBy, leafSignCount,
    readbackFailed, signedAfterReadbackFail, signedWhileLocked,
    tombstoneUnlockedBoards, emergencyUnlockedBoards, bundleOnDisk,
    bundlePresent, bundleExportedNext, bundleTarget, bundleSchema,
    tamperAttempts, adminReplayTried
>>

Boards == {"BoardA", "BoardB", "BoardC_v2", "BoardC_v1"}
Replacements == {"BoardB", "BoardC_v2", "BoardC_v1"}
Slots == {0, 1}
SlotStates == {"Active", "HandoverLocked", "UnlockedByTombstone", "UnlockedByEmergencySkip", "Revoked"}
TamperKinds == {"UntouchedReplay", "ForgedTransferId", "ForgedReceipt", "DowngradeSchemaZero", "StripTargetBinding"}
Leaves == 0..MaxLeaf

Max2(a, b) == IF a >= b THEN a ELSE b

Init ==
    /\ boardStatus = [b \in Boards |-> "P5Sealed"]
    /\ slotState = [b \in Boards |-> [s \in Slots |-> IF b = "BoardA" THEN "Active" ELSE "HandoverLocked"]]
    /\ boardNextLeaf = [b \in Boards |-> [s \in Slots |-> 0]]
    /\ signedBy = [s \in Slots |-> [l \in Leaves |-> {}]]
    /\ leafSignCount = [s \in Slots |-> [l \in Leaves |-> 0]]
    /\ readbackFailed = FALSE
    /\ signedAfterReadbackFail = FALSE
    /\ signedWhileLocked = FALSE
    /\ tombstoneUnlockedBoards = {}
    /\ emergencyUnlockedBoards = {}
    /\ bundleOnDisk = FALSE
    /\ bundlePresent = FALSE
    /\ bundleExportedNext = [s \in Slots |-> 0]
    /\ bundleTarget = "None"
    /\ bundleSchema = 0
    /\ tamperAttempts = {}
    /\ adminReplayTried = FALSE

\* Board A signs next leaf on active slot s while P5Sealed.
BoardASign(s) ==
    /\ s \in Slots
    /\ boardStatus["BoardA"] = "P5Sealed"
    /\ slotState["BoardA"][s] = "Active"
    /\ boardNextLeaf["BoardA"][s] <= MaxLeaf
    /\ LET l == boardNextLeaf["BoardA"][s]
       IN  /\ boardNextLeaf' = [boardNextLeaf EXCEPT !["BoardA"][s] = l + 1]
           /\ signedBy' = [signedBy EXCEPT ![s][l] = @ \cup {"BoardA"}]
           /\ leafSignCount' = [leafSignCount EXCEPT ![s][l] = IF @ < 3 THEN @ + 1 ELSE 3]
    /\ UNCHANGED <<
           boardStatus, slotState, readbackFailed, signedAfterReadbackFail,
           signedWhileLocked, tombstoneUnlockedBoards, emergencyUnlockedBoards,
           bundleOnDisk, bundlePresent, bundleExportedNext, bundleTarget,
           bundleSchema, tamperAttempts, adminReplayTried
       >>

\* Unified atomic freeze targeting Board B: Phase A persist TZF2 V5_OBJ_FREEZE_BUNDLE ->
\* Phase B commit gen==0 tombstone -> readback OK -> Phase C sign per-slot H_handover[i] (schema 1).
BoardAFreezeSuccess ==
    /\ boardStatus["BoardA"] = "P5Sealed"
    /\ \A s \in Slots : slotState["BoardA"][s] = "Active"
    /\ ~bundleOnDisk
    /\ ~readbackFailed
    /\ boardStatus' = [boardStatus EXCEPT !["BoardA"] = "F3Revoked"]
    /\ slotState' = [slotState EXCEPT !["BoardA"] = [s \in Slots |-> "Revoked"]]
    /\ bundleOnDisk' = TRUE
    /\ bundlePresent' = TRUE
    /\ bundleExportedNext' = boardNextLeaf["BoardA"]
    /\ bundleTarget' = "BoardB"
    /\ bundleSchema' = 1
    /\ UNCHANGED <<
           boardNextLeaf, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, tombstoneUnlockedBoards,
           emergencyUnlockedBoards, tamperAttempts, adminReplayTried
       >>

\* Power loss immediately after Phase B (operator lost initial JSON), then cold reboot +
\* strictly read-only F3 idempotent re-export (CMD_GET_FROZEN_BUNDLE_V25).
BoardAReexportFrozenAfterReboot ==
    /\ boardStatus["BoardA"] = "F3Revoked"
    /\ bundleOnDisk
    /\ ~readbackFailed
    /\ bundlePresent' = TRUE
    /\ UNCHANGED <<
           boardStatus, slotState, boardNextLeaf, signedBy, leafSignCount,
           readbackFailed, signedAfterReadbackFail, signedWhileLocked,
           tombstoneUnlockedBoards, emergencyUnlockedBoards, bundleOnDisk,
           bundleExportedNext, bundleTarget, bundleSchema, tamperAttempts,
           adminReplayTried
       >>

\* Board A freeze readback verification fails after commit_revocation_anchor locks RAM to F3.
\* Normal mode fails closed (no attestation); Fault2 erroneously still signs the bundle.
BoardAFreezeReadbackFail ==
    /\ boardStatus["BoardA"] = "P5Sealed"
    /\ \A s \in Slots : slotState["BoardA"][s] = "Active"
    /\ ~bundleOnDisk
    /\ ~readbackFailed
    /\ boardStatus' = [boardStatus EXCEPT !["BoardA"] = "F3Revoked"]
    /\ slotState' = [slotState EXCEPT !["BoardA"] = [s \in Slots |-> "Revoked"]]
    /\ readbackFailed' = TRUE
    /\ IF FaultMode = "ReadbackFailStillSigns" THEN
           /\ signedAfterReadbackFail' = TRUE
           /\ bundlePresent' = TRUE
           /\ bundleExportedNext' = boardNextLeaf["BoardA"]
           /\ bundleTarget' = "BoardB"
           /\ bundleSchema' = 1
       ELSE
           /\ signedAfterReadbackFail' = FALSE
           /\ bundlePresent' = FALSE
           /\ UNCHANGED <<bundleExportedNext, bundleTarget, bundleSchema>>
    /\ UNCHANGED <<
           boardNextLeaf, signedBy, leafSignCount, signedWhileLocked,
           tombstoneUnlockedBoards, emergencyUnlockedBoards, bundleOnDisk,
           tamperAttempts, adminReplayTried
       >>

\* Legitimate Board B verifies #13059 schema == 1 per-slot H_handover[s] & unlocks slot s.
BoardBUnlockByTombstone(s) ==
    /\ s \in Slots
    /\ bundlePresent
    /\ bundleTarget = "BoardB"
    /\ bundleSchema = 1
    /\ boardStatus["BoardB"] = "P5Sealed"
    /\ slotState["BoardB"][s] = "HandoverLocked"
    /\ slotState' = [slotState EXCEPT !["BoardB"][s] = "UnlockedByTombstone"]
    /\ boardNextLeaf' = [boardNextLeaf EXCEPT !["BoardB"][s] = Max2(@, bundleExportedNext[s])]
    /\ tombstoneUnlockedBoards' = tombstoneUnlockedBoards \cup {"BoardB"}
    /\ UNCHANGED <<
           boardStatus, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, emergencyUnlockedBoards,
           bundleOnDisk, bundlePresent, bundleExportedNext, bundleTarget,
           bundleSchema, tamperAttempts, adminReplayTried
       >>

\* 5-way tamper/downgrade/StripTargetBinding attacks on BoardC_v2 and BoardC_v1.
\* Normal mode rejects all 5 with 0 RPMB writes; Fault3 skips target/StripTargetBinding validation.
BoardCTamperOrDowngrade(kind) ==
    /\ kind \in TamperKinds
    /\ bundlePresent
    /\ kind \notin tamperAttempts
    /\ tamperAttempts' = tamperAttempts \cup {kind}
    /\ IF FaultMode = "SkipTargetOrV1Downgrade" /\ kind \in {"UntouchedReplay", "DowngradeSchemaZero", "StripTargetBinding"} THEN
           LET victim == IF kind = "DowngradeSchemaZero" THEN "BoardC_v1" ELSE "BoardC_v2"
           IN  /\ slotState[victim][0] = "HandoverLocked"
               /\ slotState' = [slotState EXCEPT ![victim][0] = "UnlockedByTombstone"]
               /\ boardNextLeaf' = [boardNextLeaf EXCEPT ![victim][0] = Max2(@, bundleExportedNext[0])]
               /\ tombstoneUnlockedBoards' = tombstoneUnlockedBoards \cup {victim}
       ELSE
           /\ UNCHANGED <<slotState, boardNextLeaf, tombstoneUnlockedBoards>>
    /\ UNCHANGED <<
           boardStatus, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, emergencyUnlockedBoards,
           bundleOnDisk, bundlePresent, bundleExportedNext, bundleTarget,
           bundleSchema, adminReplayTried
       >>

\* Dead-board M-of-N TZ-SIGNER-ADMIN-V6 emergency skip-ahead recovery bound to Board B's
\* hardware (device_attest_pk_B, init_id_B).
BoardBSkipAheadRecover(s) ==
    /\ s \in Slots
    /\ boardStatus["BoardA"] = "F3Revoked"
    /\ boardStatus["BoardB"] = "P5Sealed"
    /\ slotState["BoardB"][s] = "HandoverLocked"
    /\ slotState' = [slotState EXCEPT !["BoardB"][s] = "UnlockedByEmergencySkip"]
    /\ boardNextLeaf' = [boardNextLeaf EXCEPT !["BoardB"][s] = Max2(@, boardNextLeaf["BoardA"][s])]
    /\ emergencyUnlockedBoards' = emergencyUnlockedBoards \cup {"BoardB"}
    /\ UNCHANGED <<
           boardStatus, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, tombstoneUnlockedBoards,
           bundleOnDisk, bundlePresent, bundleExportedNext, bundleTarget,
           bundleSchema, tamperAttempts, adminReplayTried
       >>

\* Cross-board replay of Board B's EmergencySkipAheadRecover admin command onto Board C.
BoardCReplayAdminCommand ==
    /\ "BoardB" \in emergencyUnlockedBoards
    /\ ~adminReplayTried
    /\ adminReplayTried' = TRUE
    /\ IF FaultMode = "CrossBoardAdminReplay" /\ slotState["BoardC_v2"][0] = "HandoverLocked" THEN
           /\ slotState' = [slotState EXCEPT !["BoardC_v2"][0] = "UnlockedByEmergencySkip"]
           /\ boardNextLeaf' = [boardNextLeaf EXCEPT !["BoardC_v2"][0] = Max2(@, boardNextLeaf["BoardA"][0])]
           /\ emergencyUnlockedBoards' = emergencyUnlockedBoards \cup {"BoardC_v2"}
       ELSE
           /\ UNCHANGED <<slotState, boardNextLeaf, emergencyUnlockedBoards>>
    /\ UNCHANGED <<
           boardStatus, signedBy, leafSignCount, readbackFailed,
           signedAfterReadbackFail, signedWhileLocked, tombstoneUnlockedBoards,
           bundleOnDisk, bundlePresent, bundleExportedNext, bundleTarget,
           bundleSchema, tamperAttempts
       >>

\* Any unlocked replacement board signs its next unburned leaf on slot s.
UnlockedBoardSign(b, s) ==
    /\ b \in Replacements
    /\ s \in Slots
    /\ boardStatus[b] = "P5Sealed"
    /\ slotState[b][s] \in {"UnlockedByTombstone", "UnlockedByEmergencySkip"}
    /\ boardNextLeaf[b][s] <= MaxLeaf
    /\ LET l == boardNextLeaf[b][s]
       IN  /\ boardNextLeaf' = [boardNextLeaf EXCEPT ![b][s] = l + 1]
           /\ signedBy' = [signedBy EXCEPT ![s][l] = @ \cup {b}]
           /\ leafSignCount' = [leafSignCount EXCEPT ![s][l] = IF @ < 3 THEN @ + 1 ELSE 3]
    /\ UNCHANGED <<
           boardStatus, slotState, readbackFailed, signedAfterReadbackFail,
           signedWhileLocked, tombstoneUnlockedBoards, emergencyUnlockedBoards,
           bundleOnDisk, bundlePresent, bundleExportedNext, bundleTarget,
           bundleSchema, tamperAttempts, adminReplayTried
       >>

\* Planted Fault 4: allow a HandoverLocked board to sign without verified tombstone unlock.
FaultySignWhileLocked(b) ==
    /\ FaultMode = "UnlockLockedWithoutTombstone"
    /\ b \in {"BoardB", "BoardC_v2"}
    /\ slotState[b][0] = "HandoverLocked"
    /\ boardNextLeaf[b][0] <= MaxLeaf
    /\ LET l == boardNextLeaf[b][0]
       IN  /\ signedWhileLocked' = TRUE
           /\ boardNextLeaf' = [boardNextLeaf EXCEPT ![b][0] = l + 1]
           /\ signedBy' = [signedBy EXCEPT ![0][l] = @ \cup {b}]
           /\ leafSignCount' = [leafSignCount EXCEPT ![0][l] = IF @ < 3 THEN @ + 1 ELSE 3]
    /\ UNCHANGED <<
           boardStatus, slotState, readbackFailed, signedAfterReadbackFail,
           tombstoneUnlockedBoards, emergencyUnlockedBoards, bundleOnDisk,
           bundlePresent, bundleExportedNext, bundleTarget, bundleSchema,
           tamperAttempts, adminReplayTried
       >>

\* Post-freeze terminal quiescence once all modeled leaves & probes are exhausted.
Quiescent ==
    /\ boardStatus["BoardA"] = "F3Revoked"
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Slots : BoardASign(s)
    \/ BoardAFreezeSuccess
    \/ BoardAReexportFrozenAfterReboot
    \/ BoardAFreezeReadbackFail
    \/ \E s \in Slots : BoardBUnlockByTombstone(s)
    \/ \E k \in TamperKinds : BoardCTamperOrDowngrade(k)
    \/ \E s \in Slots : BoardBSkipAheadRecover(s)
    \/ BoardCReplayAdminCommand
    \/ \E b \in Replacements, s \in Slots : UnlockedBoardSign(b, s)
    \/ \E b \in {"BoardB", "BoardC_v2"} : FaultySignWhileLocked(b)
    \/ Quiescent

Spec == Init /\ [][Next]_vars

\* ======================= Safety Invariants =======================

TypeOK ==
    /\ boardStatus \in [Boards -> {"P5Sealed", "F3Revoked"}]
    /\ slotState \in [Boards -> [Slots -> SlotStates]]
    /\ boardNextLeaf \in [Boards -> [Slots -> 0..(MaxLeaf + 1)]]
    /\ signedBy \in [Slots -> [Leaves -> SUBSET Boards]]
    /\ leafSignCount \in [Slots -> [Leaves -> 0..3]]
    /\ readbackFailed \in BOOLEAN
    /\ signedAfterReadbackFail \in BOOLEAN
    /\ signedWhileLocked \in BOOLEAN
    /\ tombstoneUnlockedBoards \subseteq Boards
    /\ emergencyUnlockedBoards \subseteq Boards
    /\ bundleOnDisk \in BOOLEAN
    /\ bundlePresent \in BOOLEAN
    /\ bundleExportedNext \in [Slots -> 0..(MaxLeaf + 1)]
    /\ bundleTarget \in {"None", "BoardB"}
    /\ bundleSchema \in {0, 1}
    /\ tamperAttempts \subseteq TamperKinds
    /\ adminReplayTried \in BOOLEAN

NoCrossBoardLeafReuse ==
    \A s \in Slots, l \in Leaves : leafSignCount[s][l] <= 1 /\ Cardinality(signedBy[s][l]) <= 1

SingleTargetTombstoneUnlock ==
    tombstoneUnlockedBoards \subseteq {"BoardB"} /\ Cardinality(tombstoneUnlockedBoards) <= 1

SingleTargetAdminEmergencyUnlock ==
    emergencyUnlockedBoards \subseteq {"BoardB"} /\ Cardinality(emergencyUnlockedBoards) <= 1

AllActiveSlotsFrozenAtomically ==
    (boardStatus["BoardA"] = "F3Revoked") <=> (\A s \in Slots : slotState["BoardA"][s] = "Revoked")

NoSigningWhileHandoverLocked ==
    ~signedWhileLocked

ReadbackFailNeverSignsAttestation ==
    ~signedAfterReadbackFail /\ (readbackFailed => ~bundlePresent)

=============================================================================
