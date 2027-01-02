//! Panic-free V5 / v0.25 M-of-N governance, resumable `CMD_INIT_V25` bootstrap, and
//! `AdminCommandEnvelopeV25` wire definitions.
//!
//! Zero panicking assertions, slicing, or indexing.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::codec::MAX_WIRE_MESSAGE_SIZE;
use crate::commands::PolicyConfig;
use crate::pq::{EpochLease, NetworkClass, MAX_ADMIN_SIGNERS};
use crate::pq_v25::{
    GenerateValidatorRequestV25, LeanXmssV25Message, LeanXmssV25PublicKey, LeanXmssV25Signature,
    V5Mode, ValidatorPubkeyInfoV25,
};
use crate::pq_v25_ext::{
    BootStateV25, DisableValidatorV25, Eip8483PqDataV25, Eip8559ExportRequestV25,
    Eip8559ExportResponseV25, Eip8559ImportRequestV25, Eip8559ImportResponseV25,
    PromoteProductionCeremonyV25, ResetDpaLockoutV25, RotatePolicyV25, SignEip8483PopV25,
};
use crate::pq_v25_handover::{
    Eip8559BoardFreezeRequestV25, Eip8559BoardFreezeResponseV25, EmergencySkipAheadRecoverV25,
    ImportValidatorV25,
};
use crate::types::{Bytes32, Root, Version};
use crate::TaError;

/// v25 administrator identity (`Ed25519` + optional `40 B` `leanXMSS` v0.25 public key).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdminKeyV25 {
    pub ed25519_pk: [u8; 32],
    pub xmss: Option<LeanXmssV25PublicKey>,
}

/// v0.25 M-of-N administrator policy (`1 <= threshold <= signers.len() <= 7`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdminPolicyV25 {
    pub threshold: u8,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    pub signers: Vec<AdminKeyV25>,
}

impl AdminPolicyV25 {
    /// Panic-free structural validation of quorum bounds and key shapes (prior to curve checks).
    pub fn validate_shape(&self) -> Result<(), TaError> {
        let count = self.signers.len();
        if count == 0
            || count > MAX_ADMIN_SIGNERS
            || self.threshold == 0
            || usize::from(self.threshold) > count
        {
            return Err(TaError::PolicyViolation);
        }
        for (i, signer) in self.signers.iter().enumerate() {
            if signer.ed25519_pk == [0u8; 32] {
                return Err(TaError::PolicyViolation);
            }
            if let Some(ref pk) = signer.xmss {
                let pp = pk.try_public_param().map_err(|_| TaError::InvalidFrame)?;
                let root = pk.try_root().map_err(|_| TaError::InvalidFrame)?;
                if pp == [0u8; 20] || root == [0u8; 20] {
                    return Err(TaError::PolicyViolation);
                }
            }
            if let Some(rest) = self.signers.get(i + 1..) {
                for other in rest {
                    if signer.ed25519_pk == other.ed25519_pk {
                        return Err(TaError::PolicyViolation);
                    }
                    if let (Some(a), Some(b)) = (&signer.xmss, &other.xmss) {
                        if a.as_bytes() == b.as_bytes() {
                            return Err(TaError::PolicyViolation);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

/// v25 administrator signature with a structurally bounded `leanXMSS` proof.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdminSignatureV25 {
    pub signer_index: u8,
    #[serde(with = "crate::codec::fixed_array")]
    pub ed25519_sig: [u8; 64],
    pub xmss_sig: Option<LeanXmssV25Signature>,
}

impl AdminSignatureV25 {
    pub fn try_xmss_leaf_index(&self) -> Result<Option<u32>, TaError> {
        match &self.xmss_sig {
            Some(sig) => sig.try_leaf_index_be().map(Some).map_err(|_| TaError::InvalidFrame),
            None => Ok(None),
        }
    }
}

/// v0.25 governance command envelope (`TZ-SIGNER-ADMIN-V5`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdminCommandEnvelopeV25 {
    pub nonce: u64,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_WIRE_MESSAGE_SIZE>")]
    pub raw_action: Vec<u8>,
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    pub signatures: Vec<AdminSignatureV25>,
}

impl AdminCommandEnvelopeV25 {
    /// Panic-free pre-verification structural check on envelope signatures & indices.
    pub fn validate_shape(&self, signer_count: usize, threshold: u8) -> Result<(), TaError> {
        if self.raw_action.is_empty()
            || signer_count == 0
            || signer_count > MAX_ADMIN_SIGNERS
            || threshold == 0
            || self.signatures.len() < usize::from(threshold)
            || self.signatures.len() > signer_count
        {
            return Err(TaError::UnauthorizedAdmin);
        }
        let mut seen_mask = 0u8;
        for sig in &self.signatures {
            if usize::from(sig.signer_index) >= signer_count {
                return Err(TaError::UnauthorizedAdmin);
            }
            let Some(bit) = 1u8.checked_shl(u32::from(sig.signer_index)) else {
                return Err(TaError::UnauthorizedAdmin);
            };
            if (seen_mask & bit) != 0 {
                return Err(TaError::UnauthorizedAdmin);
            }
            seen_mask |= bit;
            let _ = sig.try_xmss_leaf_index()?;
        }
        Ok(())
    }
}

/// Resumable S1..S5 initialization stage selector for `CMD_INIT_V25`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum InitStageV25 {
    S1Preparing = 1,
    S2Vault = 2,
    S3Directory = 3,
    S4SwmAndCold = 4,
    S5SealAndAnchor = 5,
    FullBootstrap = 6,
}

/// Clean-slate V5 `CMD_INIT_V25` request authenticated by M-of-N self-signatures over
/// `TZ-INIT-ID-V5` and resumable per stage `S1..S5` only under identical `init_id`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InitRequestV25 {
    pub genesis_validators_root: Root,
    pub genesis_fork_version: Version,
    pub chain_id: u64,
    pub network_class: NetworkClass,
    pub slots_per_epoch: u64,
    pub mode: V5Mode,
    pub epoch_lease: EpochLease,
    pub admin_policy: AdminPolicyV25,
    pub policy: PolicyConfig,
    pub stage: InitStageV25,
    /// Optional explicit `TZ-INIT-ID-V5` digest checked when resuming `P1..P4`.
    pub expected_init_id: Option<[u8; 32]>,
    /// M-of-N self-signatures by the proposed `admin_policy.signers` over `TZ-INIT-ID-V5`.
    #[serde(deserialize_with = "crate::bounded::deserialize_vec::<_, _, MAX_ADMIN_SIGNERS>")]
    pub admin_signatures: Vec<AdminSignatureV25>,
    /// Optional 256-bit post-quantum PSK for `ImportValidatorV25` envelopes (NEVER hashed into `init_id`).
    pub pq_psk: Option<Bytes32>,
}

impl Drop for InitRequestV25 {
    fn drop(&mut self) {
        self.pq_psk.zeroize();
    }
}

impl InitRequestV25 {
    /// Panic-free pre-crypto structural validation of config fields and M-of-N self-signatures.
    pub fn validate_shape(&self) -> Result<(), TaError> {
        if self.genesis_validators_root == [0u8; 32]
            || self.chain_id == 0
            || self.slots_per_epoch == 0
            || self.epoch_lease.min_epoch > self.epoch_lease.max_epoch
        {
            return Err(TaError::PolicyViolation);
        }
        self.admin_policy.validate_shape()?;
        let signer_count = self.admin_policy.signers.len();
        if self.admin_signatures.len() < usize::from(self.admin_policy.threshold)
            || self.admin_signatures.len() > signer_count
        {
            return Err(TaError::UnauthorizedAdmin);
        }
        let mut seen_mask = 0u8;
        for sig in &self.admin_signatures {
            if usize::from(sig.signer_index) >= signer_count {
                return Err(TaError::UnauthorizedAdmin);
            }
            let Some(bit) = 1u8.checked_shl(u32::from(sig.signer_index)) else {
                return Err(TaError::UnauthorizedAdmin);
            };
            if (seen_mask & bit) != 0 {
                return Err(TaError::UnauthorizedAdmin);
            }
            seen_mask |= bit;
            let _ = sig.try_xmss_leaf_index()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InitResponseV25 {
    pub init_id: [u8; 32],
    pub completed_stage: InitStageV25,
    pub boot_state: BootStateV25,
    pub admin_set_hash: Root,
    pub device_attest_pk: Option<[u8; 32]>,
}

/// Complete V5 governance actions authenticated by M-of-N v25 admin signers.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AdminActionV25 {
    RotatePolicy(RotatePolicyV25),
    GenerateValidator(GenerateValidatorRequestV25),
    PromoteProductionCeremony(PromoteProductionCeremonyV25),
    RegisterValidator {
        validator: ValidatorPubkeyInfoV25,
        proof_of_possession: LeanXmssV25Signature,
    },
    DisableValidator(DisableValidatorV25),
    ResetDpaLockout(ResetDpaLockoutV25),
    SignEip8483Pop(SignEip8483PopV25),
    Eip8559Export(Eip8559ExportRequestV25),
    Eip8559Import(Eip8559ImportRequestV25),
    ImportValidator(ImportValidatorV25),
    EmergencySkipAheadRecover(EmergencySkipAheadRecoverV25),
    Eip8559FreezeBoard(Eip8559BoardFreezeRequestV25),
}

/// V5 governance responses mirroring `AdminActionV25`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AdminResponseV25 {
    PolicyRotated,
    ValidatorGenerated(ValidatorPubkeyInfoV25),
    CeremonyInitialized {
        slot_id: u8,
    },
    ValidatorRegistered {
        slot_id: u8,
        pop_leaf: u32,
    },
    ValidatorDisabled {
        slot_id: u8,
    },
    DpaLockoutReset {
        slot_id: u8,
    },
    Eip8483PopSigned {
        slot_id: u8,
        pop_leaf: u32,
        pq_data: Eip8483PqDataV25,
        pop_message: LeanXmssV25Message,
        signature: LeanXmssV25Signature,
    },
    Eip8559Exported(Eip8559ExportResponseV25),
    Eip8559Imported(Eip8559ImportResponseV25),
    EmergencyRecovered {
        slot_id: u8,
        skipped_leaf_count: u64,
        merged_interval_count: u8,
        new_lease: EpochLease,
        manifest_gen: u64,
    },
    Eip8559BoardFrozen(Eip8559BoardFreezeResponseV25),
}
