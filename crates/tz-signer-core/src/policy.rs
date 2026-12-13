use core::fmt;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use tz_signer_wire::{
    AdminAction, AdminCommandEnvelope, AdminPolicy, AdminSignature, Bytes20, Bytes32, Bytes48,
    PolicyConfig, Root, SigningPayload, Version, WireEncode, ADMIN_DOMAIN_PREFIX,
    MAX_ADMIN_SIGNERS, MAX_FEE_RECIPIENT_ALLOWLIST,
};

use crate::crypto::verify_ed25519_strict;
use crate::ssz_root::SigningContext;

/// Computes the canonical 32-byte `TZ-SIGNER-ADMIN-V3` SHA-256 pre-hash digest over
/// `ADMIN_DOMAIN_PREFIX || genesis_validators_root (32B) || nonce (8B LE) || raw_action_bytes`.
///
/// Zero heap allocations — safe to evaluate BEFORE decoding untrusted `AdminAction` payloads (`RT-02`).
pub fn compute_admin_signing_digest(
    genesis_validators_root: &Root,
    nonce: u64,
    raw_action_bytes: &[u8],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ADMIN_DOMAIN_PREFIX);
    hasher.update(genesis_validators_root);
    hasher.update(nonce.to_le_bytes());
    hasher.update(raw_action_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes the canonical 32-byte `TZ-SIGNER-ADMIN-V3` SHA-256 pre-hash digest for a typed `AdminAction`.
pub fn compute_admin_action_digest(
    genesis_validators_root: &Root,
    nonce: u64,
    action: &AdminAction,
) -> [u8; 32] {
    let raw = action.to_bytes();
    compute_admin_signing_digest(genesis_validators_root, nonce, &raw)
}

/// Computes a deterministic 32-byte SHA-256 commitment over an `AdminPolicy` (for Secure World UART attestation).
pub fn compute_admin_set_hash(admin_policy: &AdminPolicy) -> Root {
    let encoded = admin_policy.to_bytes();
    let digest = Sha256::digest(&encoded);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Policy enforcement and admin authentication errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyError {
    /// Request's `fork_info.genesis_validators_root` did not match locked GVR.
    GenesisValidatorsRootMismatch,
    /// `VOLUNTARY_EXIT` signing is locked/disabled by policy.
    VoluntaryExitDisabled,
    /// `DEPOSIT` signing is locked/disabled by policy (`LR-03`).
    DepositDisabled,
    /// `DEPOSIT` `genesis_fork_version` did not match locked `genesis_fork_version` (`LR-03`).
    DepositForkVersionMismatch,
    /// Inner `DEPOSIT` / `VALIDATOR_REGISTRATION` `pubkey` did not match signing validator key (`LR-03`).
    PayloadPubkeyMismatch,
    /// Execution `fee_recipient` is not in the locked allowlist.
    FeeRecipientNotAllowed,
    /// Execution `gas_limit` / `target_gas_limit` is zero or exceeds `max_gas_limit`.
    GasLimitExceeded,
    /// `CMD_ADMIN` Ed25519 signature verification failed.
    UnauthorizedAdmin,
    /// `CMD_ADMIN` nonce did not equal `stored_admin_nonce + 1` (replay or out-of-order).
    InvalidAdminNonce,
    /// `admin_nonce` reached `u64::MAX`.
    NonceOverflow,
    /// Policy configuration is invalid (e.g. weak Ed25519 admin key).
    InvalidPolicyConfig,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::GenesisValidatorsRootMismatch => {
                write!(f, "genesis_validators_root does not match locked policy")
            }
            PolicyError::VoluntaryExitDisabled => {
                write!(f, "voluntary exit signing is disabled by locked policy")
            }
            PolicyError::DepositDisabled => {
                write!(f, "deposit signing is disabled by locked policy")
            }
            PolicyError::DepositForkVersionMismatch => {
                write!(
                    f,
                    "deposit genesis_fork_version does not match locked policy"
                )
            }
            PolicyError::PayloadPubkeyMismatch => {
                write!(
                    f,
                    "payload inner pubkey does not match signing validator key"
                )
            }
            PolicyError::FeeRecipientNotAllowed => {
                write!(f, "fee_recipient is not in locked policy allowlist")
            }
            PolicyError::GasLimitExceeded => {
                write!(
                    f,
                    "gas_limit is zero or exceeds locked policy max_gas_limit"
                )
            }
            PolicyError::UnauthorizedAdmin => {
                write!(f, "CMD_ADMIN Ed25519 signature verification failed")
            }
            PolicyError::InvalidAdminNonce => {
                write!(f, "CMD_ADMIN nonce is not strictly monotonic (stored + 1)")
            }
            PolicyError::NonceOverflow => write!(f, "CMD_ADMIN nonce overflow"),
            PolicyError::InvalidPolicyConfig => write!(f, "invalid policy configuration"),
        }
    }
}

/// Sealed policy and M-of-N admin governance state stored inside RPMB vault (`tz_signer_vault_v2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyState {
    pub genesis_validators_root: Root,
    pub genesis_fork_version: Version,
    pub admin_policy: AdminPolicy,
    pub admin_nonce: u64,
    pub config: PolicyConfig,
}

impl PolicyState {
    /// Validates an Ed25519 admin verifying key, rejecting invalid encodings and weak small-order
    /// torsion points so `CMD_INIT` and `RotateAdminSet` can never lock out `verify_strict` (`A-05`, `LR-09`).
    pub fn validate_admin_pubkey(admin_pubkey: &Bytes32) -> Result<(), PolicyError> {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(admin_pubkey)
            .map_err(|_| PolicyError::InvalidPolicyConfig)?;
        if vk.is_weak() {
            return Err(PolicyError::InvalidPolicyConfig);
        }
        Ok(())
    }

    /// Validates an M-of-N `AdminPolicy`:
    /// - `1 <= threshold <= signers.len() <= MAX_ADMIN_SIGNERS` (`7`)
    /// - Every signer is a valid non-weak Ed25519 verifying key
    /// - Zero duplicate pubkeys (prevents single key from counting multiple times)
    pub fn validate_admin_policy(admin_policy: &AdminPolicy) -> Result<(), PolicyError> {
        let len = admin_policy.signers.len();
        if len == 0 || len > MAX_ADMIN_SIGNERS {
            return Err(PolicyError::InvalidPolicyConfig);
        }
        if admin_policy.threshold == 0 || (admin_policy.threshold as usize) > len {
            return Err(PolicyError::InvalidPolicyConfig);
        }
        for i in 0..len {
            Self::validate_admin_pubkey(&admin_policy.signers[i])?;
            for j in (i + 1)..len {
                if bool::from(admin_policy.signers[i].ct_eq(&admin_policy.signers[j])) {
                    return Err(PolicyError::InvalidPolicyConfig);
                }
            }
        }
        Ok(())
    }

    /// Validates `PolicyConfig` wire & vault invariants (`CR1-04`: prevents committing an
    /// oversized `fee_recipient_allowlist` that `VaultState::decode_vault` would reject on reboot).
    pub fn validate_policy_config(config: &PolicyConfig) -> Result<(), PolicyError> {
        if config.fee_recipient_allowlist.len() > MAX_FEE_RECIPIENT_ALLOWLIST {
            return Err(PolicyError::InvalidPolicyConfig);
        }
        Ok(())
    }

    pub fn new(
        genesis_validators_root: Root,
        genesis_fork_version: Version,
        admin_policy: AdminPolicy,
        config: PolicyConfig,
    ) -> Result<Self, PolicyError> {
        Self::validate_admin_policy(&admin_policy)?;
        Self::validate_policy_config(&config)?;
        Ok(Self {
            genesis_validators_root,
            genesis_fork_version,
            admin_policy,
            admin_nonce: 0,
            config,
        })
    }

    pub fn admin_set_hash(&self) -> Root {
        compute_admin_set_hash(&self.admin_policy)
    }

    pub fn signing_context(&self) -> SigningContext {
        SigningContext {
            preset: self.config.preset,
            genesis_fork_version: self.genesis_fork_version,
            capella_fork_version: self.config.capella_fork_version,
        }
    }

    /// Checks `genesis_validators_root` on every signing payload that carries `fork_info`.
    pub fn check_genesis_validators_root(
        &self,
        payload: &SigningPayload,
    ) -> Result<(), PolicyError> {
        if let Some(fi) = payload.fork_info() {
            let eq = fi
                .genesis_validators_root
                .ct_eq(&self.genesis_validators_root);
            if !bool::from(eq) {
                return Err(PolicyError::GenesisValidatorsRootMismatch);
            }
        }
        Ok(())
    }

    fn check_fee_recipient(&self, addr: &Bytes20) -> Result<(), PolicyError> {
        if self.config.allow_any_fee_recipient {
            return Ok(());
        }
        if self
            .config
            .fee_recipient_allowlist
            .iter()
            .any(|allowed| bool::from(allowed.ct_eq(addr)))
        {
            Ok(())
        } else {
            Err(PolicyError::FeeRecipientNotAllowed)
        }
    }

    fn check_gas_limit(&self, gas_limit: u64) -> Result<(), PolicyError> {
        if gas_limit == 0 || gas_limit > self.config.max_gas_limit {
            Err(PolicyError::GasLimitExceeded)
        } else {
            Ok(())
        }
    }

    /// Enforces locked policy constraints on deposit/builder/proposer/exit payloads inside Secure World (`LR-03`).
    pub fn check_payload_policy(
        &self,
        signing_pubkey: &Bytes48,
        payload: &SigningPayload,
    ) -> Result<(), PolicyError> {
        match payload {
            SigningPayload::Deposit { deposit } => {
                if !self.config.allow_deposit {
                    return Err(PolicyError::DepositDisabled);
                }
                if !bool::from(
                    deposit
                        .genesis_fork_version
                        .ct_eq(&self.genesis_fork_version),
                ) {
                    return Err(PolicyError::DepositForkVersionMismatch);
                }
                if !bool::from(deposit.pubkey.ct_eq(signing_pubkey)) {
                    return Err(PolicyError::PayloadPubkeyMismatch);
                }
                Ok(())
            }
            SigningPayload::VoluntaryExit { .. } => {
                if !self.config.allow_voluntary_exit {
                    return Err(PolicyError::VoluntaryExitDisabled);
                }
                Ok(())
            }
            SigningPayload::ValidatorRegistration {
                validator_registration,
            } => {
                if !bool::from(validator_registration.pubkey.ct_eq(signing_pubkey)) {
                    return Err(PolicyError::PayloadPubkeyMismatch);
                }
                self.check_fee_recipient(&validator_registration.fee_recipient)?;
                self.check_gas_limit(validator_registration.gas_limit)?;
                Ok(())
            }
            SigningPayload::ExecutionPayloadBid { data, .. } => {
                self.check_fee_recipient(&data.fee_recipient)?;
                self.check_gas_limit(data.gas_limit)?;
                Ok(())
            }
            SigningPayload::ExecutionPayloadEnvelope { data, .. } => {
                self.check_fee_recipient(&data.payload.fee_recipient)?;
                self.check_gas_limit(data.payload.gas_limit)?;
                Ok(())
            }
            SigningPayload::ProposerPreferences { data, .. } => {
                self.check_fee_recipient(&data.fee_recipient)?;
                self.check_gas_limit(data.target_gas_limit)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Zero-allocation authentication of raw framed `CMD_ADMIN` V3 M-of-N bytes BEFORE decoding
    /// `AdminAction` (`RT-02`).
    ///
    /// Enforces:
    /// - Strict monotonic `nonce == stored + 1`
    /// - `threshold <= signatures.len() <= signers.len()`
    /// - Every `signer_index` is in-bounds and distinct (bitmask duplicate rejection)
    /// - Every supplied signature passes strict RFC 8032 Ed25519 verification
    pub fn verify_admin_raw(
        &self,
        nonce: u64,
        raw_action_bytes: &[u8],
        signatures: &[AdminSignature],
    ) -> Result<u64, PolicyError> {
        let next_nonce = self
            .admin_nonce
            .checked_add(1)
            .ok_or(PolicyError::NonceOverflow)?;
        if nonce != next_nonce {
            return Err(PolicyError::InvalidAdminNonce);
        }
        let threshold = self.admin_policy.threshold as usize;
        let signer_count = self.admin_policy.signers.len();
        if signatures.len() < threshold || signatures.len() > signer_count {
            return Err(PolicyError::UnauthorizedAdmin);
        }

        let digest =
            compute_admin_signing_digest(&self.genesis_validators_root, nonce, raw_action_bytes);
        let mut seen_mask: u8 = 0;
        let mut verified: usize = 0;
        for sig in signatures {
            let idx = sig.signer_index as usize;
            if idx >= signer_count {
                return Err(PolicyError::UnauthorizedAdmin);
            }
            let bit = 1u8
                .checked_shl(u32::from(sig.signer_index))
                .ok_or(PolicyError::UnauthorizedAdmin)?;
            if (seen_mask & bit) != 0 {
                return Err(PolicyError::UnauthorizedAdmin);
            }
            seen_mask |= bit;
            verify_ed25519_strict(&self.admin_policy.signers[idx], &digest, &sig.signature)
                .map_err(|_| PolicyError::UnauthorizedAdmin)?;
            verified += 1;
        }
        if verified < threshold {
            return Err(PolicyError::UnauthorizedAdmin);
        }
        Ok(next_nonce)
    }

    /// Verifies `CMD_ADMIN` strict monotonic nonce (`stored + 1`) and M-of-N Ed25519 signatures
    /// over the `TZ-SIGNER-ADMIN-V3` SHA-256 pre-hash digest.
    pub fn verify_admin_command(&self, env: &AdminCommandEnvelope) -> Result<u64, PolicyError> {
        let raw_action = env.action.to_bytes();
        self.verify_admin_raw(env.nonce, &raw_action, &env.signatures)
    }
}
