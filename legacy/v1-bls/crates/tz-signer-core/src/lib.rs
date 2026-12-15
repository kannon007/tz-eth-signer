#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod crypto;
pub mod engine;
pub mod policy;
pub mod slashing;
pub mod ssz_root;
pub mod storage;

pub use crypto::{
    aggregate_verify, encrypt_bls_key_for_import, eth_fast_aggregate_verify, fast_aggregate_verify,
    validate_public_key, verify_ed25519_strict, verify_message, verify_signing_root, BlsSecretKey,
    CryptoError, X25519ImportSecretKey, ETH2_BLS_DST, G2_POINT_AT_INFINITY,
};
pub use engine::SignerEngine;
pub use policy::{
    compute_admin_action_digest, compute_admin_signing_digest, PolicyError, PolicyState,
};
pub use slashing::{
    InterchangeImportResult, SlashableDuty, SlashingDb, SlashingError, StagedSlashingUpdate,
    ValidatorSlashingRecord, SLASHING_RECORD_SIZE, SLASHING_WATERMARK_SIZE,
};
pub use ssz_root::{
    compute_domain, compute_fork_data_root, compute_fork_version, compute_payload_signing_root,
    compute_signing_root, SigningContext, SszError, DOMAIN_AGGREGATE_AND_PROOF,
    DOMAIN_APPLICATION_BUILDER, DOMAIN_BEACON_ATTESTER, DOMAIN_BEACON_BUILDER,
    DOMAIN_BEACON_PROPOSER, DOMAIN_BUILDER_REQUEST_AUTH, DOMAIN_CONTRIBUTION_AND_PROOF,
    DOMAIN_DEPOSIT, DOMAIN_PROPOSER_PREFERENCES, DOMAIN_PTC_ATTESTER, DOMAIN_RANDAO,
    DOMAIN_SELECTION_PROOF, DOMAIN_SYNC_COMMITTEE, DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF,
    DOMAIN_VOLUNTARY_EXIT, ZERO_ROOT,
};
pub use storage::{
    EntropySource, SecureStorage, StorageSlot, RPMB_OBJ_SDIR, RPMB_OBJ_SWM, RPMB_OBJ_VAULT,
};
pub use tz_signer_wire as wire;
pub use tz_signer_wire::MAX_SLASHING_RECORDS;

#[cfg(test)]
mod tests;
