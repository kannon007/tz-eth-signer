#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(feature = "experimental-suites")]
pub mod admin_auth_v25;
pub mod batch_wire;
pub mod bounded;
pub mod codec;
pub mod commands;
pub mod pq;
#[cfg(feature = "experimental-suites")]
pub mod pq_v25;
#[cfg(feature = "experimental-suites")]
pub mod pq_v25_ext;
#[cfg(feature = "experimental-suites")]
pub mod pq_v25_handover;
#[cfg(feature = "experimental-suites")]
pub mod pq_v25_vrf;
pub mod types;

#[cfg(feature = "experimental-suites")]
pub use admin_auth_v25::*;
pub use codec::{
    decode_frame, encode_frame, WireError, MAX_WIRE_MESSAGE_SIZE, WIRE_MAGIC, WIRE_VERSION,
};
pub use commands::*;
pub use pq::*;
#[cfg(feature = "experimental-suites")]
pub use pq_v25::*;
#[cfg(feature = "experimental-suites")]
pub use pq_v25_ext::*;
#[cfg(feature = "experimental-suites")]
pub use pq_v25_handover::*;
#[cfg(feature = "experimental-suites")]
pub use pq_v25_vrf::*;
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn frame_roundtrip_and_bounds() {
        let req = InitRequest {
            genesis_validators_root: [0x11; 32],
            genesis_fork_version: [0x01, 0x02, 0x03, 0x04],
            chain_id: 1,
            network_class: NetworkClass::Mainnet,
            admin_policy: AdminPolicy {
                threshold: 1,
                signers: vec![AdminKey {
                    ed25519_pk: [0x22; 32],
                    xmss_pk: Some([0x33; 32]),
                }],
            },
            policy: PolicyConfig {
                preset: NetworkPreset::Mainnet,
                capella_fork_version: Some([0x03, 0, 0, 0]),
                allow_any_fee_recipient: false,
                fee_recipient_allowlist: vec![[0xaa; 20]],
                max_gas_limit: 36_000_000,
                allow_voluntary_exit: false,
                allow_deposit: false,
                allow_builder_request_auth: false,
                genesis_time: None,
                pq_mode: PqConsensusMode::PqGasper8530,
            },
            epoch_lease: EpochLease { min_epoch: 0, max_epoch: 10_000 },
            region_bounds: LeafRegionBounds::default_regions(),
            pq_psk: Some([0x44; 32]),
        };
        let encoded = encode_frame(&req).unwrap();
        assert_eq!(&encoded[..4], &WIRE_MAGIC);
        assert_eq!(encoded[4], WIRE_VERSION);
        let decoded: InitRequest = decode_frame(&encoded).unwrap();
        assert_eq!(decoded, req);

        let mut trailing = encoded.clone();
        trailing.push(0x00);
        assert_eq!(decode_frame::<InitRequest>(&trailing), Err(WireError::TrailingBytes));

        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert_eq!(decode_frame::<InitRequest>(&bad_magic), Err(WireError::BadMagic));

        let mut bad_ver = encoded;
        bad_ver[4] = 3;
        assert_eq!(decode_frame::<InitRequest>(&bad_ver), Err(WireError::UnsupportedVersion(3)));

        let oversized = vec![0u8; MAX_WIRE_MESSAGE_SIZE + 1];
        assert_eq!(decode_frame::<InitRequest>(&oversized), Err(WireError::TooLarge));
    }

    #[test]
    fn admin_action_postcard_discriminants_locked_for_ta_min_output_capacity() {
        let cases: &[(u8, AdminAction)] = &[
            (0, AdminAction::GenerateKey { scheme_id: SCHEME_BLS, with_vrf: false, inline_finalize_top: false }),
            (1, AdminAction::ImportEncryptedKeys { bundles: alloc::vec![] }),
            (2, AdminAction::DisableKey { slot_id: ValidatorSlotId(0) }),
            (3, AdminAction::ExportEncryptedBackup { recipient_x25519_pk: [0u8; 32] }),
            (4, AdminAction::UpdateEpochLease { lease: EpochLease { min_epoch: 0, max_epoch: 1 } }),
            (5, AdminAction::SkipAheadRecover { slot_id: ValidatorSlotId(0), new_lease: EpochLease { min_epoch: 0, max_epoch: 1 }, reset_dpa_strikes: false }),
            (6, AdminAction::RotateAdminSet { new_policy: AdminPolicy { threshold: 1, signers: alloc::vec![] } }),
            (7, AdminAction::UpdatePolicy {
                policy: PolicyConfig {
                    preset: NetworkPreset::Mainnet,
                    capella_fork_version: None,
                    allow_any_fee_recipient: false,
                    fee_recipient_allowlist: alloc::vec![],
                    max_gas_limit: 30_000_000,
                    allow_voluntary_exit: false,
                    allow_deposit: false,
                    allow_builder_request_auth: false,
                    genesis_time: None,
                    pq_mode: PqConsensusMode::PqGasper8530,
                },
            }),
            (8, AdminAction::SignPreSignedExit {
                slot_id: ValidatorSlotId(0),
                fork_info: ForkInfo {
                    fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
                    genesis_validators_root: [0; 32],
                },
                voluntary_exit: VoluntaryExit { epoch: 0, validator_index: 0 },
            }),
            (9, AdminAction::ImportSlashingInterchange {
                interchange: InterchangeData {
                    format_version: 5,
                    genesis_validators_root: [0; 32],
                    data: alloc::vec![],
                },
            }),
            (10, AdminAction::ExportSlashingInterchange),
            (11, AdminAction::ResetDpaLockout { slot_id: ValidatorSlotId(0) }),
        ];
        for (expected_disc, action) in cases {
            let encoded = postcard::to_allocvec(action).expect("encode AdminAction");
            assert_eq!(encoded.first().copied(), Some(*expected_disc), "discriminant mismatch for {action:?}");
        }
    }

    #[test]
    fn bounded_wire_rejects_oom_amplifiers_and_boxes_xmss() {
        assert!(core::mem::size_of::<SignBatchItem>() < 1024);

        let mut raw_batch = alloc::vec![b'T', b'Z', b'V', b'4', WIRE_VERSION];
        raw_batch.push(65u8);
        assert_eq!(decode_frame::<SignBatchRequest>(&raw_batch), Err(WireError::CodecError));

        let mut raw_admin = alloc::vec![b'T', b'Z', b'V', b'4', WIRE_VERSION, 1u8, 8u8];
        raw_admin.extend_from_slice(&[0u8; 32]);
        assert_eq!(decode_frame::<AdminPolicy>(&raw_admin), Err(WireError::CodecError));

        let bad_imp = AdminAction::ImportEncryptedKeys {
            bundles: (0..65)
                .map(|_| EncryptedKeyBundle {
                    ephemeral_x25519_pk: [1u8; 32],
                    scheme_id: SCHEME_BLS,
                    ciphertext: alloc::vec![0u8; 16],
                })
                .collect(),
        };
        let encoded_imp = encode_frame(&bad_imp).unwrap();
        assert_eq!(decode_frame::<AdminAction>(&encoded_imp), Err(WireError::CodecError));

        let bad_pol = PolicyConfig {
            preset: NetworkPreset::Mainnet,
            capella_fork_version: None,
            allow_any_fee_recipient: false,
            fee_recipient_allowlist: alloc::vec![[0u8; 20]; MAX_FEE_RECIPIENT_ALLOWLIST + 1],
            max_gas_limit: 30_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            allow_builder_request_auth: false,
            genesis_time: None,
            pq_mode: PqConsensusMode::PqGasper8530,
        };
        let encoded_pol = encode_frame(&bad_pol).unwrap();
        assert_eq!(decode_frame::<PolicyConfig>(&encoded_pol), Err(WireError::CodecError));

        let bad_payload = ExecutionPayloadGloas {
            parent_hash: [0; 32],
            fee_recipient: [0; 20],
            state_root: [0; 32],
            receipts_root: [0; 32],
            logs_bloom: [0; 256],
            prev_randao: [0; 32],
            block_number: 1,
            gas_limit: 1,
            gas_used: 0,
            timestamp: 1,
            extra_data: alloc::vec![],
            base_fee_per_gas: [0; 32],
            block_hash: [0; 32],
            transactions: alloc::vec![alloc::vec![]; MAX_WIRE_TRANSACTIONS_PER_PAYLOAD + 1],
            withdrawals: alloc::vec![],
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: alloc::vec![],
            slot_number: 1,
        };
        let encoded_pl = encode_frame(&bad_payload).unwrap();
        assert_eq!(decode_frame::<ExecutionPayloadGloas>(&encoded_pl), Err(WireError::CodecError));

        let bad_ic = InterchangeData {
            format_version: 5,
            genesis_validators_root: [0; 32],
            data: (0..9)
                .map(|i| InterchangeValidatorData {
                    pubkey: [i as u8; 48],
                    signed_blocks: alloc::vec![
                        InterchangeSignedBlock { slot: 1, signing_root: None };
                        MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR
                    ],
                    signed_attestations: alloc::vec![],
                })
                .collect(),
        };
        let encoded_ic = encode_frame(&bad_ic).unwrap();
        assert_eq!(decode_frame::<InterchangeData>(&encoded_ic), Err(WireError::CodecError));
    }
}
