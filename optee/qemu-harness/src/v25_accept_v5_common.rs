//! Shared DTOs and cryptographic/TEE helpers for V5 QEMU acceptance phases.

mod dto {
    use std::path::{Path, PathBuf};

    use serde::{Deserialize, Serialize};
    use tz_signer_core::crypto::admin_auth::encrypt_pq_envelope;
    use tz_signer_wire::admin_auth_v25::AdminActionV25;
    use tz_signer_wire::commands::IMPORT_KEY_V5_DOMAIN;
    use tz_signer_wire::pq_v25::{Erc8517Role, LeanXmssV25PublicKey, V5Mode};
    use tz_signer_wire::pq_v25_ext::{
        Eip8559ExportResponseV25, Eip8559ImportRequestV25, SignV25Request, ValidatorTargetV25,
    };
    use tz_signer_wire::pq_v25_handover::{
        Eip8559BoardFreezeResponseV25, ImportValidatorV25, SlotHandoverStateV25, V5KeyImportSecret,
    };
    use tz_signer_wire::*;
    use tz_v5::handover::OPTEE_RPMB_V5_PROFILE;

    use crate::tee::{TeeClient, CHAIN_ID, GVR};
    use super::helpers::{
        make_blk_duty, make_hybrid_admin_env_v25, verify_v25_sig, HybridAdmin,
    };
    use crate::v25_accept_v5_ledger::AdminSigLedger;
    use crate::v25_harness::hex_prefixed;

    const BOARD_B_PREINIT_FILE: &str = "v5-board-b-preinit.json";
    const HANDOVER_TRANSFER_FILE: &str = "v5-handover-transfer.json";

    pub const BOARD_A_HANDOVER_SLOT: u8 = 4;
    pub const BOARD_A_HANDOVER_SEED: [u8; 32] = [0x44; 32];
    pub const BOARD_B_SKIP_SLOT_SEED: [u8; 32] = [0x55; 32];
    pub const BOARD_B_PQ_PSK: [u8; 32] = [0x9D; 32];
    pub const BOARD_C_PQ_PSK: [u8; 32] = [0x9E; 32];
    pub const HANDOVER_TARGET_NONCE: [u8; 32] = [0x7E; 32];

    #[derive(Serialize, Deserialize)]
    pub struct BoardBPreinitState {
        pub init_id_b: [u8; 32],
        pub device_attest_pk_b: [u8; 32],
        pub import_x25519_pk_b: [u8; 32],
        pub admins: Vec<HybridAdmin>,
        pub board_b_admin_ed_pks: Vec<[u8; 32]>,
        pub board_b_admin_xmss_pks: Vec<Vec<u8>>,
        pub sig_ledger: AdminSigLedger,
    }

    #[derive(Serialize, Deserialize)]
    pub struct HandoverTransferBundle {
        pub device_attest_pk_a: [u8; 32],
        pub import_x25519_pk_a: [u8; 32],
        pub device_attest_pk_b: [u8; 32],
        pub init_id_b: [u8; 32],
        pub target_nonce: [u8; 32],
        pub device_attest_pk_c: Option<[u8; 32]>,
        pub xmss_seed: [u8; 32],
        pub xmss_pk: Vec<u8>,
        pub frozen_export: Eip8559ExportResponseV25,
        pub board_a_admin_ed_pks: Vec<[u8; 32]>,
        pub board_a_admin_xmss_pks: Vec<Vec<u8>>,
        pub board_b_admin_ed_pks: Vec<[u8; 32]>,
        pub board_b_admin_xmss_pks: Vec<Vec<u8>>,
        pub board_c_admin_ed_pks: Vec<[u8; 32]>,
        pub board_c_admin_xmss_pks: Vec<Vec<u8>>,
        pub sig_ledger: AdminSigLedger,
    }

    #[derive(Serialize, Deserialize)]
    pub struct BoardBState {
        pub device_attest_pk_a: [u8; 32],
        pub device_attest_pk_b: [u8; 32],
        pub import_x25519_pk_b: [u8; 32],
        pub slot0_xmss_pk: Vec<u8>,
        pub slot1_xmss_pk: Vec<u8>,
        pub sig_ledger: AdminSigLedger,
    }

    pub fn board_b_preinit_path(state_path: &str) -> PathBuf {
        Path::new(state_path)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(BOARD_B_PREINIT_FILE)
    }

    pub fn transfer_bundle_path(state_path: &str) -> PathBuf {
        Path::new(state_path)
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(HANDOVER_TRANSFER_FILE)
    }

    pub fn sign_blk_req(slot_id: u8, leaf: u32, block_slot: u64, root_byte: u8) -> SignV25Request {
        SignV25Request {
            target: ValidatorTargetV25::Slot(slot_id),
            leaf_index: Some(leaf),
            duty: make_blk_duty(block_slot, root_byte),
            upper_path: None,
        }
    }

    pub fn sign_and_verify_blk(
        tee: &mut TeeClient,
        pk: &LeanXmssV25PublicKey,
        slot_id: u8,
        leaf: u32,
        block_slot: u64,
        root_byte: u8,
    ) {
        let resp = tee
            .sign_single_v25(&sign_blk_req(slot_id, leaf, block_slot, root_byte))
            .unwrap_or_else(|e| panic!("slot {slot_id} leaf {leaf} sign failed: {e:?}"));
        verify_v25_sig(pk, leaf, &resp.signature, &resp.signing_message);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn make_import_validator_env(
        dev_pk: &[u8; 32],
        init_id: &[u8; 32],
        admins: &mut [HybridAdmin],
        quorum: &[usize],
        nonce: u64,
        import_x25519_pk: &[u8; 32],
        pq_psk: &[u8; 32],
        slot_id: u8,
        expected_source_device_pk: Option<[u8; 32]>,
        xmss_seed: [u8; 32],
        eph_seed: [u8; 32],
        ledger: &mut AdminSigLedger,
    ) -> AdminCommandEnvelopeV25 {
        let pt = postcard::to_allocvec(&V5KeyImportSecret {
            xmss_seed,
            bls_sk: None,
            vrf_seed: Some([0x77u8.wrapping_add(slot_id); 32]),
        })
        .expect("encode secret");
        let (eph_pk, ciphertext) = encrypt_pq_envelope(
            IMPORT_KEY_V5_DOMAIN,
            &eph_seed,
            import_x25519_pk,
            pq_psk,
            &pt,
            &GVR,
            CHAIN_ID,
            NetworkClass::Mainnet,
            nonce,
        )
        .expect("encrypt ImportValidatorV25 envelope");
        make_hybrid_admin_env_v25(
            dev_pk,
            init_id,
            admins,
            quorum,
            nonce,
            &AdminActionV25::ImportValidator(ImportValidatorV25 {
                slot_id,
                log_lifetime: 6,
                mode: V5Mode::Orbit,
                role: Erc8517Role::Validator,
                erc8517_account: None,
                expected_source_device_pk,
                ephemeral_x25519_pk: eph_pk,
                ciphertext,
            }),
            ledger,
        )
    }

    pub fn export_to_import_req(
        exp: &Eip8559ExportResponseV25,
        target_slot_id: u8,
        require_verified_tombstone: bool,
    ) -> Eip8559ImportRequestV25 {
        Eip8559ImportRequestV25 {
            format_version: exp.format_version,
            slot_id: target_slot_id,
            genesis_validators_root: exp.genesis_validators_root,
            xmss_pk: exp.xmss_pk.clone(),
            closed_intervals: exp.closed_intervals.clone(),
            highest_block_slot: exp.highest_block_slot,
            highest_source_epoch: exp.highest_source_epoch,
            highest_target_epoch: exp.highest_target_epoch,
            source_revocation_receipt: exp.revocation_receipt,
            transfer_id: exp.transfer_id.unwrap_or([0xA1; 32]),
            frozen: exp.frozen,
            source_init_id: exp.frozen.then_some(exp.source_init_id),
            source_anchor_gen: exp.source_anchor_gen,
            source_manifest_hash: exp.source_manifest_hash,
            source_device_pk: exp.frozen.then_some(exp.source_device_pk),
            handover_attestation_sig: exp.handover_attestation_sig,
            require_verified_tombstone,
            target_nonce: exp.target_nonce,
            signed_blocks: Vec::new(),
            signed_attestations: Vec::new(),
        }
    }

    pub fn slot_handover_state(tee: &mut TeeClient, slot_id: u8) -> SlotHandoverStateV25 {
        tee.status_v25()
            .expect("CMD_STATUS_V25")
            .slots
            .iter()
            .find(|s| s.slot_id == slot_id)
            .expect("slot present in CMD_STATUS_V25")
            .handover_state
    }

    pub fn bundle_to_13059_json(bundle: &Eip8559BoardFreezeResponseV25) -> serde_json::Value {
        let data: Vec<serde_json::Value> = bundle.slots.iter().map(|s| {
            let ranges: Vec<serde_json::Value> = s.closed_intervals.iter()
                .map(|i| serde_json::json!({"first": i.first.to_string(), "last": i.last.to_string()}))
                .collect();
            let blocks: Vec<serde_json::Value> = s.highest_block_slot.into_iter()
                .map(|slot| serde_json::json!({"slot": slot.to_string()})).collect();
            let atts: Vec<serde_json::Value> = s.highest_source_epoch.zip(s.highest_target_epoch).into_iter()
                .map(|(src, tgt)| serde_json::json!({"source_epoch": src.to_string(), "target_epoch": tgt.to_string()})).collect();
            serde_json::json!({
                "pubkey": hex_prefixed(s.xmss_pk.as_bytes()),
                "used_leaf_ranges": ranges,
                "signed_blocks": blocks,
                "signed_attestations": atts,
                "source_frozen": true,
                "handover_attestation": {
                    "attest_schema_version": bundle.attest_schema_version.to_string(),
                    "profile": OPTEE_RPMB_V5_PROFILE,
                    "source_device_id": hex_prefixed(&bundle.source_device_pk),
                    "target_binding": {
                        "target_device_pk": hex_prefixed(&bundle.target_device_pk),
                        "target_nonce": hex_prefixed(&bundle.target_nonce),
                        "transfer_id": hex_prefixed(&bundle.transfer_id),
                    },
                    "revocation_receipt": hex_prefixed(&bundle.revocation_receipt),
                    "evidence": {
                        "source_init_id": hex_prefixed(&bundle.source_init_id),
                        "source_anchor_gen": bundle.source_anchor_gen.to_string(),
                        "source_manifest_hash": hex_prefixed(&bundle.source_manifest_hash),
                        "handover_digest": hex_prefixed(&s.handover_digest),
                        "signature": hex_prefixed(&s.handover_attestation_sig),
                    }
                }
            })
        }).collect();
        serde_json::json!({
            "metadata": {
                "interchange_format_version": "6",
                "genesis_validators_root": hex_prefixed(&bundle.genesis_validators_root),
            },
            "data": data,
        })
    }
}

mod helpers {
    use ed25519_dalek::SigningKey;
    use serde::{Deserialize, Serialize};
    use tz_signer_core::crypto::xmss_v25;
    use tz_signer_core::fork::eip8483::compute_eip8483_pop_message;
    use tz_signer_wire::admin_auth_v25::{AdminActionV25, AdminKeyV25, AdminResponseV25};
    use tz_signer_wire::pq_v25::{
        Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, V25ConsensusDuty, V5Mode,
        ValidatorPubkeyInfoV25, V25_MESSAGE_LEN, V25_SIGNATURE_LEN, V25_UPPER_PATH_LEN,
    };
    use tz_signer_wire::pq_v25_ext::{SignEip8483PopV25, SignV25Request, ValidatorTargetV25};
    use tz_signer_wire::*;

    use crate::att_data;
    use crate::tee::{make_fork_info, TeeClient, CHAIN_ID, GVR};
    pub use crate::v25_accept_v5_ledger::{
        make_hybrid_admin_env_v25, make_hybrid_init_v25_req, make_replayed_xmss_admin_env_v25,
        AdminSigLedger,
    };

    /// Canonical BLS12-381 G1 generator (valid non-zero G1 pubkey for Builder EIP-8483 PoP tests).
    pub const BLS_G1_GEN: Bytes48 = [
        0x97, 0xf1, 0xd3, 0xa7, 0x31, 0x97, 0xd7, 0x94, 0x26, 0x95, 0x63, 0x8c, 0x4f, 0xa9, 0xac, 0x0f,
        0xc3, 0x68, 0x8c, 0x4f, 0x97, 0x74, 0xb9, 0x05, 0xa1, 0x4e, 0x3a, 0x3f, 0x17, 0x1b, 0xac, 0x58,
        0x6c, 0x55, 0xe8, 0x3f, 0xf9, 0x7a, 0x1a, 0xef, 0xfb, 0x3a, 0xf0, 0x0a, 0xdb, 0x22, 0xc6, 0xbb,
    ];

    /// Hybrid PQ (`Ed25519 + leanXMSS v0.25 b=6`) admin identity persisted across cold reboots.
    #[derive(Clone, Serialize, Deserialize)]
    pub struct HybridAdmin {
        pub ed_seed: [u8; 32],
        pub xmss_seed: [u8; 32],
        pub xmss_pk: Vec<u8>,
        pub xmss_cache: Vec<u8>,
        pub next_leaf: u32,
    }

    impl HybridAdmin {
        pub fn generate(ed_seed: [u8; 32], xmss_seed: [u8; 32]) -> Self {
            let (pk, cache) =
                lean_xmss_v25::generate_from_seed_log_lifetime(&xmss_seed, 6).expect("admin b=6 key");
            Self {
                ed_seed,
                xmss_seed,
                xmss_pk: pk.to_bytes().to_vec(),
                xmss_cache: cache,
                next_leaf: 0,
            }
        }

        pub fn ed_signing_key(&self) -> SigningKey {
            SigningKey::from_bytes(&self.ed_seed)
        }

        pub fn xmss_public_key(&self) -> LeanXmssV25PublicKey {
            LeanXmssV25PublicKey::try_from_slice(&self.xmss_pk).expect("40B admin xmss pk")
        }

        pub fn to_admin_key(&self) -> AdminKeyV25 {
            AdminKeyV25 {
                ed25519_pk: self.ed_signing_key().verifying_key().to_bytes(),
                xmss: Some(self.xmss_public_key()),
            }
        }

        pub fn sign_xmss_at(
            &self,
            msg40: &[u8; 40],
            leaf: u32,
            ledger: &mut AdminSigLedger,
        ) -> pq_v25::LeanXmssV25Signature {
            let pk_arr: [u8; pq_v25::V25_PUBLIC_KEY_LEN] =
                self.xmss_pk.as_slice().try_into().expect("40B admin xmss pk");
            ledger.record(&pk_arr, leaf, AdminSigLedger::digest_msg40(msg40));
            xmss_v25::sign_from_seed_cache(
                &self.xmss_seed,
                &self.xmss_public_key(),
                &self.xmss_cache,
                msg40,
                leaf,
            )
            .expect("admin xmss sign")
        }
    }

    #[derive(Serialize, Deserialize)]
    pub struct V5AcceptState {
        pub device_attest_pk: [u8; 32],
        pub init_id: [u8; 32],
        pub admins: Vec<HybridAdmin>,
        pub last_accepted_leaves: Vec<Option<u32>>,
        pub sig_ledger: AdminSigLedger,
        pub v25_nonce: u64,
        pub bls_pk0: Vec<u8>,
        pub xmss_pk0: Vec<u8>,
        pub xmss_pk1: Vec<u8>,
        pub xmss_pk2: Vec<u8>,
        pub ceremony_slot: u8,
        pub ceremony_subchunks: u16,
        pub ceremony_l10_root0: [u8; 20],
        pub ceremony_public_param: [u8; 20],
    }

    pub fn record_accepted_leaves(
        last_accepted: &mut [Option<u32>],
        admins: &[HybridAdmin],
        quorum: &[usize],
    ) {
        for &idx in quorum {
            last_accepted[idx] = Some(admins[idx].next_leaf - 1);
        }
    }

    pub fn make_att_duty(slot: u64, src: u64, tgt: u64, root_byte: u8) -> V25ConsensusDuty {
        V25ConsensusDuty::Attestation {
            fork_info: make_fork_info(),
            attestation: att_data(slot, src, tgt, root_byte),
        }
    }

    pub fn make_blk_duty(block_slot: u64, root_byte: u8) -> V25ConsensusDuty {
        V25ConsensusDuty::BlockProposal {
            fork_info: make_fork_info(),
            header: BeaconBlockHeader {
                slot: block_slot,
                proposer_index: 0,
                parent_root: [0x11; 32],
                state_root: [0x22; 32],
                body_root: [root_byte; 32],
            },
        }
    }

    pub fn make_exit_duty(epoch: u64, validator_index: u64) -> V25ConsensusDuty {
        V25ConsensusDuty::VoluntaryExit {
            fork_info: make_fork_info(),
            voluntary_exit: VoluntaryExit {
                epoch,
                validator_index,
            },
        }
    }

    pub fn verify_v25_sig(
        pk: &LeanXmssV25PublicKey,
        expected_leaf: u32,
        sig: &pq_v25::LeanXmssV25Signature,
        msg: &pq_v25::LeanXmssV25Message,
    ) {
        assert_eq!(sig.as_bytes().len(), V25_SIGNATURE_LEN);
        assert_eq!(sig.try_leaf_index_be().unwrap(), expected_leaf);
        let msg40: [u8; V25_MESSAGE_LEN] = msg.try_to_array().unwrap();
        assert!(
            xmss_v25::verify(pk, &msg40, sig).is_ok(),
            "v25 signature at leaf {expected_leaf} failed reference verification"
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn provision_pruned_slot(
        tee: &mut TeeClient,
        dev_pk: &[u8; 32],
        init_id: &[u8; 32],
        admins: &mut [HybridAdmin],
        quorum: &[usize],
        nonce: &mut u64,
        slot_id: u8,
        log_lifetime: u8,
        mode: V5Mode,
        role: Erc8517Role,
        erc8517_account: Option<u32>,
        pop_leaf: Option<u32>,
        ledger: &mut AdminSigLedger,
    ) -> ValidatorPubkeyInfoV25 {
        *nonce += 1;
        let gen_env = make_hybrid_admin_env_v25(
            dev_pk,
            init_id,
            admins,
            quorum,
            *nonce,
            &AdminActionV25::GenerateValidator(GenerateValidatorRequestV25 {
                slot_id,
                log_lifetime,
                mode,
                role,
                erc8517_account,
            }),
            ledger,
        );
        let info = match tee.admin_v25(&gen_env).expect("GenerateValidator") {
            AdminResponseV25::ValidatorGenerated(i) => i,
            other => panic!("expected ValidatorGenerated for slot {slot_id}, got {other:?}"),
        };
        let pk = info.xmss_pk.clone().expect("40B xmss_pk");
        let bls_pk = info.bls_pk.unwrap_or(BLS_G1_GEN);
        if role == Erc8517Role::Validator {
            let vr = info.vrf_root.expect("Validator slot must derive non-zero vrf_root");
            assert_ne!(vr, [0u8; 40]);
        } else {
            assert!(info.vrf_root.is_none());
        }

        *nonce += 1;
        let pop_env = make_hybrid_admin_env_v25(
            dev_pk,
            init_id,
            admins,
            quorum,
            *nonce,
            &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
                slot_id,
                bls_pk,
                pop_leaf,
                chain_id: CHAIN_ID,
                genesis_validators_root: GVR,
                upper_path: None,
            }),
            ledger,
        );
        let (signed_leaf, pop_sig) = match tee.admin_v25(&pop_env).expect("SignEip8483Pop") {
            AdminResponseV25::Eip8483PopSigned {
                slot_id: sid,
                pop_leaf: pl,
                pq_data,
                pop_message,
                signature,
                ..
            } => {
                assert_eq!(sid, slot_id);
                if let Some(req_leaf) = pop_leaf {
                    assert_eq!(pl, req_leaf);
                }
                if role == Erc8517Role::Validator {
                    assert_eq!(pq_data.as_bytes().len(), 80);
                    assert_eq!(&pq_data.as_bytes()[..40], pk.as_bytes());
                    assert_eq!(&pq_data.as_bytes()[40..80], &info.vrf_root.unwrap());
                } else {
                    assert_eq!(pq_data.as_bytes(), pk.as_bytes());
                }
                let expected_msg = compute_eip8483_pop_message(
                    role,
                    CHAIN_ID,
                    &bls_pk,
                    &pk.try_to_array().unwrap(),
                );
                assert_eq!(pop_message.as_bytes(), &expected_msg);
                verify_v25_sig(&pk, pl, &signature, &pop_message);
                (pl, signature)
            }
            other => panic!("expected Eip8483PopSigned, got {other:?}"),
        };

        *nonce += 1;
        let reg_env = make_hybrid_admin_env_v25(
            dev_pk,
            init_id,
            admins,
            quorum,
            *nonce,
            &AdminActionV25::RegisterValidator {
                validator: info.clone(),
                proof_of_possession: pop_sig,
            },
            ledger,
        );
        assert_eq!(
            tee.admin_v25(&reg_env).expect("RegisterValidator"),
            AdminResponseV25::ValidatorRegistered {
                slot_id,
                pop_leaf: signed_leaf,
            }
        );
        info
    }

    /// Verifies Module 1.1: explicit `upper_path: Some(_)` on a pruned slot (`b != 32`) is rejected
    /// with `InvalidWitness` and **0 DPA strikes** (no lockout DoS), so subsequent valid signing
    /// succeeds immediately without `ResetDpaLockout`.
    pub fn verify_pruned_zero_dpa_strike(
        tee: &mut TeeClient,
        slot_id: u8,
        xmss_pk: &LeanXmssV25PublicKey,
        next_leaf: u32,
        duty: V25ConsensusDuty,
    ) {
        let slot_strikes = |st: &pq_v25_ext::StatusResponseV25| {
            st.slots
                .iter()
                .find(|s| s.slot_id == slot_id)
                .expect("slot present in CMD_STATUS_V25")
                .dpa_strikes
        };
        let pre = tee.status_v25().expect("pre-DPA status");
        assert_eq!(slot_strikes(&pre), 0);

        let bad_upper = Some(vec![[0xA5; 20]; V25_UPPER_PATH_LEN]);
        for _ in 0..3 {
            assert_eq!(
                tee.sign_single_v25(&SignV25Request {
                    target: ValidatorTargetV25::Slot(slot_id),
                    leaf_index: Some(next_leaf),
                    duty: duty.clone(),
                    upper_path: bad_upper.clone(),
                }),
                Err(TaError::InvalidWitness)
            );
            let st = tee.status_v25().expect("post-probe CMD_STATUS_V25");
            assert_eq!(slot_strikes(&st), 0);
            assert_eq!(st.manifest_gen, pre.manifest_gen);
        }
        let compat: StatusResponse = tee
            .call_empty(CMD_GET_STATUS, 8192)
            .expect("CMD_GET_STATUS locked_dpa_count check");
        assert_eq!(compat.locked_dpa_count, 0);

        let ok = tee
            .sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(slot_id),
                leaf_index: Some(next_leaf),
                duty,
                upper_path: None,
            })
            .expect("valid sign on pruned slot must succeed immediately");
        assert_eq!(ok.leaf_index, next_leaf);
        verify_v25_sig(xmss_pk, next_leaf, &ok.signature, &ok.signing_message);
    }
}

pub use dto::*;
pub use helpers::*;
