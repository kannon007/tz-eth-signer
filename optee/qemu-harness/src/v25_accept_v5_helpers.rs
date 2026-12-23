use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use tz_signer_core::crypto::admin_auth_v25::{
    compute_admin_signing_digest_v5, compute_init_id_v5_for_request, init_v25_xmss_message,
};
use tz_signer_core::crypto::xmss_v25;
use tz_signer_core::fork::eip8483::compute_eip8483_v5_pop_message;
use tz_signer_wire::admin_auth_v25::{
    AdminActionV25, AdminCommandEnvelopeV25, AdminKeyV25, AdminPolicyV25, AdminResponseV25,
    AdminSignatureV25, InitRequestV25, InitStageV25,
};
use tz_signer_wire::pq_v25::{
    Erc8517Role, GenerateValidatorRequestV25, LeanXmssV25PublicKey, V25ConsensusDuty, V5Mode,
    ValidatorPubkeyInfoV25, V25_MESSAGE_LEN, V25_SIGNATURE_LEN, V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_ext::{
    Eip8483PqDataV25, ResetDpaLockoutV25, SignEip8483PopV25, SignV25Request, ValidatorTargetV25,
};
use tz_signer_wire::*;

use crate::att_data;
use crate::tee::{make_fork_info, TeeClient, CHAIN_ID, FORK_VER, GVR};
use crate::v25_harness::default_v25_policy;

pub const CONTRACT_DOMAIN: Bytes32 = [0x5A; 32];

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

    pub fn sign_xmss_at(&self, msg40: &[u8; 40], leaf: u32) -> pq_v25::LeanXmssV25Signature {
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
    pub admins: Vec<HybridAdmin>,
    pub last_accepted_leaves: Vec<Option<u32>>,
    pub v25_nonce: u64,
    pub bls_pk0: Vec<u8>,
    pub xmss_pk0: Vec<u8>,
    pub xmss_pk1: Vec<u8>,
    pub xmss_pk2: Vec<u8>,
    pub ceremony_slot: u8,
    pub ceremony_subchunks: u16,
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

pub fn make_hybrid_admins() -> Vec<HybridAdmin> {
    vec![
        HybridAdmin::generate([0x61; 32], [0x71; 32]),
        HybridAdmin::generate([0x62; 32], [0x72; 32]),
        HybridAdmin::generate([0x63; 32], [0x73; 32]),
    ]
}

pub fn make_hybrid_init_v25_req(
    admins: &mut [HybridAdmin],
    quorum_indices: &[usize],
    mode: V5Mode,
    max_epoch: u64,
    stage: InitStageV25,
    expected_init_id: Option<[u8; 32]>,
    advance_leaves: bool,
) -> InitRequestV25 {
    let admin_policy = AdminPolicyV25 {
        threshold: quorum_indices.len() as u8,
        signers: admins.iter().map(HybridAdmin::to_admin_key).collect(),
    };
    let mut req = InitRequestV25 {
        genesis_validators_root: GVR,
        genesis_fork_version: FORK_VER,
        chain_id: CHAIN_ID,
        network_class: NetworkClass::Mainnet,
        slots_per_epoch: 32,
        mode,
        epoch_lease: EpochLease {
            min_epoch: 0,
            max_epoch,
        },
        admin_policy,
        policy: default_v25_policy(),
        stage,
        expected_init_id,
        admin_signatures: Vec::new(),
        pq_psk: None,
    };
    let init_id = compute_init_id_v5_for_request(&req).expect("compute TZ-INIT-ID-V5");
    let xmss_msg = init_v25_xmss_message(&init_id);
    for &idx in quorum_indices {
        let leaf = admins[idx].next_leaf;
        let ed_sig = admins[idx].ed_signing_key().sign(&init_id).to_bytes();
        let xmss_sig = admins[idx].sign_xmss_at(&xmss_msg, leaf);
        req.admin_signatures.push(AdminSignatureV25 {
            signer_index: idx as u8,
            ed25519_sig: ed_sig,
            xmss_sig: Some(xmss_sig),
        });
        if advance_leaves {
            admins[idx].next_leaf = leaf + 1;
        }
    }
    req
}

pub fn make_hybrid_admin_env_v25(
    admins: &mut [HybridAdmin],
    quorum_indices: &[usize],
    nonce: u64,
    action: &AdminActionV25,
) -> AdminCommandEnvelopeV25 {
    let raw_action = postcard::to_allocvec(action).expect("encode v25 admin action");
    let digest = compute_admin_signing_digest_v5(
        &GVR,
        CHAIN_ID,
        NetworkClass::Mainnet,
        nonce,
        &raw_action,
    );
    let mut msg40 = [0u8; 40];
    msg40[..32].copy_from_slice(&digest);
    msg40[32..].copy_from_slice(&nonce.to_be_bytes());
    let mut signatures = Vec::with_capacity(quorum_indices.len());
    for &idx in quorum_indices {
        let leaf = admins[idx].next_leaf;
        let ed_sig = admins[idx].ed_signing_key().sign(&digest).to_bytes();
        let xmss_sig = admins[idx].sign_xmss_at(&msg40, leaf);
        signatures.push(AdminSignatureV25 {
            signer_index: idx as u8,
            ed25519_sig: ed_sig,
            xmss_sig: Some(xmss_sig),
        });
        admins[idx].next_leaf = leaf + 1;
    }
    AdminCommandEnvelopeV25 {
        nonce,
        raw_action,
        signatures,
    }
}

pub fn make_pq_data(role: Erc8517Role, pk: &LeanXmssV25PublicKey) -> Eip8483PqDataV25 {
    let mut bytes = pk.as_bytes().to_vec();
    if role == Erc8517Role::Validator {
        bytes.extend_from_slice(&[0xD1; 40]);
    }
    Eip8483PqDataV25::try_from_slice(role, &bytes).expect("valid pq_data")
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
        block_slot,
        block_root: [root_byte; 32],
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
    admins: &mut [HybridAdmin],
    quorum: &[usize],
    nonce: &mut u64,
    slot_id: u8,
    log_lifetime: u8,
    mode: V5Mode,
    role: Erc8517Role,
    erc8517_account: Option<u32>,
    pop_leaf: Option<u32>,
) -> ValidatorPubkeyInfoV25 {
    *nonce += 1;
    let gen_env = make_hybrid_admin_env_v25(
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
    );
    let info = match tee.admin_v25(&gen_env).expect("GenerateValidator") {
        AdminResponseV25::ValidatorGenerated(i) => i,
        other => panic!("expected ValidatorGenerated for slot {slot_id}, got {other:?}"),
    };
    let pk = info.xmss_pk.clone().expect("40B xmss_pk");
    let pq_data = make_pq_data(role, &pk);

    *nonce += 1;
    let pop_env = make_hybrid_admin_env_v25(
        admins,
        quorum,
        *nonce,
        &AdminActionV25::SignEip8483Pop(SignEip8483PopV25 {
            slot_id,
            role,
            pq_data: pq_data.clone(),
            pop_leaf,
            chain_id: CHAIN_ID,
            genesis_validators_root: GVR,
            contract_domain: CONTRACT_DOMAIN,
            bls_pk: info.bls_pk,
            erc8517_account,
            upper_path: None,
        }),
    );
    let (signed_leaf, pop_sig) = match tee.admin_v25(&pop_env).expect("SignEip8483Pop") {
        AdminResponseV25::Eip8483PopSigned {
            slot_id: sid,
            pop_leaf: pl,
            pop_message,
            signature,
            ..
        } => {
            assert_eq!(sid, slot_id);
            if let Some(req_leaf) = pop_leaf {
                assert_eq!(pl, req_leaf);
            }
            let expected_msg = compute_eip8483_v5_pop_message(
                &GVR,
                CHAIN_ID,
                &CONTRACT_DOMAIN,
                slot_id,
                role,
                pq_data.as_bytes(),
                info.bls_pk.as_ref(),
                erc8517_account,
            );
            assert_eq!(pop_message.as_bytes(), &expected_msg);
            verify_v25_sig(&pk, pl, &signature, &pop_message);
            (pl, signature)
        }
        other => panic!("expected Eip8483PopSigned, got {other:?}"),
    };

    *nonce += 1;
    let reg_env = make_hybrid_admin_env_v25(
        admins,
        quorum,
        *nonce,
        &AdminActionV25::RegisterValidator {
            validator: info.clone(),
            proof_of_possession: pop_sig,
        },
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

/// Real 3-strike DPA lockout on a pruned slot (`0 -> 1 -> 2 -> 3`, persisted via `Anchor_v5`),
/// 4th valid call rejected with `ValidatorLockedDpa`, M-of-N `ResetDpaLockout` recovery, and
/// 5th valid call verified with `lean_xmss_v25::verify`.
#[allow(clippy::too_many_arguments)]
pub fn verify_pruned_3strike_dpa_and_recovery(
    tee: &mut TeeClient,
    admins: &mut [HybridAdmin],
    quorum: &[usize],
    nonce: &mut u64,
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
    assert_eq!(slot_strikes(&tee.status_v25().expect("pre-DPA status")), 0);

    // Strikes 1..=3: explicitly supplied invalid upper_path on pruned slot commits DPA strikes.
    let bad_upper = Some(vec![[0xA5; 20]; V25_UPPER_PATH_LEN]);
    for expected in 1..=3u8 {
        assert_eq!(
            tee.sign_single_v25(&SignV25Request {
                target: ValidatorTargetV25::Slot(slot_id),
                leaf_index: Some(next_leaf),
                duty: duty.clone(),
                upper_path: bad_upper.clone(),
            }),
            Err(TaError::InvalidWitness)
        );
        let st = tee.status_v25().expect("post-strike CMD_STATUS_V25");
        assert_eq!(slot_strikes(&st), expected);
    }
    let locked_compat: StatusResponse = tee
        .call_empty(CMD_GET_STATUS, 8192)
        .expect("CMD_GET_STATUS locked_dpa_count check");
    assert_eq!(locked_compat.locked_dpa_count, 1);

    // 4th call with a VALID request MUST be rejected with ValidatorLockedDpa (leaf not burned).
    assert_eq!(
        tee.sign_single_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(slot_id),
            leaf_index: Some(next_leaf),
            duty: duty.clone(),
            upper_path: None,
        }),
        Err(TaError::ValidatorLockedDpa)
    );

    // Hybrid PQ M-of-N admin invokes ResetDpaLockout -> strikes == 0, locked_dpa == false.
    *nonce += 1;
    let dpa_env = make_hybrid_admin_env_v25(
        admins,
        quorum,
        *nonce,
        &AdminActionV25::ResetDpaLockout(ResetDpaLockoutV25 { slot_id }),
    );
    assert_eq!(
        tee.admin_v25(&dpa_env).expect("ResetDpaLockout"),
        AdminResponseV25::DpaLockoutReset { slot_id }
    );
    assert_eq!(slot_strikes(&tee.status_v25().expect("post-reset status")), 0);
    let unlocked_compat: StatusResponse = tee
        .call_empty(CMD_GET_STATUS, 8192)
        .expect("CMD_GET_STATUS post-reset locked_dpa_count check");
    assert_eq!(unlocked_compat.locked_dpa_count, 0);

    // 5th call with the VALID request SUCCEEDS and produces a verified leanXMSS v0.25 signature.
    let recovered = tee
        .sign_single_v25(&SignV25Request {
            target: ValidatorTargetV25::Slot(slot_id),
            leaf_index: Some(next_leaf),
            duty,
            upper_path: None,
        })
        .expect("post-ResetDpaLockout valid sign must succeed");
    assert_eq!(recovered.leaf_index, next_leaf);
    verify_v25_sig(xmss_pk, next_leaf, &recovered.signature, &recovered.signing_message);
}
