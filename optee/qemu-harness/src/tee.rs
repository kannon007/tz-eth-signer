use ed25519_dalek::{Signer as _, SigningKey};
use optee_teec::{Context, Operation, ParamNone, ParamTmpRef, Session, Uuid};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tz_signer_core::crypto::admin_auth;
use tz_signer_wire::*;

pub const GVR: Root = [0x11; 32];
pub const FORK_VER: Version = [0x01, 0x00, 0x00, 0x00];
pub const CHAIN_ID: u64 = 1;
pub const PQ_PSK: Bytes32 = [0x77; 32];

pub fn make_fork_info() -> ForkInfo {
    ForkInfo {
        fork: Fork {
            previous_version: FORK_VER,
            current_version: FORK_VER,
            epoch: 0,
        },
        genesis_validators_root: GVR,
    }
}

pub fn signing_ctx() -> tz_signer_core::fork::SigningContext {
    tz_signer_core::fork::SigningContext {
        preset: NetworkPreset::Mainnet,
        genesis_fork_version: FORK_VER,
        capella_fork_version: Some([0x03, 0, 0, 0]),
    }
}

pub fn admin_keys() -> [SigningKey; 3] {
    [
        SigningKey::from_bytes(&[0x51; 32]),
        SigningKey::from_bytes(&[0x52; 32]),
        SigningKey::from_bytes(&[0x53; 32]),
    ]
}

pub fn make_admin_env(
    signers: &[(u8, &SigningKey)],
    nonce: u64,
    action: &AdminAction,
) -> AdminCommandEnvelope {
    let raw_action = postcard::to_allocvec(action).expect("encode admin action");
    let digest = admin_auth::compute_admin_signing_digest(
        &GVR,
        CHAIN_ID,
        NetworkClass::Mainnet,
        nonce,
        &raw_action,
    );
    let signatures = signers
        .iter()
        .map(|&(idx, sk)| AdminSignature {
            signer_index: idx,
            ed25519_sig: sk.sign(&digest).to_bytes(),
            xmss_sig: None,
        })
        .collect();
    AdminCommandEnvelope {
        nonce,
        raw_action,
        signatures,
    }
}

/// Real `/dev/tee0` OP-TEE session client targeting `TZ_SIGNER_TA_UUID`.
pub struct TeeClient {
    session: Session,
}

impl TeeClient {
    pub fn try_open() -> Result<Self, optee_teec::ErrorKind> {
        let mut ctx = Context::new().map_err(|e| e.kind())?;
        let uuid = Uuid::parse_str(TZ_SIGNER_TA_UUID).expect("parse TA UUID");
        let session = ctx.open_session(uuid).map_err(|e| e.kind())?;
        Ok(Self { session })
    }

    pub fn open() -> Self {
        Self::try_open().expect("TEEC_OpenSession(tz-signer-ta)")
    }

    pub fn invoke_raw_checked(
        &mut self,
        cmd_id: u32,
        input: &[u8],
        out_cap: usize,
    ) -> Result<Vec<u8>, optee_teec::ErrorKind> {
        let mut out_buf = vec![0u8; out_cap];
        let p0 = ParamTmpRef::new_input(input);
        let p1 = ParamTmpRef::new_output(&mut out_buf);
        let mut op = Operation::new(0, p0, p1, ParamNone, ParamNone);
        self.session
            .invoke_command(cmd_id, &mut op)
            .map_err(|e| e.kind())?;
        let n = op.parameters().1.updated_size();
        out_buf.truncate(n);
        Ok(out_buf)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn invoke_cmd_raw(
        &mut self,
        cmd_id: u32,
        input: &[u8],
        out_cap: usize,
    ) -> Result<Vec<u8>, optee_teec::ErrorKind> {
        self.invoke_raw_checked(cmd_id, input, out_cap)
    }

    pub fn invoke_raw(&mut self, cmd_id: u32, input: &[u8], out_cap: usize) -> Vec<u8> {
        self.invoke_raw_checked(cmd_id, input, out_cap)
            .unwrap_or_else(|e| panic!("TEEC_InvokeCommand(0x{cmd_id:04x}) failed: {e:?}"))
    }

    pub fn call<Req: Serialize, Resp: DeserializeOwned>(
        &mut self,
        cmd_id: u32,
        req: &Req,
        out_cap: usize,
    ) -> Result<Resp, TaError> {
        let frame = encode_frame(req).expect("encode_frame");
        let out = self.invoke_raw(cmd_id, &frame, out_cap);
        match decode_frame::<TaResult<Resp>>(&out).expect("decode_frame") {
            TaResult::Ok(v) => Ok(v),
            TaResult::Err(e) => Err(e),
        }
    }

    pub fn call_empty<Resp: DeserializeOwned>(
        &mut self,
        cmd_id: u32,
        out_cap: usize,
    ) -> Result<Resp, TaError> {
        let out = self.invoke_raw(cmd_id, &[], out_cap);
        match decode_frame::<TaResult<Resp>>(&out).expect("decode_frame") {
            TaResult::Ok(v) => Ok(v),
            TaResult::Err(e) => Err(e),
        }
    }

    #[cfg(feature = "experimental-suites")]
    pub fn probe_v25_cmd_rejected(&mut self, cmd_id: u32) -> TaError {
        let out = self
            .invoke_cmd_raw(cmd_id, &[0xFF, 0x00], 8192)
            .unwrap_or_else(|e| panic!("TEEC_InvokeCommand(0x{cmd_id:04x}) transport err: {e:?}"));
        match decode_frame::<TaResult<()>>(&out) {
            Ok(TaResult::Err(e)) if matches!(e, TaError::InvalidScheme | TaError::InvalidFrame) => {
                e
            }
            other => panic!(
                "v25 gate violation: cmd 0x{cmd_id:04x} did not fail closed with InvalidScheme/InvalidFrame (got {other:?})"
            ),
        }
    }

    #[cfg(feature = "experimental-suites")]
    pub fn init_v25(&mut self, req: &InitRequestV25) -> Result<InitResponseV25, TaError> {
        self.call(CMD_INIT_V25, req, 4096)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn admin_v25(
        &mut self,
        env: &AdminCommandEnvelopeV25,
    ) -> Result<pq_v25::AdminResponseV25, TaError> {
        self.call(CMD_ADMIN_V25, env, 64 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn generate_validator_v25_cmd(
        &mut self,
        env: &AdminCommandEnvelopeV25,
    ) -> Result<pq_v25::AdminResponseV25, TaError> {
        self.call(CMD_GENERATE_VALIDATOR_V25, env, 16 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn get_pubkeys_v25(&mut self) -> Result<pq_v25::GetPubkeysResponseV25, TaError> {
        self.call_empty(CMD_GET_PUBKEYS_V25, 16 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn sign_single_v25(
        &mut self,
        req: &pq_v25_ext::SignV25Request,
    ) -> Result<pq_v25_ext::SignV25Response, TaError> {
        self.call(CMD_SIGN_V25, req, 16 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn sign_v25(
        &mut self,
        req: &pq_v25::SignBatchRequestV25,
    ) -> Result<pq_v25::SignBatchResponseV25, TaError> {
        self.call(CMD_SIGN_BATCH_V25, req, 64 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn eip8559_export_v25(
        &mut self,
        env: &AdminCommandEnvelopeV25,
    ) -> Result<pq_v25_ext::Eip8559ExportResponseV25, TaError> {
        self.call(CMD_EIP8559_EXPORT_V25, env, 8 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn eip8559_import_v25(
        &mut self,
        env: &AdminCommandEnvelopeV25,
    ) -> Result<pq_v25_ext::Eip8559ImportResponseV25, TaError> {
        self.call(CMD_EIP8559_IMPORT_V25, env, 4 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn commit_v25_production_chunk(
        &mut self,
        slot_id: ValidatorSlotId,
        chunk_index: u32,
        finalize: bool,
    ) -> Result<pq_v25::FinalizeTreeResponseV25, TaError> {
        self.call(
            CMD_FINALIZE_TREE_V25,
            &pq_v25::FinalizeTreeRequestV25 {
                slot_id,
                chunk_index,
                finalize,
                subchunk_index: None,
            },
            8 * 1024,
        )
    }

    #[cfg(feature = "experimental-suites")]
    pub fn commit_v25_production_subchunk(
        &mut self,
        slot_id: ValidatorSlotId,
        chunk_index: u32,
        subchunk_index: u16,
    ) -> Result<pq_v25::FinalizeTreeResponseV25, TaError> {
        self.call(
            CMD_FINALIZE_TREE_V25,
            &pq_v25::FinalizeTreeRequestV25 {
                slot_id,
                chunk_index,
                finalize: false,
                subchunk_index: Some(subchunk_index),
            },
            8 * 1024,
        )
    }

    #[cfg(feature = "experimental-suites")]
    pub fn status_v25(&mut self) -> Result<pq_v25_ext::StatusResponseV25, TaError> {
        self.call_empty(CMD_STATUS_V25, 16 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn finalize_batch_v25(
        &mut self,
        req: &pq_v25::FinalizeBatchRequestV25,
    ) -> Result<pq_v25::FinalizeBatchResponseV25, TaError> {
        self.call(CMD_FINALIZE_BATCH_V25, req, 4096)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn export_level10_roots_v25(
        &mut self,
        req: &pq_v25::ExportLevel10RootsRequestV25,
    ) -> Result<pq_v25::ExportLevel10RootsResponseV25, TaError> {
        self.call(CMD_EXPORT_LEVEL10_ROOTS_V25, req, 4096)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn get_frozen_bundle_v25(
        &mut self,
    ) -> Result<pq_v25_handover::Eip8559BoardFreezeResponseV25, TaError> {
        self.call_empty(CMD_GET_FROZEN_BUNDLE_V25, 64 * 1024)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn reveal_vrf_v25(
        &mut self,
        req: &pq_v25_vrf::RevealVrfRequestV25,
    ) -> Result<pq_v25_vrf::RevealVrfResponseV25, TaError> {
        self.call(CMD_REVEAL_VRF_V25, req, 4096)
    }

    #[cfg(feature = "experimental-suites")]
    pub fn export_vrf_level10_roots_v25(
        &mut self,
        req: &pq_v25_vrf::ExportVrfLevel10RootsRequestV25,
    ) -> Result<pq_v25_vrf::ExportVrfLevel10RootsResponseV25, TaError> {
        self.call(CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, req, 4096)
    }
}
