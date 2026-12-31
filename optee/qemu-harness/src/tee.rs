use std::time::Instant;

use ed25519_dalek::{Signer as _, SigningKey};
use optee_teec::{Context, Operation, ParamNone, ParamTmpRef, Session, Uuid};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tz_signer_core::crypto::{admin_auth, vrf, xmss};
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
        self.call(CMD_ADMIN_V25, env, 16 * 1024)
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
        self.call_empty(CMD_GET_FROZEN_BUNDLE_V25, 32 * 1024)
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

/// Real AArch64 randomizer grinder over default-available `#![no_std]` Keccak-256 sponge.
pub fn host_grind_c(pp: &[u8; 16], leaf_index: u32, msg: &Bytes32, base: [u8; 16]) -> u32 {
    let base_u128 = u128::from_le_bytes(base);
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&leaf_index.to_le_bytes());
    addr[7] = 12;
    let mut input = [0u8; 80];
    input[0..16].copy_from_slice(pp);
    input[16..32].copy_from_slice(&addr);
    input[32..64].copy_from_slice(msg);
    for c in 0u64..(1 << 24) {
        let value = base_u128.wrapping_add(u128::from(c)).to_le_bytes();
        input[64..80].copy_from_slice(&value);
        let digest = tz_signer_core::crypto::keccak_sponge::hash(&input);
        let d = u128::from_le_bytes(digest[..16].try_into().unwrap());
        if xmss::is_codeword(d) {
            return c as u32;
        }
    }
    C_OFFSET_TA_FALLBACK
}

/// Exports 64 × 1,024-leaf XMSS chunks from S-EL0 via `CMD_EXPORT_PUBLIC_LEAVES`, builds the
/// flat binary-heap Merkle tree, and returns `(heap, chunk_roots, chunk_macs, max_chunk_ms)`.
pub fn export_xmss_tree(
    tee: &mut TeeClient,
    slot_id: ValidatorSlotId,
    kind: LeafExportKind,
    pp: &[u8; 16],
) -> (Vec<[u8; 16]>, ChunkRoots16, ChunkDigests32, f64) {
    let (layer, base_leaf) = match kind {
        LeafExportKind::Top => (1usize, 0u32),
        LeafExportKind::Bottom { tree_idx } => (0usize, u32::from(tree_idx) << 16),
        LeafExportKind::Vrf { .. } => unreachable!(),
    };
    let mut leaves = vec![[0u8; 16]; 65_536];
    let mut roots = [[0u8; 16]; 64];
    let mut macs = [[0u8; 32]; 64];
    let mut max_chunk_ms = 0.0f64;
    for c in 0..64u32 {
        let t0 = Instant::now();
        let resp: ExportLeavesResponse = tee
            .call(
                CMD_EXPORT_PUBLIC_LEAVES,
                &ExportLeavesRequest {
                    slot_id,
                    kind,
                    start: c * 1024,
                    count: 1024,
                },
                64 * 1024,
            )
            .expect("CMD_EXPORT_PUBLIC_LEAVES XMSS");
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        if dt > max_chunk_ms {
            max_chunk_ms = dt;
        }
        assert_eq!(resp.leaf_size, 16);
        assert_eq!(resp.leaves_bytes.len(), 1024 * 16);
        for i in 0..1024usize {
            leaves[(c as usize) * 1024 + i]
                .copy_from_slice(&resp.leaves_bytes[i * 16..(i + 1) * 16]);
        }
        roots[c as usize].copy_from_slice(resp.chunk_root.as_ref().unwrap());
        macs[c as usize] = resp.chunk_mac.unwrap();
    }
    let mut heap = vec![[0u8; 16]; 131_072];
    heap[65_536..].copy_from_slice(&leaves);
    for level in 1..=16usize {
        let lvl_start = 1usize << (16 - level);
        for p in 0..lvl_start {
            let idx = lvl_start + p;
            let j = (base_leaf >> level) + p as u32;
            heap[idx] = xmss::merkle_node(pp, layer, level, j, &heap[2 * idx], &heap[2 * idx + 1]);
        }
    }
    (heap, ChunkRoots16(roots), ChunkDigests32(macs), max_chunk_ms)
}

pub fn heap_path_16(heap: &[[u8; 16]], local_k: usize) -> [[u8; 16]; 16] {
    let mut path = [[0u8; 16]; 16];
    for (l, s) in path.iter_mut().enumerate() {
        *s = heap[((65_536 + local_k) >> l) ^ 1];
    }
    path
}

pub fn export_vrf_tree(
    tee: &mut TeeClient,
    slot_id: ValidatorSlotId,
    chunk_idx: u64,
) -> (Vec<Bytes32>, ChunkDigests32, ChunkDigests32, f64) {
    let base_slot = chunk_idx * VRF_SLOTS_PER_CHUNK;
    let mut leaves = vec![[0u8; 32]; 65_536];
    let mut roots = [[0u8; 32]; 64];
    let mut macs = [[0u8; 32]; 64];
    let mut max_chunk_ms = 0.0f64;
    for c in 0..64u32 {
        let t0 = Instant::now();
        let resp: ExportLeavesResponse = tee
            .call(
                CMD_EXPORT_PUBLIC_LEAVES,
                &ExportLeavesRequest {
                    slot_id,
                    kind: LeafExportKind::Vrf { chunk_idx },
                    start: c * 1024,
                    count: 1024,
                },
                64 * 1024,
            )
            .expect("CMD_EXPORT_PUBLIC_LEAVES VRF");
        let dt = t0.elapsed().as_secs_f64() * 1000.0;
        if dt > max_chunk_ms {
            max_chunk_ms = dt;
        }
        assert_eq!(resp.leaf_size, 32);
        assert_eq!(resp.leaves_bytes.len(), 1024 * 32);
        for i in 0..1024usize {
            leaves[(c as usize) * 1024 + i]
                .copy_from_slice(&resp.leaves_bytes[i * 32..(i + 1) * 32]);
        }
        roots[c as usize].copy_from_slice(resp.chunk_root.as_ref().unwrap());
        macs[c as usize] = resp.chunk_mac.unwrap();
    }
    let mut heap = vec![[0u8; 32]; 131_072];
    heap[65_536..].copy_from_slice(&leaves);
    for level in 1..=16usize {
        let lvl_start = 1usize << (16 - level);
        for p in 0..lvl_start {
            let idx = lvl_start + p;
            let global_idx = (base_slot >> level) + p as u64;
            heap[idx] = vrf::vrf_node(level as u8, global_idx, &heap[2 * idx], &heap[2 * idx + 1]);
        }
    }
    (heap, ChunkDigests32(roots), ChunkDigests32(macs), max_chunk_ms)
}

pub fn heap_path_32(heap: &[Bytes32], local_k: usize) -> [Bytes32; 16] {
    let mut path = [[0u8; 32]; 16];
    for (l, s) in path.iter_mut().enumerate() {
        *s = heap[((65_536 + local_k) >> l) ^ 1];
    }
    path
}
