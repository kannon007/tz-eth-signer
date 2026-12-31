//! Normal World <-> Secure World OP-TEE transport abstraction (`TeeTransport`),
//! Linux `/dev/tee0` (`libteec` / `optee-teec`) backend, and in-process `SignerEngine` backend.

use std::fmt;
use std::sync::Mutex;

use serde::de::DeserializeOwned;
use serde::Serialize;
use tz_signer_core::{EntropySource, MonotonicClock, SecureStorage, SignerEngine};
use tz_signer_wire::{
    decode_frame, encode_frame, TaError, TaResult, CMD_ADMIN, CMD_DERIVE_R0,
    CMD_EXPORT_PUBLIC_LEAVES, CMD_FINALIZE_TREE, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT,
    CMD_SIGN_BATCH, MAX_WIRE_MESSAGE_SIZE, TZ_SIGNER_TA_UUID,
};
#[cfg(feature = "experimental-suites")]
use tz_signer_wire::{
    CMD_ADMIN_V25, CMD_EIP8559_EXPORT_V25, CMD_EIP8559_IMPORT_V25, CMD_EXPORT_LEVEL10_ROOTS_V25,
    CMD_EXPORT_VRF_LEVEL10_ROOTS_V25, CMD_FINALIZE_BATCH_V25, CMD_FINALIZE_TREE_V25,
    CMD_GENERATE_VALIDATOR_V25, CMD_GET_FROZEN_BUNDLE_V25, CMD_GET_PUBKEYS_V25, CMD_INIT_V25,
    CMD_REVEAL_VRF_V25, CMD_SIGN_BATCH_V25, CMD_SIGN_V25, CMD_STATUS_V25,
};
use zeroize::Zeroizing;

/// Canonical OP-TEE Trusted Application UUID for `tz-signer-ta`.
pub const DEFAULT_TA_UUID: &str = TZ_SIGNER_TA_UUID;

#[derive(Debug, Clone)]
pub struct TeeError(pub String);

impl fmt::Display for TeeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TEE error: {}", self.0)
    }
}

impl std::error::Error for TeeError {}

/// Transport-agnostic SMC command invocation interface to Secure World `tz-signer-ta`.
pub trait TeeTransport: Send + Sync {
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError>;
}

/// Returns `true` ONLY for strictly read-only SMC commands safe to retry on `ShortBuffer`.
pub const fn is_read_only_cmd(cmd_id: u32) -> bool {
    match cmd_id {
        CMD_GET_STATUS | CMD_GET_PUBKEYS | CMD_EXPORT_PUBLIC_LEAVES | CMD_DERIVE_R0 => true,
        #[cfg(feature = "experimental-suites")]
        CMD_STATUS_V25
        | CMD_GET_PUBKEYS_V25
        | CMD_EXPORT_LEVEL10_ROOTS_V25
        | CMD_GET_FROZEN_BUNDLE_V25
        | CMD_REVEAL_VRF_V25
        | CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 => true,
        _ => false,
    }
}

/// Output buffer capacity per canonical V4/V25 SMC command (generously sized to prevent
/// `TEE_ERROR_SHORT_BUFFER` on worst-case 64-item XMSS batches, 4,096-slot pubkey lists,
/// 1,024-leaf VRF exports, and encrypted backups).
pub const fn output_capacity_for_cmd(cmd_id: u32) -> usize {
    match cmd_id {
        CMD_INIT => 8 * 1024,
        CMD_GET_STATUS => 32 * 1024,
        CMD_GET_PUBKEYS => MAX_WIRE_MESSAGE_SIZE,
        CMD_ADMIN => 1024 * 1024,
        CMD_EXPORT_PUBLIC_LEAVES => 64 * 1024,
        CMD_DERIVE_R0 => 16 * 1024,
        CMD_SIGN_BATCH => 256 * 1024,
        CMD_FINALIZE_TREE => 16 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_INIT_V25 => 8 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_ADMIN_V25 => 64 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_GET_PUBKEYS_V25 => MAX_WIRE_MESSAGE_SIZE,
        #[cfg(feature = "experimental-suites")]
        CMD_STATUS_V25 => 16 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_GENERATE_VALIDATOR_V25 => 16 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_FINALIZE_TREE_V25 => 16 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_FINALIZE_BATCH_V25 => 16 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_SIGN_BATCH_V25 => 256 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_SIGN_V25 => 16 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_EIP8559_EXPORT_V25 => 16 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_EIP8559_IMPORT_V25 => 8 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_EXPORT_LEVEL10_ROOTS_V25 => 4 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_GET_FROZEN_BUNDLE_V25 => 64 * 1024,
        #[cfg(feature = "experimental-suites")]
        CMD_REVEAL_VRF_V25 | CMD_EXPORT_VRF_LEVEL10_ROOTS_V25 => 4 * 1024,
        _ => 64 * 1024,
    }
}

/// Encodes `req` into a canonical `TZV4` frame (zeroized on drop), invokes `cmd_id`, and decodes `TaResult<Resp>`.
pub fn invoke_ta_typed<Req, Resp>(
    transport: &dyn TeeTransport,
    cmd_id: u32,
    req: &Req,
) -> Result<Result<Resp, TaError>, TeeError>
where
    Req: Serialize,
    Resp: DeserializeOwned,
{
    let frame = Zeroizing::new(
        encode_frame(req).map_err(|e| TeeError(format!("wire encode failed: {e}")))?,
    );
    let raw = transport.invoke(cmd_id, frame.as_slice())?;
    decode_ta_result(&raw)
}

/// Invokes a zero-input SMC command (`CMD_GET_STATUS`, `CMD_GET_PUBKEYS`) and decodes `TaResult<Resp>`.
pub fn invoke_ta_empty<Resp>(
    transport: &dyn TeeTransport,
    cmd_id: u32,
) -> Result<Result<Resp, TaError>, TeeError>
where
    Resp: DeserializeOwned,
{
    let raw = transport.invoke(cmd_id, &[])?;
    decode_ta_result(&raw)
}

/// Decodes a canonical `TZV4`-framed `TaResult<Resp>`.
pub fn decode_ta_result<Resp: DeserializeOwned>(
    raw: &[u8],
) -> Result<Result<Resp, TaError>, TeeError> {
    let res: TaResult<Resp> =
        decode_frame(raw).map_err(|e| TeeError(format!("wire decode failed: {e}")))?;
    Ok(match res {
        TaResult::Ok(v) => Ok(v),
        TaResult::Err(e) => Err(e),
    })
}

/// Real zero-mock in-process transport running the exact `#![no_std]` `SignerEngine`
/// state machine, cryptography, and 3-slot storage on the host (for integration tests & benchmarks).
pub struct InProcessTransport<S, E, C>
where
    S: SecureStorage + Send,
    E: EntropySource + Send,
    C: MonotonicClock + Send,
{
    engine: Mutex<SignerEngine<S, E, C>>,
}

impl<S, E, C> InProcessTransport<S, E, C>
where
    S: SecureStorage + Send,
    E: EntropySource + Send,
    C: MonotonicClock + Send,
{
    pub fn new(engine: SignerEngine<S, E, C>) -> Self {
        Self { engine: Mutex::new(engine) }
    }

    pub fn with_engine<R>(&self, f: impl FnOnce(&mut SignerEngine<S, E, C>) -> R) -> R {
        let mut guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }
}

impl<S, E, C> TeeTransport for InProcessTransport<S, E, C>
where
    S: SecureStorage + Send,
    E: EntropySource + Send,
    C: MonotonicClock + Send,
{
    fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
        let mut guard = self
            .engine
            .lock()
            .map_err(|_| TeeError("in-process engine mutex poisoned".into()))?;
        Ok(guard.dispatch_command(cmd_id, input_frame))
    }
}

/// Real Linux OP-TEE `/dev/tee0` transport backed by `optee-teec` (`libteec`).
///
/// Session resilience:
/// - Holds `Mutex<Option<Session>>` and drops the session on fatal TEEC errors (`TargetDead`,
///   `Communication`, `BadState`, `ItemNotFound`) so the next call reconnects cleanly.
/// - Grows & retries on `ShortBuffer` ONLY for strictly read-only commands (up to 2 MiB);
///   NEVER retries mutating commands.
#[cfg(all(target_os = "linux", feature = "optee"))]
pub mod optee {
    use std::sync::Mutex;

    use optee_teec::{Context, ErrorKind, Operation, ParamNone, ParamTmpRef, Session, Uuid};
    use tz_signer_wire::MAX_WIRE_MESSAGE_SIZE;

    use super::{is_read_only_cmd, output_capacity_for_cmd, TeeError, TeeTransport, DEFAULT_TA_UUID};

    pub struct OpteeTransport {
        ta_uuid: String,
        session: Mutex<Option<Session>>,
    }

    impl OpteeTransport {
        pub fn open_default() -> Result<Self, TeeError> {
            Self::open_uuid(DEFAULT_TA_UUID)
        }

        pub fn open_uuid(uuid_str: &str) -> Result<Self, TeeError> {
            let session = Self::open_session_for(uuid_str)?;
            Ok(Self {
                ta_uuid: uuid_str.to_string(),
                session: Mutex::new(Some(session)),
            })
        }

        fn open_session_for(uuid_str: &str) -> Result<Session, TeeError> {
            let mut ctx = Context::new()
                .map_err(|e| TeeError(format!("TEEC_InitializeContext failed: {e}")))?;
            let uuid = Uuid::parse_str(uuid_str)
                .map_err(|e| TeeError(format!("invalid TA UUID '{uuid_str}': {e}")))?;
            ctx.open_session(uuid)
                .map_err(|e| TeeError(format!("TEEC_OpenSession({uuid_str}) failed: {e}")))
        }

        fn is_session_fatal(kind: ErrorKind) -> bool {
            matches!(
                kind,
                ErrorKind::TargetDead
                    | ErrorKind::Communication
                    | ErrorKind::BadState
                    | ErrorKind::ItemNotFound
            )
        }
    }

    impl TeeTransport for OpteeTransport {
        fn invoke(&self, cmd_id: u32, input_frame: &[u8]) -> Result<Vec<u8>, TeeError> {
            let mut guard = self
                .session
                .lock()
                .map_err(|_| TeeError("OP-TEE session mutex poisoned".to_string()))?;
            if guard.is_none() {
                *guard = Some(Self::open_session_for(&self.ta_uuid)?);
            }
            let session = guard
                .as_mut()
                .ok_or_else(|| TeeError("OP-TEE session unavailable".to_string()))?;

            let mut cap = output_capacity_for_cmd(cmd_id);
            loop {
                let mut out_buf = vec![0u8; cap];
                let p0 = ParamTmpRef::new_input(input_frame);
                let p1 = ParamTmpRef::new_output(&mut out_buf);
                let mut op = Operation::new(0, p0, p1, ParamNone, ParamNone);

                match session.invoke_command(cmd_id, &mut op) {
                    Ok(()) => {
                        let updated_len = op.parameters().1.updated_size();
                        if updated_len > out_buf.len() {
                            return Err(TeeError(format!(
                                "TA updated_size {updated_len} exceeds capacity {}",
                                out_buf.len()
                            )));
                        }
                        out_buf.truncate(updated_len);
                        return Ok(out_buf);
                    }
                    Err(e)
                        if e.kind() == ErrorKind::ShortBuffer
                            && is_read_only_cmd(cmd_id)
                            && cap < MAX_WIRE_MESSAGE_SIZE =>
                    {
                        let needed = op.parameters().1.updated_size();
                        let next_cap = needed.max(cap.saturating_mul(2)).min(MAX_WIRE_MESSAGE_SIZE);
                        if next_cap <= cap {
                            return Err(TeeError(format!(
                                "TEEC_InvokeCommand(0x{cmd_id:04x}) ShortBuffer exceeds 2 MiB: {e}"
                            )));
                        }
                        cap = next_cap;
                    }
                    Err(e) => {
                        if Self::is_session_fatal(e.kind()) {
                            *guard = None;
                        }
                        return Err(TeeError(format!(
                            "TEEC_InvokeCommand(0x{cmd_id:04x}) failed: {e}"
                        )));
                    }
                }
            }
        }
    }
}
