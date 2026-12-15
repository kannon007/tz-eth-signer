use std::fmt;
use tz_signer_wire::{
    CMD_ADMIN, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, CMD_SIGN_BATCH,
    MAX_ADMIN_EXPORT_RESPONSE_FRAMED_LEN, MAX_GET_PUBKEYS_RESPONSE_FRAMED_LEN,
    MAX_INIT_RESPONSE_FRAMED_LEN, MAX_SIGN_BATCH_RESPONSE_FRAMED_LEN,
    MAX_STATUS_RESPONSE_FRAMED_LEN, MAX_TA_ERROR_FRAMED_LEN,
};

/// Canonical OP-TEE Trusted Application UUID for `tz-signer-ta`.
pub const TZ_SIGNER_TA_UUID: &str = tz_signer_wire::TZ_SIGNER_TA_UUID;

/// Worst-case framed wire response sizes re-exported directly from `tz-signer-wire` (`RT4-02`).
pub const MAX_INIT_RESP_WIRE_BYTES: usize = MAX_INIT_RESPONSE_FRAMED_LEN;
pub const MAX_STATUS_RESP_WIRE_BYTES: usize = MAX_STATUS_RESPONSE_FRAMED_LEN;
pub const MAX_SIGN_BATCH_RESP_WIRE_BYTES: usize = MAX_SIGN_BATCH_RESPONSE_FRAMED_LEN;
pub const MAX_GET_PUBKEYS_RESP_WIRE_BYTES: usize = MAX_GET_PUBKEYS_RESPONSE_FRAMED_LEN;
pub const MAX_ADMIN_RESP_WIRE_BYTES: usize = MAX_ADMIN_EXPORT_RESPONSE_FRAMED_LEN;

#[derive(Debug, Clone)]
pub struct TeeError(pub String);

impl fmt::Display for TeeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TEE error: {}", self.0)
    }
}

impl std::error::Error for TeeError {}

/// Transport interface to the OP-TEE Trusted Application (`tz-signer-ta`).
/// Production builds exclusively use `OpteeTransport` (`optee-teec` -> `/dev/tee0`).
pub trait TeeTransport: Send + Sync {
    fn invoke(&self, cmd_id: u32, input: &[u8]) -> Result<Vec<u8>, TeeError>;
}

/// Output buffer sizing per TA command (RT4-02: derived from wire constants with headroom
/// so no valid TA response can ever trigger `TEE_ERROR_SHORT_BUFFER`).
pub const fn output_capacity_for_cmd(cmd_id: u32) -> usize {
    match cmd_id {
        CMD_INIT => {
            let cap = 4 * 1024;
            assert!(cap >= MAX_INIT_RESP_WIRE_BYTES);
            cap
        }
        CMD_GET_STATUS => {
            let cap = 16 * 1024;
            assert!(cap >= MAX_STATUS_RESP_WIRE_BYTES);
            cap
        }
        CMD_SIGN_BATCH => {
            let cap = 32 * 1024;
            assert!(cap >= MAX_SIGN_BATCH_RESP_WIRE_BYTES);
            cap
        }
        CMD_GET_PUBKEYS => {
            let cap = 128 * 1024;
            assert!(cap >= MAX_GET_PUBKEYS_RESP_WIRE_BYTES);
            cap
        }
        CMD_ADMIN => {
            let cap = 512 * 1024;
            assert!(cap >= MAX_ADMIN_RESP_WIRE_BYTES);
            cap
        }
        _ => {
            let cap = 64 * 1024;
            assert!(cap >= MAX_TA_ERROR_FRAMED_LEN);
            cap
        }
    }
}

#[cfg(feature = "optee")]
pub mod optee {
    use super::{output_capacity_for_cmd, TeeError, TeeTransport, TZ_SIGNER_TA_UUID};
    use optee_teec::{Context, ErrorKind, Operation, ParamNone, ParamTmpRef, Session, Uuid};
    use std::sync::Mutex;

    /// Real Normal World -> Secure World OP-TEE transport via `libteec` (`optee-teec`).
    ///
    /// A360-02 resilience:
    /// - Holds `Mutex<Option<Session>>` instead of a single permanent `Session`.
    /// - On session-fatal TEEC errors (`TargetDead`, `Communication`, `BadState`, `ItemNotFound`),
    ///   drops the dead session so the NEXT call transparently re-opens a fresh `Context` + `Session`.
    /// - NEVER blindly retries the failed command (which could replay non-idempotent mutations);
    ///   instead returns `Err` for the failed call so callers/schedulers handle it safely.
    pub struct OpteeTransport {
        ta_uuid: String,
        session: Mutex<Option<Session>>,
    }

    impl OpteeTransport {
        pub fn open_default() -> Result<Self, TeeError> {
            Self::open_uuid(TZ_SIGNER_TA_UUID)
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
        fn invoke(&self, cmd_id: u32, input: &[u8]) -> Result<Vec<u8>, TeeError> {
            let mut guard = self
                .session
                .lock()
                .map_err(|_| TeeError("OP-TEE session mutex poisoned".to_string()))?;

            if guard.is_none() {
                let fresh = Self::open_session_for(&self.ta_uuid)?;
                *guard = Some(fresh);
            }

            let session = guard
                .as_mut()
                .ok_or_else(|| TeeError("OP-TEE session unavailable".to_string()))?;

            let mut out_buf = vec![0u8; output_capacity_for_cmd(cmd_id)];
            let p0 = ParamTmpRef::new_input(input);
            let p1 = ParamTmpRef::new_output(&mut out_buf);
            let mut op = Operation::new(0, p0, p1, ParamNone, ParamNone);

            if let Err(e) = session.invoke_command(cmd_id, &mut op) {
                if Self::is_session_fatal(e.kind()) {
                    eprintln!(
                        "[tz-signer-http] OP-TEE session fatal error ({:?}) on cmd 0x{cmd_id:04x}; dropping session for next-call reconnect",
                        e.kind()
                    );
                    *guard = None;
                }
                return Err(TeeError(format!(
                    "TEEC_InvokeCommand(0x{cmd_id:04x}) failed: {e}"
                )));
            }

            let updated_len = op.parameters().1.updated_size();
            if updated_len > out_buf.len() {
                return Err(TeeError(format!(
                    "TA returned updated_size {updated_len} > buffer capacity {}",
                    out_buf.len()
                )));
            }
            out_buf.truncate(updated_len);
            Ok(out_buf)
        }
    }
}
