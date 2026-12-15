use alloc::vec::Vec;

use crate::codec::{
    Decoder, Encoder, WireDecode, WireEncode, WireError, MAX_WIRE_MESSAGE_SIZE, WIRE_MAGIC,
    WIRE_VERSION,
};
use crate::types::{
    Bytes20, Bytes32, Bytes48, Bytes64, Bytes96, ForkInfo, NetworkPreset, Root, SigningPayload,
    Version,
};

/// Canonical OP-TEE Trusted Application UUID for `tz-signer-ta`.
pub const TZ_SIGNER_TA_UUID: &str = "7a519e32-1220-49f0-a831-012209abcdef";

/// OP-TEE TA Command ID: one-time initialization (pins GVR, genesis fork version, M-of-N admin policy, policy).
pub const CMD_INIT: u32 = 0x0001;
/// OP-TEE TA Command ID: M-of-N Ed25519-authenticated admin mutation (nonce-checked, pre-hashed v3).
pub const CMD_ADMIN: u32 = 0x0002;
/// OP-TEE TA Command ID: list active validator BLS public keys.
pub const CMD_GET_PUBKEYS: u32 = 0x0003;
/// OP-TEE TA Command ID: Group-Commit signing batch (1..=64 signing requests).
pub const CMD_SIGN_BATCH: u32 = 0x0004;
/// OP-TEE TA Command ID: read-only status summary (no secret material).
pub const CMD_GET_STATUS: u32 = 0x0005;

/// Domain separation prefix for `CMD_ADMIN` v3 M-of-N SHA-256 pre-hash Ed25519 signatures.
pub const ADMIN_DOMAIN_PREFIX: &[u8] = b"TZ-SIGNER-ADMIN-V3";
/// Domain separation prefix for `AdminAction::ImportEncryptedKey` HKDF info and AEAD AAD.
pub const IMPORT_KEY_DOMAIN_PREFIX: &[u8] = b"TZ-SIGNER-IMPORT-V1";

pub const MAX_BATCH_SIZE: usize = 64;
pub const MAX_FEE_RECIPIENT_ALLOWLIST: usize = 64;
pub const MAX_VALIDATORS: usize = 1024;
/// Maximum number of Ed25519 co-signers in an M-of-N `AdminPolicy` (`1 <= threshold <= N <= 7`).
pub const MAX_ADMIN_SIGNERS: usize = 7;
/// Hard ceiling on total slashing protection records (active + tombstones) in RPMB and interchange export/import.
pub const MAX_SLASHING_RECORDS: usize = 4096;
pub const MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR: usize = 8192;

/// Worst-case framed wire length of `TaResult::Err(TaErrorCode)` (`TZS1 || ver || tag || code`).
pub const MAX_TA_ERROR_FRAMED_LEN: usize = 7;
/// Exact framed wire length of `TaResult::Ok(InitResponse)` (`5 + 1 + 32 + 8 + 32`).
pub const MAX_INIT_RESPONSE_FRAMED_LEN: usize = 78;
/// Worst-case framed wire length of `TaResult::Ok(GetPubkeysResponse)` at `MAX_VALIDATORS`.
pub const MAX_GET_PUBKEYS_RESPONSE_FRAMED_LEN: usize = 10 + MAX_VALIDATORS * 48;
/// Worst-case framed wire length of `TaResult::Ok(SignBatchResponse)` at `MAX_BATCH_SIZE` (`10 + 64 * 97`).
pub const MAX_SIGN_BATCH_RESPONSE_FRAMED_LEN: usize = 10 + MAX_BATCH_SIZE * 97;
/// Worst-case framed wire length of `TaResult::Ok(StatusResponse)` with full `MAX_ADMIN_SIGNERS` & `MAX_FEE_RECIPIENT_ALLOWLIST`.
pub const MAX_STATUS_RESPONSE_FRAMED_LEN: usize =
    117 + MAX_ADMIN_SIGNERS * 32 + MAX_FEE_RECIPIENT_ALLOWLIST * 20;
/// Worst-case framed wire length of `TaResult::Ok(AdminResponse::WatermarksExported)` at `MAX_SLASHING_RECORDS`.
pub const MAX_ADMIN_EXPORT_RESPONSE_FRAMED_LEN: usize = 47 + MAX_SLASHING_RECORDS * 82;
/// Exact framed wire length of `TaResult::Ok(AdminResponse::PreSignedExit)` (`5 + 1 + 1 + 48 + 8 + 8 + 32 + 96`).
pub const MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN: usize = 199;

/// M-of-N Ed25519 admin governance policy (`1 <= threshold <= signers.len() <= MAX_ADMIN_SIGNERS`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminPolicy {
    pub threshold: u8,
    pub signers: Vec<Bytes32>,
}

impl AdminPolicy {
    /// Ergonomic constructor for a 1-of-1 single-admin policy.
    pub fn single(pubkey: Bytes32) -> Self {
        Self {
            threshold: 1,
            signers: alloc::vec![pubkey],
        }
    }
}

impl WireEncode for AdminPolicy {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.threshold);
        enc.write_vec(&self.signers);
    }
}

impl WireDecode for AdminPolicy {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        let threshold = dec.read_u8()?;
        let signers = dec.read_vec(1, MAX_ADMIN_SIGNERS, 32, <[u8; 32]>::decode)?;
        if threshold == 0 || (threshold as usize) > signers.len() {
            return Err(WireError::LimitExceeded);
        }
        Ok(Self { threshold, signers })
    }
}

/// Security policy locked inside Secure World RPMB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    /// Consensus preset (`Mainnet` -> 32 slots/epoch, 64 committees; `Minimal` -> 8 slots/epoch, 4 committees).
    pub preset: NetworkPreset,
    /// Allowlisted execution `fee_recipient` addresses (`Bytes20`).
    pub fee_recipient_allowlist: Vec<Bytes20>,
    /// Fail-closed default (`false`): when `false`, `fee_recipient` MUST appear in `fee_recipient_allowlist`.
    pub allow_any_fee_recipient: bool,
    /// Maximum allowed `gas_limit` / `target_gas_limit` (`0` rejects all gas-bearing builder payloads).
    pub max_gas_limit: u64,
    /// Whether `VOLUNTARY_EXIT` signing is allowed (default `false`, fail-closed).
    pub allow_voluntary_exit: bool,
    /// Whether `DEPOSIT` signing is allowed (default `false`, fail-closed — `LR-03`).
    /// Must stay `false` during online validation; unlock ONLY during an air-gapped deposit ceremony.
    pub allow_deposit: bool,
    /// Optional EIP-7044 Capella fork version pinning for `VOLUNTARY_EXIT`.
    /// When `Some(ver)`, `VOLUNTARY_EXIT` domain computation strictly pins fork version to `ver`.
    pub capella_fork_version: Option<Version>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            preset: NetworkPreset::Mainnet,
            fee_recipient_allowlist: Vec::new(),
            allow_any_fee_recipient: false,
            max_gas_limit: 60_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            capella_fork_version: None,
        }
    }
}

impl WireEncode for PolicyConfig {
    fn encode(&self, enc: &mut Encoder) {
        self.preset.encode(enc);
        enc.write_vec(&self.fee_recipient_allowlist);
        enc.write_bool(self.allow_any_fee_recipient);
        enc.write_u64(self.max_gas_limit);
        enc.write_bool(self.allow_voluntary_exit);
        enc.write_bool(self.allow_deposit);
        enc.write_option(&self.capella_fork_version);
    }
}

impl WireDecode for PolicyConfig {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            preset: NetworkPreset::decode(dec)?,
            fee_recipient_allowlist: dec.read_vec(
                0,
                MAX_FEE_RECIPIENT_ALLOWLIST,
                20,
                <[u8; 20]>::decode,
            )?,
            allow_any_fee_recipient: dec.read_bool()?,
            max_gas_limit: dec.read_u64()?,
            allow_voluntary_exit: dec.read_bool()?,
            allow_deposit: dec.read_bool()?,
            capella_fork_version: dec.read_option::<Version>()?,
        })
    }
}

/// Request payload for `CMD_INIT`. Succeeds only once when the TA RPMB store is uninitialized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitRequest {
    pub genesis_validators_root: Root,
    pub genesis_fork_version: Version,
    /// M-of-N offline Ed25519 admin multisig policy pinned in RPMB (`1 <= threshold <= N <= 7`).
    pub admin_policy: AdminPolicy,
    pub initial_policy: PolicyConfig,
}

impl WireEncode for InitRequest {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.genesis_validators_root);
        enc.write_fixed(&self.genesis_fork_version);
        self.admin_policy.encode(enc);
        self.initial_policy.encode(enc);
    }
}

impl WireDecode for InitRequest {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            genesis_validators_root: dec.read_fixed::<32>()?,
            genesis_fork_version: dec.read_fixed::<4>()?,
            admin_policy: AdminPolicy::decode(dec)?,
            initial_policy: PolicyConfig::decode(dec)?,
        })
    }
}

/// Response payload for `CMD_INIT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitResponse {
    pub genesis_validators_root: Root,
    pub admin_nonce: u64,
    /// TA-generated X25519 static transport public key for `AdminAction::ImportEncryptedKey`.
    pub import_pubkey: Bytes32,
}

impl WireEncode for InitResponse {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.genesis_validators_root);
        enc.write_u64(self.admin_nonce);
        enc.write_fixed(&self.import_pubkey);
    }
}

impl WireDecode for InitResponse {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            genesis_validators_root: dec.read_fixed::<32>()?,
            admin_nonce: dec.read_u64()?,
            import_pubkey: dec.read_fixed::<32>()?,
        })
    }
}

/// Binary representation of an EIP-3076 `SignedBlock` interchange record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterchangeSignedBlock {
    pub slot: u64,
    pub signing_root: Option<Root>,
}

impl WireEncode for InterchangeSignedBlock {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.slot);
        enc.write_option(&self.signing_root);
    }
}

impl WireDecode for InterchangeSignedBlock {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            slot: dec.read_u64()?,
            signing_root: dec.read_option::<Root>()?,
        })
    }
}

/// Binary representation of an EIP-3076 `SignedAttestation` interchange record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterchangeSignedAttestation {
    pub source_epoch: u64,
    pub target_epoch: u64,
    pub signing_root: Option<Root>,
}

impl WireEncode for InterchangeSignedAttestation {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.source_epoch);
        enc.write_u64(self.target_epoch);
        enc.write_option(&self.signing_root);
    }
}

impl WireDecode for InterchangeSignedAttestation {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            source_epoch: dec.read_u64()?,
            target_epoch: dec.read_u64()?,
            signing_root: dec.read_option::<Root>()?,
        })
    }
}

/// Binary EIP-3076 per-validator signing history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterchangeValidatorData {
    pub pubkey: Bytes48,
    pub signed_blocks: Vec<InterchangeSignedBlock>,
    pub signed_attestations: Vec<InterchangeSignedAttestation>,
}

impl WireEncode for InterchangeValidatorData {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.pubkey);
        enc.write_vec(&self.signed_blocks);
        enc.write_vec(&self.signed_attestations);
    }
}

impl WireDecode for InterchangeValidatorData {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pubkey: dec.read_fixed::<48>()?,
            signed_blocks: dec.read_vec(
                0,
                MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR,
                9,
                InterchangeSignedBlock::decode,
            )?,
            signed_attestations: dec.read_vec(
                0,
                MAX_INTERCHANGE_ENTRIES_PER_VALIDATOR,
                17,
                InterchangeSignedAttestation::decode,
            )?,
        })
    }
}

/// Binary EIP-3076 slashing protection interchange bundle (parsed from JSON in Normal World).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterchangeData {
    pub format_version: u32,
    pub genesis_validators_root: Root,
    pub data: Vec<InterchangeValidatorData>,
}

impl WireEncode for InterchangeData {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u32(self.format_version);
        enc.write_fixed(&self.genesis_validators_root);
        enc.write_vec(&self.data);
    }
}

impl WireDecode for InterchangeData {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            format_version: dec.read_u32()?,
            genesis_validators_root: dec.read_fixed::<32>()?,
            data: dec.read_vec(
                0,
                MAX_SLASHING_RECORDS,
                56,
                InterchangeValidatorData::decode,
            )?,
        })
    }
}

/// Actions authorized via `CMD_ADMIN` (signed by offline Ed25519 admin key).
/// Plaintext secret-key import is intentionally absent per RFP #12209 Req #3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminAction {
    /// Generate a fresh non-exportable BLS12-381 key inside Secure World CSPRNG.
    GenerateKey,
    /// Import an X25519 + HKDF-SHA256 + ChaCha20-Poly1305 encrypted BLS12-381 secret key
    /// sealed to the TA's `import_pubkey` (preserving any existing slashing tombstone watermark).
    ImportEncryptedKey {
        /// Ephemeral X25519 public key generated offline for this single import.
        ephemeral_pubkey: Bytes32,
        /// 32-byte ChaCha20 ciphertext of canonical BLS12-381 secret scalar || 16-byte Poly1305 tag.
        ciphertext: Bytes48,
    },
    /// Disable/remove a validator key while PERMANENTLY retaining its slashing watermark tombstone.
    DisableKey { pubkey: Bytes48 },
    /// Atomically replace the locked policy configuration.
    UpdatePolicy(PolicyConfig),
    /// Import EIP-3076 slashing protection history (monotonic max merge, never lowers watermarks).
    ImportSlashingInterchange(InterchangeData),
    /// Export current minimal EIP-3076 watermarks (read-only snapshot).
    ExportSlashingWatermarks,
    /// Atomically rotate the sealed M-of-N Ed25519 admin multisig policy (`1 <= threshold <= N <= 7`).
    /// Rejects invalid thresholds, duplicate pubkeys, and weak small-order torsion keys.
    RotateAdminSet(AdminPolicy),
    /// Atomically generate a fresh TA X25519 import transport keypair inside Secure World CSPRNG (`LR-09`).
    RotateImportKey,
    /// M-of-N admin-authorized signing of an EIP-7044 `SignedVoluntaryExit` inside Secure World
    /// WITHOUT enabling Normal World HTTP `VOLUNTARY_EXIT` (Model A dead-board DR).
    SignPreSignedExit {
        pubkey: Bytes48,
        epoch: u64,
        validator_index: u64,
        fork_info: ForkInfo,
    },
}

impl WireEncode for AdminAction {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            AdminAction::GenerateKey => enc.write_u8(1),
            AdminAction::ImportEncryptedKey {
                ephemeral_pubkey,
                ciphertext,
            } => {
                enc.write_u8(2);
                enc.write_fixed(ephemeral_pubkey);
                enc.write_fixed(ciphertext);
            }
            AdminAction::DisableKey { pubkey } => {
                enc.write_u8(3);
                enc.write_fixed(pubkey);
            }
            AdminAction::UpdatePolicy(policy) => {
                enc.write_u8(4);
                policy.encode(enc);
            }
            AdminAction::ImportSlashingInterchange(data) => {
                enc.write_u8(5);
                data.encode(enc);
            }
            AdminAction::ExportSlashingWatermarks => enc.write_u8(6),
            AdminAction::RotateAdminSet(admin_policy) => {
                enc.write_u8(7);
                admin_policy.encode(enc);
            }
            AdminAction::RotateImportKey => enc.write_u8(8),
            AdminAction::SignPreSignedExit {
                pubkey,
                epoch,
                validator_index,
                fork_info,
            } => {
                enc.write_u8(9);
                enc.write_fixed(pubkey);
                enc.write_u64(*epoch);
                enc.write_u64(*validator_index);
                fork_info.encode(enc);
            }
        }
    }
}

impl WireDecode for AdminAction {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            1 => Ok(AdminAction::GenerateKey),
            2 => Ok(AdminAction::ImportEncryptedKey {
                ephemeral_pubkey: dec.read_fixed::<32>()?,
                ciphertext: dec.read_fixed::<48>()?,
            }),
            3 => Ok(AdminAction::DisableKey {
                pubkey: dec.read_fixed::<48>()?,
            }),
            4 => Ok(AdminAction::UpdatePolicy(PolicyConfig::decode(dec)?)),
            5 => Ok(AdminAction::ImportSlashingInterchange(
                InterchangeData::decode(dec)?,
            )),
            6 => Ok(AdminAction::ExportSlashingWatermarks),
            7 => Ok(AdminAction::RotateAdminSet(AdminPolicy::decode(dec)?)),
            8 => Ok(AdminAction::RotateImportKey),
            9 => Ok(AdminAction::SignPreSignedExit {
                pubkey: dec.read_fixed::<48>()?,
                epoch: dec.read_u64()?,
                validator_index: dec.read_u64()?,
                fork_info: ForkInfo::decode(dec)?,
            }),
            t => Err(WireError::InvalidTag(t)),
        }
    }
}

/// One co-signer's Ed25519 signature inside an M-of-N `AdminCommandEnvelope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminSignature {
    /// 0-based index into the TA's sealed `AdminPolicy::signers`.
    pub signer_index: u8,
    /// Ed25519 signature over the `TZ-SIGNER-ADMIN-V3` SHA-256 pre-hash digest.
    pub signature: Bytes64,
}

impl WireEncode for AdminSignature {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.signer_index);
        enc.write_fixed(&self.signature);
    }
}

impl WireDecode for AdminSignature {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            signer_index: dec.read_u8()?,
            signature: dec.read_fixed::<64>()?,
        })
    }
}

/// M-of-N signed envelope for `CMD_ADMIN` (`TZ-SIGNER-ADMIN-V3`).
///
/// Each Ed25519 signature covers the 32-byte SHA-256 pre-hash digest:
/// `SHA256(ADMIN_DOMAIN_PREFIX || genesis_validators_root (32B) || nonce (8B LE) || encode(action))`.
/// Framed layout: `TZS1(4) || ver(1) || nonce(8) || sig_count(1) || [signer_index(1) || sig(64)] * sig_count || raw_action_bytes(>=1)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminCommandEnvelope {
    /// Strictly increasing monotonic nonce (`stored_admin_nonce + 1`).
    pub nonce: u64,
    pub action: AdminAction,
    /// M-of-N Ed25519 co-signer signatures (`1..=MAX_ADMIN_SIGNERS`, distinct `signer_index`).
    pub signatures: Vec<AdminSignature>,
}

/// Zero-allocation parsed view of a framed V3 `AdminCommandEnvelope` before `AdminAction` decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitAdminEnvelope<'a> {
    pub nonce: u64,
    pub signatures_buf: [AdminSignature; MAX_ADMIN_SIGNERS],
    pub sig_count: usize,
    pub raw_action: &'a [u8],
}

impl SplitAdminEnvelope<'_> {
    pub fn signatures(&self) -> &[AdminSignature] {
        &self.signatures_buf[..self.sig_count]
    }
}

/// Zero-allocation parser splitting a framed V3 `AdminCommandEnvelope` BEFORE decoding `AdminAction`.
///
/// Allows `SignerEngine::dispatch_command_bounded(CMD_ADMIN)` to authenticate `nonce` and M-of-N
/// Ed25519 signatures with zero heap allocations, defeating unauthenticated OOM bombs (`RT-02`).
pub fn split_framed_admin_envelope(framed: &[u8]) -> Result<SplitAdminEnvelope<'_>, WireError> {
    if framed.len() > MAX_WIRE_MESSAGE_SIZE {
        return Err(WireError::LimitExceeded);
    }
    // Minimum size: magic(4) + ver(1) + nonce(8) + sig_count(1) + 1 sig(65) + min_action(1) = 80 bytes.
    if framed.len() < 80 {
        return Err(WireError::UnexpectedEof);
    }
    if framed[0..4] != WIRE_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    if framed[4] != WIRE_VERSION {
        return Err(WireError::UnsupportedVersion(framed[4]));
    }
    let mut nonce_bytes = [0u8; 8];
    nonce_bytes.copy_from_slice(&framed[5..13]);
    let nonce = u64::from_le_bytes(nonce_bytes);
    let sig_count = framed[13] as usize;
    if sig_count == 0 || sig_count > MAX_ADMIN_SIGNERS {
        return Err(WireError::LimitExceeded);
    }
    let sigs_end = 14usize
        .checked_add(sig_count.saturating_mul(65))
        .ok_or(WireError::LimitExceeded)?;
    if framed.len() <= sigs_end {
        return Err(WireError::UnexpectedEof);
    }
    let mut signatures_buf = [AdminSignature {
        signer_index: 0,
        signature: [0u8; 64],
    }; MAX_ADMIN_SIGNERS];
    for (i, dst) in signatures_buf.iter_mut().take(sig_count).enumerate() {
        let off = 14 + i * 65;
        dst.signer_index = framed[off];
        dst.signature.copy_from_slice(&framed[off + 1..off + 65]);
    }
    let raw_action = &framed[sigs_end..];
    Ok(SplitAdminEnvelope {
        nonce,
        signatures_buf,
        sig_count,
        raw_action,
    })
}

impl WireEncode for AdminCommandEnvelope {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u64(self.nonce);
        let sig_count = u8::try_from(self.signatures.len()).unwrap_or(u8::MAX);
        enc.write_u8(sig_count);
        for sig in &self.signatures {
            sig.encode(enc);
        }
        self.action.encode(enc);
    }
}

impl WireDecode for AdminCommandEnvelope {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        let nonce = dec.read_u64()?;
        let sig_count = dec.read_u8()? as usize;
        if sig_count == 0 || sig_count > MAX_ADMIN_SIGNERS {
            return Err(WireError::LimitExceeded);
        }
        let min_sig_bytes = sig_count.checked_mul(65).ok_or(WireError::Overflow)?;
        if dec.remaining() < min_sig_bytes {
            return Err(WireError::UnexpectedEof);
        }
        let alloc_bytes = sig_count
            .checked_mul(core::mem::size_of::<AdminSignature>())
            .ok_or(WireError::Overflow)?;
        dec.reserve_alloc(alloc_bytes)?;
        let mut signatures = Vec::with_capacity(sig_count);
        for _ in 0..sig_count {
            signatures.push(AdminSignature::decode(dec)?);
        }
        let action = AdminAction::decode(dec)?;
        Ok(Self {
            nonce,
            action,
            signatures,
        })
    }
}

/// Response payload for `CMD_ADMIN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminResponse {
    KeyGenerated {
        pubkey: Bytes48,
    },
    KeyImported {
        pubkey: Bytes48,
    },
    KeyDisabled {
        pubkey: Bytes48,
    },
    PolicyUpdated,
    InterchangeImported {
        contains_slashable_data: bool,
    },
    WatermarksExported(InterchangeData),
    AdminSetRotated(AdminPolicy),
    ImportKeyRotated {
        new_import_pubkey: Bytes32,
    },
    PreSignedExit {
        pubkey: Bytes48,
        epoch: u64,
        validator_index: u64,
        signing_root: Root,
        signature: Bytes96,
    },
}

impl WireEncode for AdminResponse {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            AdminResponse::KeyGenerated { pubkey } => {
                enc.write_u8(1);
                enc.write_fixed(pubkey);
            }
            AdminResponse::KeyImported { pubkey } => {
                enc.write_u8(2);
                enc.write_fixed(pubkey);
            }
            AdminResponse::KeyDisabled { pubkey } => {
                enc.write_u8(3);
                enc.write_fixed(pubkey);
            }
            AdminResponse::PolicyUpdated => enc.write_u8(4),
            AdminResponse::InterchangeImported {
                contains_slashable_data,
            } => {
                enc.write_u8(5);
                enc.write_bool(*contains_slashable_data);
            }
            AdminResponse::WatermarksExported(data) => {
                enc.write_u8(6);
                data.encode(enc);
            }
            AdminResponse::AdminSetRotated(admin_policy) => {
                enc.write_u8(7);
                admin_policy.encode(enc);
            }
            AdminResponse::ImportKeyRotated { new_import_pubkey } => {
                enc.write_u8(8);
                enc.write_fixed(new_import_pubkey);
            }
            AdminResponse::PreSignedExit {
                pubkey,
                epoch,
                validator_index,
                signing_root,
                signature,
            } => {
                enc.write_u8(9);
                enc.write_fixed(pubkey);
                enc.write_u64(*epoch);
                enc.write_u64(*validator_index);
                enc.write_fixed(signing_root);
                enc.write_fixed(signature);
            }
        }
    }
}

impl WireDecode for AdminResponse {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            1 => Ok(AdminResponse::KeyGenerated {
                pubkey: dec.read_fixed::<48>()?,
            }),
            2 => Ok(AdminResponse::KeyImported {
                pubkey: dec.read_fixed::<48>()?,
            }),
            3 => Ok(AdminResponse::KeyDisabled {
                pubkey: dec.read_fixed::<48>()?,
            }),
            4 => Ok(AdminResponse::PolicyUpdated),
            5 => Ok(AdminResponse::InterchangeImported {
                contains_slashable_data: dec.read_bool()?,
            }),
            6 => Ok(AdminResponse::WatermarksExported(InterchangeData::decode(
                dec,
            )?)),
            7 => Ok(AdminResponse::AdminSetRotated(AdminPolicy::decode(dec)?)),
            8 => Ok(AdminResponse::ImportKeyRotated {
                new_import_pubkey: dec.read_fixed::<32>()?,
            }),
            9 => Ok(AdminResponse::PreSignedExit {
                pubkey: dec.read_fixed::<48>()?,
                epoch: dec.read_u64()?,
                validator_index: dec.read_u64()?,
                signing_root: dec.read_fixed::<32>()?,
                signature: dec.read_fixed::<96>()?,
            }),
            t => Err(WireError::InvalidTag(t)),
        }
    }
}

/// Response payload for `CMD_GET_PUBKEYS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetPubkeysResponse {
    pub pubkeys: Vec<Bytes48>,
}

impl WireEncode for GetPubkeysResponse {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_vec(&self.pubkeys);
    }
}

impl WireDecode for GetPubkeysResponse {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pubkeys: dec.read_vec(0, MAX_VALIDATORS, 48, <[u8; 48]>::decode)?,
        })
    }
}

/// Single signing request inside `CMD_SIGN_BATCH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequestItem {
    /// Validator BLS12-381 public key (48 bytes).
    pub pubkey: Bytes48,
    /// Optional host-supplied `signingRoot` ONLY for tamper/desync detection (NEVER trusted!).
    pub expected_signing_root: Option<Root>,
    /// Complete unhashed consensus payload for one of the 18 v1.4.0 types.
    pub payload: SigningPayload,
}

impl WireEncode for SignRequestItem {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.pubkey);
        enc.write_option(&self.expected_signing_root);
        self.payload.encode(enc);
    }
}

impl WireDecode for SignRequestItem {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            pubkey: dec.read_fixed::<48>()?,
            expected_signing_root: dec.read_option::<Root>()?,
            payload: SigningPayload::decode(dec)?,
        })
    }
}

/// Group-Commit signing batch request (`1..=64` items).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignBatchRequest {
    pub items: Vec<SignRequestItem>,
}

impl WireEncode for SignBatchRequest {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_vec(&self.items);
    }
}

impl WireDecode for SignBatchRequest {
    #[inline(never)]
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            items: dec.read_vec(1, MAX_BATCH_SIZE, 50, SignRequestItem::decode)?,
        })
    }
}

/// Per-item error codes returned inside `SignBatchResponse`.
/// Mapped cleanly by `tz-signer-http` to HTTP 404 / 412 / 403 / 400 / 500.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SignErrorCode {
    /// Validator public key not found or disabled -> HTTP 404.
    UnknownPubkey = 1,
    /// Slashing protection violation (EIP-3076 or intra-batch conflict) -> HTTP 412.
    SlashingViolation = 2,
    /// Policy lock violation (fee_recipient, gas_limit, voluntary_exit disabled) -> HTTP 403.
    PolicyViolation = 3,
    /// `genesis_validators_root` in `fork_info` does not match locked GVR -> HTTP 400 / 403.
    GenesisValidatorsRootMismatch = 4,
    /// Host-provided `expected_signing_root` did not match TA-computed signing root -> HTTP 400.
    SigningRootMismatch = 5,
    /// Malformed SSZ fields / bitlist / fork version bounds -> HTTP 400.
    InvalidRequest = 6,
    /// Secure storage (RPMB) commit failure or cryptographic error -> HTTP 500.
    StorageOrInternalError = 7,
    /// Execution `fee_recipient` is not in the locked allowlist -> HTTP 403.
    PolicyFeeRecipientNotAllowed = 8,
    /// Execution `gas_limit` / `target_gas_limit` is zero or exceeds `max_gas_limit` -> HTTP 403.
    PolicyGasLimitExceeded = 9,
    /// `VOLUNTARY_EXIT` signing over HTTP is disabled by locked policy -> HTTP 403.
    PolicyVoluntaryExitDisabled = 10,
    /// `DEPOSIT` signing is disabled by locked policy -> HTTP 403.
    PolicyDepositDisabled = 11,
    /// `DEPOSIT` `genesis_fork_version` does not match locked chain -> HTTP 403.
    PolicyDepositForkVersionMismatch = 12,
    /// Inner `DEPOSIT` / `VALIDATOR_REGISTRATION` `pubkey` does not match signing key -> HTTP 403.
    PolicyPayloadPubkeyMismatch = 13,
    /// Block `slot <= highest_block_slot` (potential double proposal) -> HTTP 412.
    SlashingBlockSlotTooLow = 14,
    /// Attestation has invalid `source_epoch >= target_epoch` order -> HTTP 412.
    SlashingInvalidSourceTarget = 15,
    /// Attestation `source_epoch < highest_source_epoch` (potential surrounding vote) -> HTTP 412.
    SlashingSourceEpochTooLow = 16,
    /// Attestation `target_epoch <= highest_target_epoch` (potential double/surrounded vote) -> HTTP 412.
    SlashingTargetEpochTooLow = 17,
}

impl SignErrorCode {
    /// Returns `true` for any locked-policy rejection mapped to HTTP `403 Forbidden`.
    pub const fn is_policy_violation(self) -> bool {
        matches!(
            self,
            SignErrorCode::PolicyViolation
                | SignErrorCode::GenesisValidatorsRootMismatch
                | SignErrorCode::PolicyFeeRecipientNotAllowed
                | SignErrorCode::PolicyGasLimitExceeded
                | SignErrorCode::PolicyVoluntaryExitDisabled
                | SignErrorCode::PolicyDepositDisabled
                | SignErrorCode::PolicyDepositForkVersionMismatch
                | SignErrorCode::PolicyPayloadPubkeyMismatch
        )
    }

    /// Returns `true` for any EIP-3076 slashing protection refusal mapped to HTTP `412 Precondition Failed`.
    pub const fn is_slashing_violation(self) -> bool {
        matches!(
            self,
            SignErrorCode::SlashingViolation
                | SignErrorCode::SlashingBlockSlotTooLow
                | SignErrorCode::SlashingInvalidSourceTarget
                | SignErrorCode::SlashingSourceEpochTooLow
                | SignErrorCode::SlashingTargetEpochTooLow
        )
    }
}

impl WireEncode for SignErrorCode {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(*self as u8);
    }
}

impl WireDecode for SignErrorCode {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            1 => Ok(SignErrorCode::UnknownPubkey),
            2 => Ok(SignErrorCode::SlashingViolation),
            3 => Ok(SignErrorCode::PolicyViolation),
            4 => Ok(SignErrorCode::GenesisValidatorsRootMismatch),
            5 => Ok(SignErrorCode::SigningRootMismatch),
            6 => Ok(SignErrorCode::InvalidRequest),
            7 => Ok(SignErrorCode::StorageOrInternalError),
            8 => Ok(SignErrorCode::PolicyFeeRecipientNotAllowed),
            9 => Ok(SignErrorCode::PolicyGasLimitExceeded),
            10 => Ok(SignErrorCode::PolicyVoluntaryExitDisabled),
            11 => Ok(SignErrorCode::PolicyDepositDisabled),
            12 => Ok(SignErrorCode::PolicyDepositForkVersionMismatch),
            13 => Ok(SignErrorCode::PolicyPayloadPubkeyMismatch),
            14 => Ok(SignErrorCode::SlashingBlockSlotTooLow),
            15 => Ok(SignErrorCode::SlashingInvalidSourceTarget),
            16 => Ok(SignErrorCode::SlashingSourceEpochTooLow),
            17 => Ok(SignErrorCode::SlashingTargetEpochTooLow),
            t => Err(WireError::InvalidTag(t)),
        }
    }
}

/// Per-item signing outcome inside `SignBatchResponse` (strictly 1:1 indexed with `SignBatchRequest::items`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignItemResult {
    Signature(Bytes96),
    Error(SignErrorCode),
}

impl WireEncode for SignItemResult {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            SignItemResult::Signature(sig) => {
                enc.write_u8(0);
                enc.write_fixed(sig);
            }
            SignItemResult::Error(code) => {
                enc.write_u8(1);
                code.encode(enc);
            }
        }
    }
}

impl WireDecode for SignItemResult {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            0 => Ok(SignItemResult::Signature(dec.read_fixed::<96>()?)),
            1 => Ok(SignItemResult::Error(SignErrorCode::decode(dec)?)),
            t => Err(WireError::InvalidTag(t)),
        }
    }
}

/// Response payload for `CMD_SIGN_BATCH`.
/// `results.len()` ALWAYS equals `request.items.len()`, preserving exact 1:1 index order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignBatchResponse {
    pub results: Vec<SignItemResult>,
}

impl WireEncode for SignBatchResponse {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_vec(&self.results);
    }
}

impl WireDecode for SignBatchResponse {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            results: dec.read_vec(1, MAX_BATCH_SIZE, 2, SignItemResult::decode)?,
        })
    }
}

/// Read-only status summary returned by `CMD_GET_STATUS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusResponse {
    pub initialized: bool,
    pub genesis_validators_root: Root,
    pub genesis_fork_version: Version,
    pub admin_nonce: u64,
    /// M-of-N admin multisig threshold (`0` before `CMD_INIT`).
    pub admin_threshold: u8,
    /// Sealed M-of-N Ed25519 admin verifying keys (empty before `CMD_INIT`).
    pub admin_pubkeys: Vec<Bytes32>,
    /// TA-generated X25519 static transport public key (`[0; 32]` before `CMD_INIT`).
    pub import_pubkey: Bytes32,
    pub active_key_count: u32,
    pub tombstone_count: u32,
    pub policy: PolicyConfig,
}

impl WireEncode for StatusResponse {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_bool(self.initialized);
        enc.write_fixed(&self.genesis_validators_root);
        enc.write_fixed(&self.genesis_fork_version);
        enc.write_u64(self.admin_nonce);
        enc.write_u8(self.admin_threshold);
        enc.write_vec(&self.admin_pubkeys);
        enc.write_fixed(&self.import_pubkey);
        enc.write_u32(self.active_key_count);
        enc.write_u32(self.tombstone_count);
        self.policy.encode(enc);
    }
}

impl WireDecode for StatusResponse {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            initialized: dec.read_bool()?,
            genesis_validators_root: dec.read_fixed::<32>()?,
            genesis_fork_version: dec.read_fixed::<4>()?,
            admin_nonce: dec.read_u64()?,
            admin_threshold: dec.read_u8()?,
            admin_pubkeys: dec.read_vec(0, MAX_ADMIN_SIGNERS, 32, <[u8; 32]>::decode)?,
            import_pubkey: dec.read_fixed::<32>()?,
            active_key_count: dec.read_u32()?,
            tombstone_count: dec.read_u32()?,
            policy: PolicyConfig::decode(dec)?,
        })
    }
}

/// Top-level TA command execution error code for command-level failures (wire/auth/state/storage).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TaErrorCode {
    WireDecodeFailed = 1,
    NotInitialized = 2,
    AlreadyInitialized = 3,
    UnauthorizedAdmin = 4,
    InvalidAdminNonce = 5,
    InvalidKeyMaterial = 6,
    KeyNotFound = 7,
    KeyCapacityExceeded = 8,
    GenesisValidatorsRootMismatch = 9,
    UnsupportedInterchangeVersion = 10,
    StorageFailure = 11,
    InvalidPolicy = 12,
    InternalError = 13,
}

impl WireEncode for TaErrorCode {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(*self as u8);
    }
}

impl WireDecode for TaErrorCode {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            1 => Ok(TaErrorCode::WireDecodeFailed),
            2 => Ok(TaErrorCode::NotInitialized),
            3 => Ok(TaErrorCode::AlreadyInitialized),
            4 => Ok(TaErrorCode::UnauthorizedAdmin),
            5 => Ok(TaErrorCode::InvalidAdminNonce),
            6 => Ok(TaErrorCode::InvalidKeyMaterial),
            7 => Ok(TaErrorCode::KeyNotFound),
            8 => Ok(TaErrorCode::KeyCapacityExceeded),
            9 => Ok(TaErrorCode::GenesisValidatorsRootMismatch),
            10 => Ok(TaErrorCode::UnsupportedInterchangeVersion),
            11 => Ok(TaErrorCode::StorageFailure),
            12 => Ok(TaErrorCode::InvalidPolicy),
            13 => Ok(TaErrorCode::InternalError),
            t => Err(WireError::InvalidTag(t)),
        }
    }
}

/// Framed TA response wrapper: `0 || payload` for `Ok`, `1 || TaErrorCode` for `Err`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaResult<T> {
    Ok(T),
    Err(TaErrorCode),
}

impl<T: WireEncode> WireEncode for TaResult<T> {
    fn encode(&self, enc: &mut Encoder) {
        match self {
            TaResult::Ok(v) => {
                enc.write_u8(0);
                v.encode(enc);
            }
            TaResult::Err(e) => {
                enc.write_u8(1);
                e.encode(enc);
            }
        }
    }
}

impl<T: WireDecode> WireDecode for TaResult<T> {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            0 => Ok(TaResult::Ok(T::decode(dec)?)),
            1 => Ok(TaResult::Err(TaErrorCode::decode(dec)?)),
            t => Err(WireError::InvalidTag(t)),
        }
    }
}
