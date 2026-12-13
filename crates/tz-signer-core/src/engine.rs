use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use tz_signer_wire::{
    split_framed_admin_envelope, AdminAction, AdminCommandEnvelope, AdminPolicy, AdminResponse,
    Bytes48, Decoder, Encoder, GetPubkeysResponse, InitRequest, InitResponse, PolicyConfig, Root,
    SignBatchRequest, SignBatchResponse, SignErrorCode, SignItemResult, SigningPayload,
    StatusResponse, TaErrorCode, TaResult, Version, VoluntaryExit, WireDecode, WireEncode,
    CMD_ADMIN, CMD_GET_PUBKEYS, CMD_GET_STATUS, CMD_INIT, CMD_SIGN_BATCH,
    MAX_INIT_RESPONSE_FRAMED_LEN, MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN, MAX_TA_ERROR_FRAMED_LEN,
    MAX_VALIDATORS,
};

use crate::crypto::{BlsSecretKey, X25519ImportSecretKey};
use crate::policy::{PolicyError, PolicyState};
use crate::slashing::{SlashableDuty, SlashingDb, SlashingError};
use crate::ssz_root::compute_payload_signing_root;
use crate::storage::{EntropySource, SecureStorage, StorageSlot};

const VAULT_MAGIC: [u8; 4] = *b"TZVT";
const VAULT_VERSION: u8 = 3;

/// Cold sealed vault persisted in `tz_signer_vault_v2` (written ONLY on `CMD_INIT`/`CMD_ADMIN`).
/// Never serialized or written on `CMD_SIGN_BATCH` (`RT-03`).
struct VaultState {
    policy: PolicyState,
    import_key: X25519ImportSecretKey,
    keys: BTreeMap<Bytes48, BlsSecretKey>,
}

impl VaultState {
    fn encode_vault(&self) -> Zeroizing<Vec<u8>> {
        // Pre-encode non-secret variable-length fields first so we allocate exact capacity ONCE,
        // guaranteeing zero Vec reallocations (zero orphaned unzeroized heap copies) after secret keys are written.
        //
        // Self-delimiting v3 layout (`RT4-01` + M-of-N `AdminPolicy`):
        //   VAULT_MAGIC(4) || VAULT_VERSION(3) || payload_len(4 LE) || payload(payload_len) || sha256(header || payload)(32)
        let admin_policy_bytes = self.policy.admin_policy.to_bytes();
        let policy_bytes = self.policy.config.to_bytes();
        // Fixed payload fields: gvr(32) + gfv(4) + admin_nonce(8) + import_x25519_sk(32) + key_count(4) = 80
        let payload_len = 80usize
            .saturating_add(admin_policy_bytes.len())
            .saturating_add(policy_bytes.len())
            .saturating_add(self.keys.len().saturating_mul(80));
        let exact_len = 9usize.saturating_add(payload_len).saturating_add(32);

        let mut enc = Encoder::with_capacity(exact_len);
        enc.write_fixed(&VAULT_MAGIC);
        enc.write_u8(VAULT_VERSION);
        enc.write_u32(u32::try_from(payload_len).unwrap_or(u32::MAX));
        enc.write_fixed(&self.policy.genesis_validators_root);
        enc.write_fixed(&self.policy.genesis_fork_version);
        for &b in &admin_policy_bytes {
            enc.write_u8(b);
        }
        enc.write_u64(self.policy.admin_nonce);
        enc.write_fixed(self.import_key.as_secret_bytes());
        for &b in &policy_bytes {
            enc.write_u8(b);
        }

        let key_count = u32::try_from(self.keys.len()).unwrap_or(u32::MAX);
        enc.write_u32(key_count);
        for (pk, sk) in &self.keys {
            enc.write_fixed(pk);
            enc.write_fixed(sk.as_secret_bytes());
        }

        let mut body = Zeroizing::new(enc.into_vec());
        let checksum = Sha256::digest(body.as_slice());
        body.extend_from_slice(&checksum);
        body
    }

    fn decode_vault(bytes: &[u8]) -> Result<Self, TaErrorCode> {
        // Minimum: header(9) + fixed payload(80) + min admin_policy(37) + sha256(32) = 158 bytes.
        if bytes.len() < 9 + 80 + 37 + 32 {
            return Err(TaErrorCode::StorageFailure);
        }
        if bytes[0..4] != VAULT_MAGIC || bytes[4] != VAULT_VERSION {
            return Err(TaErrorCode::StorageFailure);
        }
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(&bytes[5..9]);
        let payload_len = u32::from_le_bytes(len_bytes) as usize;
        let body_end = 9usize
            .checked_add(payload_len)
            .ok_or(TaErrorCode::StorageFailure)?;
        let total_end = body_end
            .checked_add(32)
            .ok_or(TaErrorCode::StorageFailure)?;
        if total_end > bytes.len() {
            return Err(TaErrorCode::StorageFailure);
        }

        let body = &bytes[..body_end];
        let stored_tag = &bytes[body_end..total_end];
        let computed = Sha256::digest(body);
        if !bool::from(computed.as_slice().ct_eq(stored_tag)) {
            return Err(TaErrorCode::StorageFailure);
        }

        let mut dec = Decoder::new(&bytes[9..body_end]);
        let gvr: Root = dec
            .read_fixed::<32>()
            .map_err(|_| TaErrorCode::StorageFailure)?;
        let gfv: Version = dec
            .read_fixed::<4>()
            .map_err(|_| TaErrorCode::StorageFailure)?;
        let admin_policy =
            AdminPolicy::decode(&mut dec).map_err(|_| TaErrorCode::StorageFailure)?;
        let admin_nonce = dec.read_u64().map_err(|_| TaErrorCode::StorageFailure)?;
        let import_sk_ref = dec
            .read_fixed_ref::<32>()
            .map_err(|_| TaErrorCode::StorageFailure)?;
        let import_key = X25519ImportSecretKey::from_bytes(import_sk_ref)
            .map_err(|_| TaErrorCode::StorageFailure)?;

        let config = PolicyConfig::decode(&mut dec).map_err(|_| TaErrorCode::StorageFailure)?;
        let mut policy = PolicyState::new(gvr, gfv, admin_policy, config)
            .map_err(|_| TaErrorCode::StorageFailure)?;
        policy.admin_nonce = admin_nonce;

        let key_count = dec.read_u32().map_err(|_| TaErrorCode::StorageFailure)? as usize;
        if key_count > MAX_VALIDATORS {
            return Err(TaErrorCode::StorageFailure);
        }
        let mut keys = BTreeMap::new();
        for _ in 0..key_count {
            let pk = dec
                .read_fixed::<48>()
                .map_err(|_| TaErrorCode::StorageFailure)?;
            let sk_ref = dec
                .read_fixed_ref::<32>()
                .map_err(|_| TaErrorCode::StorageFailure)?;
            let sk = BlsSecretKey::from_bytes(sk_ref).map_err(|_| TaErrorCode::StorageFailure)?;
            let derived = sk.public_key().map_err(|_| TaErrorCode::StorageFailure)?;
            if derived != pk {
                return Err(TaErrorCode::StorageFailure);
            }
            if keys.insert(pk, sk).is_some() {
                return Err(TaErrorCode::StorageFailure);
            }
        }
        dec.finish().map_err(|_| TaErrorCode::StorageFailure)?;

        Ok(Self {
            policy,
            import_key,
            keys,
        })
    }
}

struct SealedState {
    vault: VaultState,
    slashing: SlashingDb,
}

enum EngineState {
    Uninitialized,
    Ready(Box<SealedState>),
    /// Fail-closed state entered if a partial multi-slot RPMB admin commit failed AND
    /// reloading `(sdir, swm)` from RPMB also failed (`RT2-01`). Blocks ALL commands
    /// (including `CMD_INIT` and `CMD_SIGN_BATCH`) with `TaErrorCode::StorageFailure`
    /// until the TA restarts cleanly and `open()` re-verifies RPMB integrity.
    Faulted,
}

/// Core TrustZone / OP-TEE Ethereum Validator Signing Engine.
///
/// Orchestrates:
/// 1. Pre-decode `CMD_ADMIN` V3 M-of-N SHA-256 pre-hash authentication (`RT-02`, zero heap on forgery)
/// 2. Encrypted X25519 + HKDF-SHA256 + ChaCha20-Poly1305 BLS key import (`RT-01`)
/// 3. In-TA SSZ `compute_payload_signing_root` (all 18 v1.4.0 types, zero heap alloc)
/// 4. Optional `expected_signing_root` constant-time tamper detection & locked policy checks
/// 5. EIP-3076 minimal slashing checks + intra-batch conflict detection
/// 6. Strict 3-object split RPMB persistence (`vault`/`sdir`/`swm`, `RT-03`, `RT2-01`): hot-path
///    `CMD_SIGN_BATCH` writes ONLY compact `tz_signer_swm_v2` (25B/validator, zero secret key churn)
///    strictly BEFORE `blst` signing, and partial admin failures never desync RAM from RPMB.
pub struct SignerEngine<S: SecureStorage> {
    storage: S,
    state: EngineState,
}

impl<S: SecureStorage> SignerEngine<S> {
    /// Opens the signer engine, recovering crash-consistently from the 3-object RPMB partition.
    pub fn open(storage: S) -> Result<Self, TaErrorCode> {
        let vault_opt = storage
            .load_slot(StorageSlot::Vault)
            .map_err(|_| TaErrorCode::StorageFailure)?;
        let sdir_opt = storage
            .load_slot(StorageSlot::SlashingDir)
            .map_err(|_| TaErrorCode::StorageFailure)?;
        let swm_opt = storage
            .load_slot(StorageSlot::SlashingWatermarks)
            .map_err(|_| TaErrorCode::StorageFailure)?;

        let state = match vault_opt {
            None => {
                // Fail closed if watermarks already exist on RPMB while vault is absent:
                // never permit re-init to wipe historical slashing watermarks (`RT-03`).
                if let Some(swm_bytes) = swm_opt {
                    let has_watermarks = SlashingDb::swm_has_non_empty_watermarks(&swm_bytes)
                        .map_err(|_| TaErrorCode::StorageFailure)?;
                    if has_watermarks {
                        return Err(TaErrorCode::StorageFailure);
                    }
                }
                EngineState::Uninitialized
            }
            Some(mut vault_bytes) => {
                let vault = VaultState::decode_vault(&vault_bytes);
                vault_bytes.zeroize();
                let vault = vault?;

                let sdir_bytes = sdir_opt.ok_or(TaErrorCode::StorageFailure)?;
                let swm_bytes = swm_opt.ok_or(TaErrorCode::StorageFailure)?;
                let slashing = SlashingDb::decode_split(&sdir_bytes, &swm_bytes)
                    .map_err(|_| TaErrorCode::StorageFailure)?;

                if *slashing.genesis_validators_root() != vault.policy.genesis_validators_root {
                    return Err(TaErrorCode::StorageFailure);
                }
                // Every active key in vault MUST be registered in append-only sdir.
                for pk in vault.keys.keys() {
                    if !slashing.contains_pubkey(pk) {
                        return Err(TaErrorCode::StorageFailure);
                    }
                }
                EngineState::Ready(Box::new(SealedState { vault, slashing }))
            }
        };

        Ok(Self { storage, state })
    }

    pub fn is_initialized(&self) -> bool {
        matches!(self.state, EngineState::Ready(_))
    }

    fn ready_state(&self) -> Result<&SealedState, TaErrorCode> {
        match &self.state {
            EngineState::Ready(s) => Ok(s),
            EngineState::Uninitialized => Err(TaErrorCode::NotInitialized),
            EngineState::Faulted => Err(TaErrorCode::StorageFailure),
        }
    }

    /// Reloads `state.slashing` from durable RPMB `(sdir, swm)` after a partial multi-slot
    /// admin commit failure (`RT2-01`). Enters fail-closed `EngineState::Faulted` if storage
    /// cannot be reloaded or fails consistency checks so RAM can NEVER lag durable RPMB.
    fn reload_slashing_or_fault(&mut self) {
        let expected_gvr = match &self.state {
            EngineState::Ready(s) => s.vault.policy.genesis_validators_root,
            _ => return,
        };
        let reloaded = (|| -> Result<SlashingDb, ()> {
            let sdir_bytes = self
                .storage
                .load_slot(StorageSlot::SlashingDir)
                .map_err(|_| ())?
                .ok_or(())?;
            let swm_bytes = self
                .storage
                .load_slot(StorageSlot::SlashingWatermarks)
                .map_err(|_| ())?
                .ok_or(())?;
            let db = SlashingDb::decode_split(&sdir_bytes, &swm_bytes).map_err(|_| ())?;
            if *db.genesis_validators_root() != expected_gvr {
                return Err(());
            }
            Ok(db)
        })();
        match reloaded {
            Ok(db) => {
                if let EngineState::Ready(state) = &mut self.state {
                    state.slashing = db;
                }
            }
            Err(()) => {
                self.state = EngineState::Faulted;
            }
        }
    }

    pub fn storage(&self) -> &S {
        &self.storage
    }

    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the engine and returns the underlying storage backend (useful for reboot persistence tests).
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Dispatches a framed binary TA command with strict pre-commit output-buffer verification (`RT4-02`).
    ///
    /// If the caller's output buffer (`max_out_len`) is smaller than the required framed response size,
    /// returns `Err(required_len)` **strictly BEFORE any `commit_slot(...)`** so non-idempotent RPMB
    /// mutations (slashing watermarks, `admin_nonce`, generated keys) are NEVER burned on `ShortBuffer`.
    pub fn dispatch_command_bounded<E: EntropySource>(
        &mut self,
        cmd_id: u32,
        input_framed: &[u8],
        max_out_len: usize,
        rng: &mut E,
    ) -> Result<Vec<u8>, usize> {
        if max_out_len < MAX_TA_ERROR_FRAMED_LEN {
            return Err(MAX_TA_ERROR_FRAMED_LEN);
        }
        let out = match cmd_id {
            CMD_INIT => match InitRequest::from_framed_bytes(input_framed) {
                Ok(req) => {
                    if max_out_len < MAX_INIT_RESPONSE_FRAMED_LEN {
                        return Err(MAX_INIT_RESPONSE_FRAMED_LEN);
                    }
                    encode_ta_result(self.handle_init(req, rng))
                }
                Err(_) => {
                    TaResult::<InitResponse>::Err(TaErrorCode::WireDecodeFailed).to_framed_bytes()
                }
            },
            // RT-02 + RT4-02: Authenticate nonce + Ed25519 BEFORE decoding `AdminAction`,
            // then verify exact required response byte length BEFORE any RPMB `commit_slot`!
            CMD_ADMIN => {
                return self.dispatch_admin_framed_bounded(input_framed, max_out_len, rng);
            }
            CMD_GET_PUBKEYS => {
                if !input_framed.is_empty() {
                    let mut dec = Decoder::new(input_framed);
                    if dec.read_header().is_err() || dec.finish().is_err() {
                        return Ok(TaResult::<GetPubkeysResponse>::Err(
                            TaErrorCode::WireDecodeFailed,
                        )
                        .to_framed_bytes());
                    }
                }
                encode_ta_result(self.handle_get_pubkeys())
            }
            CMD_SIGN_BATCH => match SignBatchRequest::from_framed_bytes(input_framed) {
                Ok(req) => {
                    if req.items.is_empty() || req.items.len() > tz_signer_wire::MAX_BATCH_SIZE {
                        return Ok(TaResult::<SignBatchResponse>::Err(
                            TaErrorCode::WireDecodeFailed,
                        )
                        .to_framed_bytes());
                    }
                    let required = 10usize.saturating_add(req.items.len().saturating_mul(97));
                    if max_out_len < required {
                        return Err(required);
                    }
                    encode_ta_result(self.handle_sign_batch(req))
                }
                Err(_) => TaResult::<SignBatchResponse>::Err(TaErrorCode::WireDecodeFailed)
                    .to_framed_bytes(),
            },
            CMD_GET_STATUS => {
                if !input_framed.is_empty() {
                    let mut dec = Decoder::new(input_framed);
                    if dec.read_header().is_err() || dec.finish().is_err() {
                        return Ok(
                            TaResult::<StatusResponse>::Err(TaErrorCode::WireDecodeFailed)
                                .to_framed_bytes(),
                        );
                    }
                }
                encode_ta_result(self.handle_get_status())
            }
            _ => TaResult::<InitResponse>::Err(TaErrorCode::WireDecodeFailed).to_framed_bytes(),
        };
        if out.len() > max_out_len {
            return Err(out.len());
        }
        Ok(out)
    }

    /// Dispatches a framed binary TA command (`CMD_INIT`, `CMD_ADMIN`, `CMD_GET_PUBKEYS`,
    /// `CMD_SIGN_BATCH`, `CMD_GET_STATUS`) without an output-buffer cap.
    pub fn dispatch_command<E: EntropySource>(
        &mut self,
        cmd_id: u32,
        input_framed: &[u8],
        rng: &mut E,
    ) -> Vec<u8> {
        self.dispatch_command_bounded(cmd_id, input_framed, usize::MAX, rng)
            .unwrap_or_else(|_| {
                TaResult::<InitResponse>::Err(TaErrorCode::InternalError).to_framed_bytes()
            })
    }

    #[inline(never)]
    fn dispatch_admin_framed_bounded<E: EntropySource>(
        &mut self,
        input_framed: &[u8],
        max_out_len: usize,
        rng: &mut E,
    ) -> Result<Vec<u8>, usize> {
        let split = match split_framed_admin_envelope(input_framed) {
            Ok(parts) => parts,
            Err(_) => {
                return Ok(
                    TaResult::<AdminResponse>::Err(TaErrorCode::WireDecodeFailed).to_framed_bytes(),
                );
            }
        };

        let next_nonce = {
            let state = match self.ready_state() {
                Ok(s) => s,
                Err(code) => return Ok(TaResult::<AdminResponse>::Err(code).to_framed_bytes()),
            };
            match state.vault.policy.verify_admin_raw(
                split.nonce,
                split.raw_action,
                split.signatures(),
            ) {
                Ok(n) => n,
                Err(e) => {
                    return Ok(
                        TaResult::<AdminResponse>::Err(map_policy_admin_err(e)).to_framed_bytes()
                    );
                }
            }
        };

        // Only decode/allocate `AdminAction` AFTER strict M-of-N Ed25519 + nonce authentication succeeded.
        let action = match AdminAction::from_bytes(split.raw_action) {
            Ok(a) => a,
            Err(_) => {
                return Ok(
                    TaResult::<AdminResponse>::Err(TaErrorCode::WireDecodeFailed).to_framed_bytes(),
                );
            }
        };

        // RT4-02: Compute exact required framed response length BEFORE any RPMB mutation!
        let required_len = match &action {
            AdminAction::GenerateKey
            | AdminAction::ImportEncryptedKey { .. }
            | AdminAction::DisableKey { .. } => 55,
            AdminAction::UpdatePolicy(_) => 7,
            AdminAction::ImportSlashingInterchange(_) => 8,
            AdminAction::ExportSlashingWatermarks => {
                let state = match self.ready_state() {
                    Ok(s) => s,
                    Err(code) => return Ok(TaResult::<AdminResponse>::Err(code).to_framed_bytes()),
                };
                state.slashing.encoded_export_framed_len()
            }
            AdminAction::RotateAdminSet(p) => {
                12usize.saturating_add(p.signers.len().saturating_mul(32))
            }
            AdminAction::RotateImportKey => 39,
            AdminAction::SignPreSignedExit { .. } => MAX_PRESIGNED_EXIT_RESPONSE_FRAMED_LEN,
        };
        if required_len > max_out_len {
            return Err(required_len);
        }

        let out = encode_ta_result(self.apply_verified_admin_action(next_nonce, action, rng));
        if out.len() > max_out_len {
            return Err(out.len());
        }
        Ok(out)
    }

    /// `CMD_INIT`: one-time initialization sealing GVR, genesis fork version, M-of-N Ed25519 admin
    /// policy, TA-generated X25519 import transport keypair (`RT-01`), and initial policy.
    ///
    /// Crash-safe write ordering: `sdir` (0) -> `swm` (0) -> `vault` (commit point).
    #[inline(never)]
    pub fn handle_init<E: EntropySource>(
        &mut self,
        req: InitRequest,
        rng: &mut E,
    ) -> Result<InitResponse, TaErrorCode> {
        match &self.state {
            EngineState::Ready(_) => return Err(TaErrorCode::AlreadyInitialized),
            EngineState::Faulted => return Err(TaErrorCode::StorageFailure),
            EngineState::Uninitialized => {}
        }
        let policy = PolicyState::new(
            req.genesis_validators_root,
            req.genesis_fork_version,
            req.admin_policy,
            req.initial_policy,
        )
        .map_err(|_| TaErrorCode::InvalidPolicy)?;

        let mut import_sk_bytes = Zeroizing::new([0u8; 32]);
        if rng.fill_random(import_sk_bytes.as_mut_slice()).is_err() {
            return Err(TaErrorCode::InternalError);
        }
        let import_key = X25519ImportSecretKey::from_bytes(&import_sk_bytes)
            .map_err(|_| TaErrorCode::InternalError)?;
        drop(import_sk_bytes);
        let import_pubkey = import_key.public_key();

        let slashing = SlashingDb::new(req.genesis_validators_root);
        let vault = VaultState {
            policy,
            import_key,
            keys: BTreeMap::new(),
        };

        // Crash-safe init order: sdir -> swm -> vault (vault existence is the init commit point).
        let sdir_blob = slashing.encode_dir();
        self.storage
            .commit_slot(StorageSlot::SlashingDir, &sdir_blob)
            .map_err(|_| TaErrorCode::StorageFailure)?;

        let swm_blob = slashing
            .encode_watermarks_with_staged(None)
            .map_err(|_| TaErrorCode::StorageFailure)?;
        self.storage
            .commit_slot(StorageSlot::SlashingWatermarks, &swm_blob)
            .map_err(|_| TaErrorCode::StorageFailure)?;

        let vault_blob = vault.encode_vault();
        let commit_res = self
            .storage
            .commit_slot(StorageSlot::Vault, vault_blob.as_slice());
        drop(vault_blob);
        commit_res.map_err(|_| TaErrorCode::StorageFailure)?;

        let resp = InitResponse {
            genesis_validators_root: vault.policy.genesis_validators_root,
            admin_nonce: vault.policy.admin_nonce,
            import_pubkey,
        };
        self.state = EngineState::Ready(Box::new(SealedState { vault, slashing }));
        Ok(resp)
    }

    /// `CMD_ADMIN` typed entry point: verifies `TZ-SIGNER-ADMIN-V3` SHA-256 pre-hash M-of-N Ed25519 signatures
    /// + strict monotonic `admin_nonce`, then persists across the 3-object split in crash-safe order.
    pub fn handle_admin<E: EntropySource>(
        &mut self,
        env: AdminCommandEnvelope,
        rng: &mut E,
    ) -> Result<AdminResponse, TaErrorCode> {
        let next_nonce = {
            let state = self.ready_state()?;
            state
                .vault
                .policy
                .verify_admin_command(&env)
                .map_err(map_policy_admin_err)?
        };
        self.apply_verified_admin_action(next_nonce, env.action, rng)
    }

    #[inline(never)]
    fn apply_verified_admin_action<E: EntropySource>(
        &mut self,
        next_nonce: u64,
        action: AdminAction,
        rng: &mut E,
    ) -> Result<AdminResponse, TaErrorCode> {
        let (mut next_policy, mut next_import_key, mut next_keys, mut next_slashing, prev_dir_len) = {
            let state = self.ready_state()?;
            (
                state.vault.policy.clone(),
                state.vault.import_key.clone(),
                state.vault.keys.clone(),
                state.slashing.clone(),
                state.slashing.record_count(),
            )
        };
        next_policy.admin_nonce = next_nonce;
        let mut write_swm = false;
        let mut deferred_presigned_exit: Option<(Bytes48, u64, u64, Root)> = None;

        let response = match action {
            AdminAction::GenerateKey => {
                let active_count = next_keys
                    .keys()
                    .filter(|pk| !next_slashing.is_tombstoned(pk))
                    .count();
                if active_count >= MAX_VALIDATORS {
                    return Err(TaErrorCode::KeyCapacityExceeded);
                }
                let mut ikm = Zeroizing::new([0u8; 64]);
                if rng.fill_random(ikm.as_mut_slice()).is_err() {
                    return Err(TaErrorCode::InternalError);
                }
                let sk = BlsSecretKey::key_gen(ikm.as_slice())
                    .map_err(|_| TaErrorCode::InvalidKeyMaterial)?;
                drop(ikm);
                let pubkey = sk.public_key().map_err(|_| TaErrorCode::InternalError)?;
                next_keys.insert(pubkey, sk);
                next_slashing
                    .register_or_reactivate(pubkey)
                    .map_err(|_| TaErrorCode::KeyCapacityExceeded)?;
                write_swm = true;
                AdminResponse::KeyGenerated { pubkey }
            }
            AdminAction::ImportEncryptedKey {
                ephemeral_pubkey,
                ciphertext,
            } => {
                // RT-01: Decrypt strictly inside Secure World using TA static X25519 import key.
                let sk = next_import_key
                    .decrypt_bls_key(
                        &ephemeral_pubkey,
                        &ciphertext,
                        &next_policy.genesis_validators_root,
                        next_nonce,
                    )
                    .map_err(|_| TaErrorCode::InvalidKeyMaterial)?;
                let pubkey = sk
                    .public_key()
                    .map_err(|_| TaErrorCode::InvalidKeyMaterial)?;
                let already_active =
                    next_keys.contains_key(&pubkey) && !next_slashing.is_tombstoned(&pubkey);
                let active_count = next_keys
                    .keys()
                    .filter(|pk| !next_slashing.is_tombstoned(pk))
                    .count();
                if !already_active && active_count >= MAX_VALIDATORS {
                    return Err(TaErrorCode::KeyCapacityExceeded);
                }
                next_keys.insert(pubkey, sk);
                // Tombstone invariant: strictly preserves any existing watermarks!
                next_slashing
                    .register_or_reactivate(pubkey)
                    .map_err(|_| TaErrorCode::KeyCapacityExceeded)?;
                write_swm = true;
                AdminResponse::KeyImported { pubkey }
            }
            AdminAction::DisableKey { pubkey } => {
                if next_keys.remove(&pubkey).is_none() {
                    return Err(TaErrorCode::KeyNotFound);
                }
                // Tombstone invariant: permanently retains slashing watermarks in RPMB!
                next_slashing
                    .mark_tombstone(pubkey)
                    .map_err(|_| TaErrorCode::KeyCapacityExceeded)?;
                write_swm = true;
                AdminResponse::KeyDisabled { pubkey }
            }
            AdminAction::UpdatePolicy(new_config) => {
                PolicyState::validate_policy_config(&new_config)
                    .map_err(|_| TaErrorCode::InvalidPolicy)?;
                next_policy.config = new_config;
                AdminResponse::PolicyUpdated
            }
            AdminAction::ImportSlashingInterchange(interchange) => {
                let res = next_slashing
                    .import_interchange(&interchange)
                    .map_err(|e| match e {
                        SlashingError::GenesisValidatorsRootMismatch => {
                            TaErrorCode::GenesisValidatorsRootMismatch
                        }
                        SlashingError::UnsupportedInterchangeVersion => {
                            TaErrorCode::UnsupportedInterchangeVersion
                        }
                        SlashingError::CapacityExceeded => TaErrorCode::KeyCapacityExceeded,
                        SlashingError::InterchangeLimitExceeded => TaErrorCode::WireDecodeFailed,
                        _ => TaErrorCode::StorageFailure,
                    })?;
                write_swm = true;
                AdminResponse::InterchangeImported {
                    contains_slashable_data: res.contains_slashable_data,
                }
            }
            AdminAction::ExportSlashingWatermarks => {
                let exported = next_slashing.export_interchange();
                AdminResponse::WatermarksExported(exported)
            }
            AdminAction::RotateAdminSet(new_admin_policy) => {
                PolicyState::validate_admin_policy(&new_admin_policy)
                    .map_err(|_| TaErrorCode::InvalidPolicy)?;
                next_policy.admin_policy = new_admin_policy.clone();
                AdminResponse::AdminSetRotated(new_admin_policy)
            }
            AdminAction::RotateImportKey => {
                let mut import_sk_bytes = Zeroizing::new([0u8; 32]);
                if rng.fill_random(import_sk_bytes.as_mut_slice()).is_err() {
                    return Err(TaErrorCode::InternalError);
                }
                let new_import_key = X25519ImportSecretKey::from_bytes(&import_sk_bytes)
                    .map_err(|_| TaErrorCode::InternalError)?;
                drop(import_sk_bytes);
                let new_import_pubkey = new_import_key.public_key();
                next_import_key = new_import_key;
                AdminResponse::ImportKeyRotated { new_import_pubkey }
            }
            AdminAction::SignPreSignedExit {
                pubkey,
                epoch,
                validator_index,
                fork_info,
            } => {
                if !next_keys.contains_key(&pubkey) || next_slashing.is_tombstoned(&pubkey) {
                    return Err(TaErrorCode::KeyNotFound);
                }
                if !bool::from(
                    fork_info
                        .genesis_validators_root
                        .ct_eq(&next_policy.genesis_validators_root),
                ) {
                    return Err(TaErrorCode::GenesisValidatorsRootMismatch);
                }
                // LR-FW-02: Require explicit EIP-7044 Capella fork pinning so SignPreSignedExit
                // can never silently emit an invalid non-EIP-7044 exit on post-Deneb chains.
                if next_policy.config.capella_fork_version.is_none() {
                    return Err(TaErrorCode::InvalidPolicy);
                }
                let exit_payload = SigningPayload::VoluntaryExit {
                    fork_info,
                    voluntary_exit: VoluntaryExit {
                        epoch,
                        validator_index,
                    },
                };
                let signing_root =
                    compute_payload_signing_root(&exit_payload, &next_policy.signing_context())
                        .map_err(|_| TaErrorCode::InvalidPolicy)?;
                // Defer BLS signing until AFTER `Vault` (`admin_nonce`) durably commits to RPMB.
                deferred_presigned_exit = Some((pubkey, epoch, validator_index, signing_root));
                AdminResponse::PolicyUpdated
            }
        };

        // RT4-06: Auto-prune any previously tombstoned keys orphaned in `vault.keys` by an
        // unretried partial `DisableKey` failure (`swm` committed, `Vault` failed) so they
        // are scrubbed, zeroized on drop, and never permanently consume `MAX_VALIDATORS`.
        next_keys.retain(|pk, _| !next_slashing.is_tombstoned(pk));

        let write_sdir = next_slashing.record_count() > prev_dir_len;

        // Crash-safe commit order (`RT-03`, `RT2-01`):
        // 1) sdir (append-only, if new pubkeys added)
        // 2) swm (monotonically updated / tombstoned watermarks)
        // 3) vault (keys/policy/admin_nonce commit point)
        //
        // Crucial invariant (`RT2-01`): `tz-signer-ta` is `TA_FLAG_SINGLE_INSTANCE` and stays
        // alive across `StorageFailure` errors without rebooting. In-memory `state.slashing`
        // MUST stay strictly synchronized with durable RPMB `(sdir, swm)` immediately after
        // each slashing slot commits so RAM can NEVER lag RPMB or overwrite `swm` backward!
        if write_sdir {
            let sdir_blob = next_slashing.encode_dir();
            if self
                .storage
                .commit_slot(StorageSlot::SlashingDir, &sdir_blob)
                .is_err()
            {
                return Err(TaErrorCode::StorageFailure);
            }
        }
        if write_swm {
            let swm_blob = match next_slashing.encode_watermarks_with_staged(None) {
                Ok(b) => b,
                Err(_) => {
                    if write_sdir {
                        self.reload_slashing_or_fault();
                    }
                    return Err(TaErrorCode::StorageFailure);
                }
            };
            if self
                .storage
                .commit_slot(StorageSlot::SlashingWatermarks, &swm_blob)
                .is_err()
            {
                if write_sdir {
                    // `sdir` already durably extended on RPMB: reload `(sdir, swm)` into RAM
                    // (or enter fail-closed `EngineState::Faulted` if reload fails).
                    self.reload_slashing_or_fault();
                }
                return Err(TaErrorCode::StorageFailure);
            }
            // `swm` (and `sdir`) are now durably committed on RPMB: immediately advance RAM
            // `state.slashing` BEFORE `Vault` commit so a `Vault` write failure can NEVER leave
            // stale lower watermarks or an un-tombstoned key in RAM on the live TA!
            if let EngineState::Ready(state) = &mut self.state {
                state.slashing = next_slashing;
            }
        }

        let next_vault = VaultState {
            policy: next_policy,
            import_key: next_import_key,
            keys: next_keys,
        };
        let vault_blob = next_vault.encode_vault();
        let commit_res = self
            .storage
            .commit_slot(StorageSlot::Vault, vault_blob.as_slice());
        drop(vault_blob);
        commit_res.map_err(|_| TaErrorCode::StorageFailure)?;

        // RT6-08 / FW-05: Advance RAM `state.vault` IMMEDIATELY after durable RPMB Vault commit
        // (before any deferred BLS signing) so in-memory `admin_nonce` can never lag RPMB on error.
        if let EngineState::Ready(state) = &mut self.state {
            state.vault = next_vault;
        }

        let final_response = match deferred_presigned_exit {
            Some((pubkey, epoch, validator_index, signing_root)) => {
                let state = self.ready_state()?;
                let sk = state
                    .vault
                    .keys
                    .get(&pubkey)
                    .ok_or(TaErrorCode::KeyNotFound)?;
                let signature = sk
                    .sign(&signing_root)
                    .map_err(|_| TaErrorCode::InternalError)?;
                AdminResponse::PreSignedExit {
                    pubkey,
                    epoch,
                    validator_index,
                    signing_root,
                    signature,
                }
            }
            None => response,
        };

        Ok(final_response)
    }

    /// `CMD_GET_PUBKEYS`: returns all active non-tombstoned validator BLS public keys (sorted deterministically).
    #[inline(never)]
    pub fn handle_get_pubkeys(&self) -> Result<GetPubkeysResponse, TaErrorCode> {
        let state = self.ready_state()?;
        Ok(GetPubkeysResponse {
            pubkeys: state
                .vault
                .keys
                .keys()
                .copied()
                .filter(|pk| !state.slashing.is_tombstoned(pk))
                .collect(),
        })
    }

    /// `CMD_GET_STATUS`: returns read-only status metadata including TA `import_pubkey` (zero secret material).
    #[inline(never)]
    pub fn handle_get_status(&self) -> Result<StatusResponse, TaErrorCode> {
        match &self.state {
            EngineState::Uninitialized => Ok(StatusResponse {
                initialized: false,
                genesis_validators_root: [0u8; 32],
                genesis_fork_version: [0u8; 4],
                admin_nonce: 0,
                admin_threshold: 0,
                admin_pubkeys: Vec::new(),
                import_pubkey: [0u8; 32],
                active_key_count: 0,
                tombstone_count: 0,
                policy: PolicyConfig::default(),
            }),
            EngineState::Faulted => Err(TaErrorCode::StorageFailure),
            EngineState::Ready(s) => {
                let active = s
                    .vault
                    .keys
                    .keys()
                    .filter(|pk| !s.slashing.is_tombstoned(pk))
                    .count();
                Ok(StatusResponse {
                    initialized: true,
                    genesis_validators_root: s.vault.policy.genesis_validators_root,
                    genesis_fork_version: s.vault.policy.genesis_fork_version,
                    admin_nonce: s.vault.policy.admin_nonce,
                    admin_threshold: s.vault.policy.admin_policy.threshold,
                    admin_pubkeys: s.vault.policy.admin_policy.signers.clone(),
                    import_pubkey: s.vault.import_key.public_key(),
                    active_key_count: u32::try_from(active).unwrap_or(u32::MAX),
                    tombstone_count: u32::try_from(s.slashing.tombstone_count())
                        .unwrap_or(u32::MAX),
                    policy: s.vault.policy.config.clone(),
                })
            }
        }
    }

    /// `CMD_SIGN_BATCH`: Group-Commit signing pipeline (1..=64 items).
    ///
    /// Hot-path RPMB write writes **ONLY** compact `tz_signer_swm_v2` (25B/validator, 0 secret bytes
    /// touched or rewritten), strictly BEFORE any BLS signature is generated (`RT-03`).
    #[inline(never)]
    pub fn handle_sign_batch(
        &mut self,
        req: SignBatchRequest,
    ) -> Result<SignBatchResponse, TaErrorCode> {
        if req.items.is_empty() || req.items.len() > tz_signer_wire::MAX_BATCH_SIZE {
            return Err(TaErrorCode::WireDecodeFailed);
        }
        let state = match &mut self.state {
            EngineState::Ready(s) => s,
            EngineState::Uninitialized => return Err(TaErrorCode::NotInitialized),
            EngineState::Faulted => return Err(TaErrorCode::StorageFailure),
        };
        let ctx = state.vault.policy.signing_context();
        let n = req.items.len();

        let mut pre_errors: Vec<Option<SignErrorCode>> = vec![None; n];
        let mut candidates: Vec<Option<(Bytes48, Root)>> = vec![None; n];
        let mut slashable_duties: Vec<Option<SlashableDuty>> = vec![None; n];

        // Phase 1: Validate key existence & non-tombstone (`RT2-01`), GVR, SSZ signing root,
        // tamper check, and policy locks.
        for (i, item) in req.items.iter().enumerate() {
            if !state.vault.keys.contains_key(&item.pubkey)
                || state.slashing.is_tombstoned(&item.pubkey)
            {
                pre_errors[i] = Some(SignErrorCode::UnknownPubkey);
                continue;
            }
            if state
                .vault
                .policy
                .check_genesis_validators_root(&item.payload)
                .is_err()
            {
                pre_errors[i] = Some(SignErrorCode::GenesisValidatorsRootMismatch);
                continue;
            }
            let signing_root = match compute_payload_signing_root(&item.payload, &ctx) {
                Ok(r) => r,
                Err(_) => {
                    pre_errors[i] = Some(SignErrorCode::InvalidRequest);
                    continue;
                }
            };
            if let Some(expected) = item.expected_signing_root {
                if !bool::from(signing_root.ct_eq(&expected)) {
                    pre_errors[i] = Some(SignErrorCode::SigningRootMismatch);
                    continue;
                }
            }
            if let Err(err) = state
                .vault
                .policy
                .check_payload_policy(&item.pubkey, &item.payload)
            {
                pre_errors[i] = Some(map_policy_sign_err(err));
                continue;
            }

            slashable_duties[i] = extract_slashable_duty(item.pubkey, &item.payload);
            candidates[i] = Some((item.pubkey, signing_root));
        }

        // Phase 2: EIP-3076 minimal slashing check + intra-batch conflict detection (staged only).
        let (slashing_outcomes, staged) = state.slashing.check_and_stage_batch(&slashable_duties);
        for (i, outcome) in slashing_outcomes.into_iter().enumerate() {
            if let Err(err) = outcome {
                pre_errors[i] = Some(map_slashing_sign_err(err));
                candidates[i] = None;
            }
        }

        // Phase 3: Strict Write-Ahead Commit of ONLY `tz_signer_swm_v2` BEFORE ANY BLS signing.
        if !staged.is_empty() {
            let swm_blob = state
                .slashing
                .encode_watermarks_with_staged(Some(&staged))
                .map_err(|_| TaErrorCode::StorageFailure)?;
            if self
                .storage
                .commit_slot(StorageSlot::SlashingWatermarks, &swm_blob)
                .is_err()
            {
                // Fail-closed: in-memory state untouched and ZERO signatures released!
                return Err(TaErrorCode::StorageFailure);
            }
            state
                .slashing
                .apply_staged(staged)
                .map_err(|_| TaErrorCode::StorageFailure)?;
        }

        // Phase 4: Release BLS12-381 Eth2 POP signatures ONLY after durable RPMB swm commit.
        let mut results = Vec::with_capacity(n);
        for i in 0..n {
            if let Some(err) = pre_errors[i] {
                results.push(SignItemResult::Error(err));
                continue;
            }
            match candidates[i] {
                Some((pubkey, signing_root)) => match state.vault.keys.get(&pubkey) {
                    Some(sk) => match sk.sign(&signing_root) {
                        Ok(sig) => results.push(SignItemResult::Signature(sig)),
                        Err(_) => results
                            .push(SignItemResult::Error(SignErrorCode::StorageOrInternalError)),
                    },
                    None => results.push(SignItemResult::Error(SignErrorCode::UnknownPubkey)),
                },
                None => results.push(SignItemResult::Error(SignErrorCode::StorageOrInternalError)),
            }
        }

        Ok(SignBatchResponse { results })
    }
}

fn map_policy_admin_err(e: PolicyError) -> TaErrorCode {
    match e {
        PolicyError::InvalidAdminNonce | PolicyError::NonceOverflow => {
            TaErrorCode::InvalidAdminNonce
        }
        PolicyError::UnauthorizedAdmin => TaErrorCode::UnauthorizedAdmin,
        _ => TaErrorCode::InvalidPolicy,
    }
}

fn map_policy_sign_err(e: PolicyError) -> SignErrorCode {
    match e {
        PolicyError::FeeRecipientNotAllowed => SignErrorCode::PolicyFeeRecipientNotAllowed,
        PolicyError::GasLimitExceeded => SignErrorCode::PolicyGasLimitExceeded,
        PolicyError::VoluntaryExitDisabled => SignErrorCode::PolicyVoluntaryExitDisabled,
        PolicyError::DepositDisabled => SignErrorCode::PolicyDepositDisabled,
        PolicyError::DepositForkVersionMismatch => SignErrorCode::PolicyDepositForkVersionMismatch,
        PolicyError::PayloadPubkeyMismatch => SignErrorCode::PolicyPayloadPubkeyMismatch,
        PolicyError::GenesisValidatorsRootMismatch => SignErrorCode::GenesisValidatorsRootMismatch,
        _ => SignErrorCode::PolicyViolation,
    }
}

fn map_slashing_sign_err(e: SlashingError) -> SignErrorCode {
    match e {
        SlashingError::BlockSlotNotGreaterThanHighest => SignErrorCode::SlashingBlockSlotTooLow,
        SlashingError::InvalidSourceTargetOrder => SignErrorCode::SlashingInvalidSourceTarget,
        SlashingError::SourceEpochLessThanHighest => SignErrorCode::SlashingSourceEpochTooLow,
        SlashingError::TargetEpochNotGreaterThanHighest => SignErrorCode::SlashingTargetEpochTooLow,
        _ => SignErrorCode::SlashingViolation,
    }
}

fn extract_slashable_duty(pubkey: Bytes48, payload: &SigningPayload) -> Option<SlashableDuty> {
    match payload {
        SigningPayload::Attestation { attestation, .. } => Some(SlashableDuty::Attestation {
            pubkey,
            source_epoch: attestation.source.epoch,
            target_epoch: attestation.target.epoch,
        }),
        SigningPayload::Block { block, .. } => Some(SlashableDuty::Block {
            pubkey,
            slot: block.slot,
        }),
        SigningPayload::BlockV2 { block, .. } => Some(SlashableDuty::Block {
            pubkey,
            slot: block.slot(),
        }),
        _ => None,
    }
}

fn encode_ta_result<T: WireEncode>(res: Result<T, TaErrorCode>) -> Vec<u8> {
    match res {
        Ok(v) => TaResult::Ok(v).to_framed_bytes(),
        Err(e) => TaResult::<T>::Err(e).to_framed_bytes(),
    }
}

#[cfg(test)]
mod encode_tests {
    use super::*;
    use crate::crypto::BlsSecretKey;
    use alloc::vec;
    use ed25519_dalek::SigningKey;
    use tz_signer_wire::NetworkPreset;

    #[test]
    fn encode_vault_exact_capacity_zero_reallocation_a02() {
        let gvr = [0x12; 32];
        let admin_pk = SigningKey::from_bytes(&[0x77; 32])
            .verifying_key()
            .to_bytes();
        let cfg = PolicyConfig {
            preset: NetworkPreset::Mainnet,
            fee_recipient_allowlist: vec![[0xAA; 20], [0xBB; 20], [0xCC; 20]],
            allow_any_fee_recipient: false,
            max_gas_limit: 60_000_000,
            allow_voluntary_exit: false,
            allow_deposit: false,
            capella_fork_version: Some([3, 0, 0, 0]),
        };
        let policy =
            PolicyState::new(gvr, [0, 0, 0, 1], AdminPolicy::single(admin_pk), cfg).unwrap();
        let import_key = X25519ImportSecretKey::from_bytes(&[0x44; 32]).unwrap();
        let mut keys = BTreeMap::new();
        for i in 1u8..=8 {
            let sk = BlsSecretKey::key_gen(&[i; 32]).unwrap();
            let pk = sk.public_key().unwrap();
            keys.insert(pk, sk);
        }
        let vault = VaultState {
            policy,
            import_key,
            keys,
        };
        let blob = vault.encode_vault();
        assert_eq!(blob.len(), blob.capacity());
        let decoded = VaultState::decode_vault(blob.as_slice()).unwrap();
        assert_eq!(decoded.keys.len(), 8);
        assert_eq!(
            decoded.import_key.public_key(),
            vault.import_key.public_key()
        );

        // RT4-01: Self-delimiting vault recovers cleanly when trailing stale bytes remain
        // after an interrupted best-effort `truncate()` on a shrunk vault, while rejecting
        // any single-bit flip in header, payload_len, payload, or SHA-256 tag.
        let mut with_tail = Zeroizing::new(blob.to_vec());
        with_tail.extend_from_slice(&[0xDE; 173]);
        let decoded_tail = VaultState::decode_vault(with_tail.as_slice()).unwrap();
        assert_eq!(decoded_tail.keys.len(), 8);

        for flip_idx in [0usize, 4, 5, 9, blob.len() / 2, blob.len() - 1] {
            let mut tampered = Zeroizing::new(with_tail.to_vec());
            tampered[flip_idx] ^= 0x01;
            assert!(
                VaultState::decode_vault(tampered.as_slice()).is_err(),
                "flip at byte {flip_idx} must be rejected"
            );
        }
        assert!(VaultState::decode_vault(&blob[..blob.len() - 1]).is_err());
    }
}
