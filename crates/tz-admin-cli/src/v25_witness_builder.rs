//! 100% offline zero-secret `.tzr5` public level-10 roots store and streaming 22-level
//! Merkle folder generating authenticated `544 B` `.tzw5` witnesses in two-level sharded paths.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::v25_witness::{
    v25_merkle_node, Tzw5WitnessFile, V25WitnessCache, TZW5_SUBTREE_SHIFT,
};
use tz_signer_wire::pq_v25::{
    LeanXmssV25PublicKey, V25_PUBLIC_PARAM_LEN, V25_ROOT_LEN, V25_UPPER_PATH_LEN,
};

pub const TZR5_MAGIC: [u8; 4] = *b"TZR5";
pub const TZR5_VERSION: u8 = 1;
pub const TZR5_HEADER_LEN: usize = 64;
pub const TZR5_TOTAL_SUBTREES: u32 = 1 << 22;
const IO_CHUNK_NODES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tzr5Header {
    pub slot_id: u8,
    pub public_param: [u8; V25_PUBLIC_PARAM_LEN],
    pub completed_subtrees: u32,
}

impl Tzr5Header {
    pub fn encode(&self) -> [u8; TZR5_HEADER_LEN] {
        let mut out = [0u8; TZR5_HEADER_LEN];
        out[0..4].copy_from_slice(&TZR5_MAGIC);
        out[4] = TZR5_VERSION;
        out[5] = self.slot_id;
        out[8..28].copy_from_slice(&self.public_param);
        out[28..32].copy_from_slice(&self.completed_subtrees.to_le_bytes());
        let tag: [u8; 32] = Sha256::digest(&out[..32]).into();
        out[32..64].copy_from_slice(&tag);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() != TZR5_HEADER_LEN {
            return Err(format!(
                "invalid .tzr5 header length: expected {TZR5_HEADER_LEN}, got {}",
                raw.len()
            ));
        }
        if raw[0..4] != TZR5_MAGIC || raw[4] != TZR5_VERSION || raw[6..8] != [0u8; 2] {
            return Err("invalid .tzr5 magic/version header".into());
        }
        let expected: [u8; 32] = Sha256::digest(&raw[..32]).into();
        if !bool::from(expected.ct_eq(&raw[32..64])) {
            return Err(".tzr5 header SHA-256 checksum mismatch".into());
        }
        let slot_id = raw[5];
        let mut public_param = [0u8; V25_PUBLIC_PARAM_LEN];
        public_param.copy_from_slice(&raw[8..28]);
        let completed_subtrees = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        if completed_subtrees > TZR5_TOTAL_SUBTREES {
            return Err(format!(
                ".tzr5 completed_subtrees {completed_subtrees} > {TZR5_TOTAL_SUBTREES}"
            ));
        }
        Ok(Self { slot_id, public_param, completed_subtrees })
    }
}

pub fn read_tzr5_header(path: &Path) -> Result<Tzr5Header, String> {
    let mut f = File::open(path).map_err(|e| format!("open '{}': {e}", path.display()))?;
    let meta = f.metadata().map_err(|e| format!("stat '{}': {e}", path.display()))?;
    let mut hdr_buf = [0u8; TZR5_HEADER_LEN];
    f.read_exact(&mut hdr_buf)
        .map_err(|e| format!("read .tzr5 header '{}': {e}", path.display()))?;
    let hdr = Tzr5Header::decode(&hdr_buf)?;
    let expected_len = TZR5_HEADER_LEN as u64 + u64::from(hdr.completed_subtrees) * (V25_ROOT_LEN as u64);
    if meta.len() != expected_len {
        return Err(format!(
            ".tzr5 file '{}' length {} != expected {} for {} subtrees",
            path.display(),
            meta.len(),
            expected_len,
            hdr.completed_subtrees
        ));
    }
    Ok(hdr)
}

/// Opens an existing `.tzr5` checkpoint (strictly verifying its SHA-256 header and
/// auto-truncating any uncommitted trailing bytes left by an interrupted append BEFORE the header
/// update), or creates a fresh `.tzr5` file. Rejects corrupt headers or truncated prefixes.
pub fn open_or_recover_tzr5(
    path: &Path,
    slot_id: u8,
    public_param: [u8; V25_PUBLIC_PARAM_LEN],
) -> Result<(File, Tzr5Header, u64), String> {
    if path.exists() {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("open '{}' rw: {e}", path.display()))?;
        let meta = f.metadata().map_err(|e| format!("stat '{}': {e}", path.display()))?;
        let mut hdr_buf = [0u8; TZR5_HEADER_LEN];
        f.read_exact(&mut hdr_buf)
            .map_err(|e| format!("read .tzr5 header '{}': {e}", path.display()))?;
        let hdr = Tzr5Header::decode(&hdr_buf)?;
        if hdr.slot_id != slot_id {
            return Err(format!(
                ".tzr5 '{}' slot_id {} != requested {slot_id}",
                path.display(),
                hdr.slot_id
            ));
        }
        if !bool::from(hdr.public_param.ct_eq(&public_param)) {
            return Err(format!(
                ".tzr5 '{}' public_param does not match TA ceremony public_param",
                path.display()
            ));
        }
        let expected_len =
            TZR5_HEADER_LEN as u64 + u64::from(hdr.completed_subtrees) * (V25_ROOT_LEN as u64);
        if meta.len() < expected_len {
            return Err(format!(
                ".tzr5 file '{}' truncated: length {} < expected {} for {} committed subtrees",
                path.display(),
                meta.len(),
                expected_len,
                hdr.completed_subtrees
            ));
        }
        let recovered_trailing_bytes = meta.len() - expected_len;
        if recovered_trailing_bytes > 0 {
            f.set_len(expected_len)
                .map_err(|e| format!("truncate uncommitted .tzr5 tail '{}': {e}", path.display()))?;
            f.sync_all()
                .map_err(|e| format!("fsync recovered .tzr5 '{}': {e}", path.display()))?;
        }
        return Ok((f, hdr, recovered_trailing_bytes));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    let hdr = Tzr5Header { slot_id, public_param, completed_subtrees: 0 };
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("create '{}': {e}", path.display()))?;
    f.write_all(&hdr.encode())
        .map_err(|e| format!("write .tzr5 header '{}': {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync '{}': {e}", path.display()))?;
    Ok((f, hdr, 0))
}

pub fn open_or_create_tzr5(
    path: &Path,
    slot_id: u8,
    public_param: [u8; V25_PUBLIC_PARAM_LEN],
) -> Result<(File, Tzr5Header), String> {
    let (f, hdr, _) = open_or_recover_tzr5(path, slot_id, public_param)?;
    Ok((f, hdr))
}

/// Appends sequential `(subtree_idx, root)` entries into `.tzr5`, calls `sync_data()` FIRST
/// so payload bytes are durable on disk before updating the SHA-256-authenticated header, then
/// writes the header and calls `sync_all()`.
pub fn append_tzr5_roots(
    file: &mut File,
    hdr: &mut Tzr5Header,
    roots: &[(u32, [u8; V25_ROOT_LEN])],
) -> Result<usize, String> {
    if roots.is_empty() {
        return Ok(0);
    }
    let mut appended = 0usize;
    let offset = TZR5_HEADER_LEN as u64 + u64::from(hdr.completed_subtrees) * (V25_ROOT_LEN as u64);
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek .tzr5 append: {e}"))?;
    let mut next_subtrees = hdr.completed_subtrees;
    for &(idx, root) in roots {
        if idx < next_subtrees {
            continue;
        }
        if idx != next_subtrees {
            return Err(format!(
                "non-contiguous level-10 subtree index {idx} (expected {next_subtrees})"
            ));
        }
        file.write_all(&root)
            .map_err(|e| format!("write .tzr5 root {idx}: {e}"))?;
        next_subtrees = next_subtrees
            .checked_add(1)
            .ok_or("completed_subtrees overflow")?;
        appended += 1;
    }
    if appended > 0 {
        file.sync_data()
            .map_err(|e| format!("sync_data .tzr5 payload before header update: {e}"))?;
        hdr.completed_subtrees = next_subtrees;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek .tzr5 header: {e}"))?;
        file.write_all(&hdr.encode())
            .map_err(|e| format!("update .tzr5 header: {e}"))?;
        file.sync_all().map_err(|e| format!("fsync .tzr5 header: {e}"))?;
    }
    Ok(appended)
}

/// Streams a complete `2^22`-root `.tzr5` file in bounded RAM (`< 2 MiB` + target range buffers),
/// folds all 22 upper levels, verifies the resulting level-32 root against `pk`, and optionally
/// writes authenticated `544 B` `.tzw5` witness files into `out_dir` (two-level sharded layout).
pub fn fold_and_build_witnesses(
    roots_file: &Path,
    pk: &LeanXmssV25PublicKey,
    out_dir: Option<&Path>,
    subtree_range: Option<(u32, u32)>,
    verify_only: bool,
) -> Result<Value, String> {
    let hdr = read_tzr5_header(roots_file)?;
    if hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
        return Err(format!(
            ".tzr5 '{}' is incomplete ({}/{} level-10 subtrees); finish ceremony first",
            roots_file.display(),
            hdr.completed_subtrees,
            TZR5_TOTAL_SUBTREES
        ));
    }
    let pk_pp = pk
        .try_public_param()
        .map_err(|_| "invalid xmss_pk public_param".to_string())?;
    let expected_root = pk
        .try_root()
        .map_err(|_| "invalid xmss_pk merkle_root".to_string())?;
    if !bool::from(hdr.public_param.ct_eq(&pk_pp)) {
        return Err(".tzr5 public_param does not match --xmss-pk public_param".into());
    }

    let range = if verify_only {
        None
    } else {
        let Some((start, end)) = subtree_range else {
            return Err("provide --count or --leaf-start/--leaf-end (or pass --verify-only)".into());
        };
        if start >= end || end > TZR5_TOTAL_SUBTREES {
            return Err(format!(
                "invalid subtree range [{start}, {end}) (valid: 0..{TZR5_TOTAL_SUBTREES})"
            ));
        }
        Some((start, end))
    };

    let mut min_cap = [0u32; V25_UPPER_PATH_LEN];
    let mut max_cap = [0u32; V25_UPPER_PATH_LEN];
    let mut level_bufs: Vec<Vec<[u8; V25_ROOT_LEN]>> = Vec::with_capacity(V25_UPPER_PATH_LEN);
    if let Some((start, end)) = range {
        for k in 0..V25_UPPER_PATH_LEN {
            let min_p = start >> k;
            let max_p = (end - 1) >> k;
            let lo = min_p & !1u32;
            let hi = max_p | 1u32;
            min_cap[k] = lo;
            max_cap[k] = hi;
            level_bufs.push(vec![[0u8; V25_ROOT_LEN]; (hi - lo + 1) as usize]);
        }
    }

    let mut file = File::open(roots_file)
        .map_err(|e| format!("open '{}': {e}", roots_file.display()))?;
    file.seek(SeekFrom::Start(TZR5_HEADER_LEN as u64))
        .map_err(|e| format!("seek .tzr5 body: {e}"))?;

    let mut frontier = [[0u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN];
    let mut raw_chunk = vec![0u8; IO_CHUNK_NODES * V25_ROOT_LEN];
    let mut final_root = None;
    let mut leaf_idx = 0u32;

    while leaf_idx < TZR5_TOTAL_SUBTREES {
        let batch = (TZR5_TOTAL_SUBTREES - leaf_idx).min(IO_CHUNK_NODES as u32) as usize;
        let byte_len = batch * V25_ROOT_LEN;
        file.read_exact(&mut raw_chunk[..byte_len])
            .map_err(|e| format!("read .tzr5 body at subtree {leaf_idx}: {e}"))?;
        for chunk in raw_chunk[..byte_len].chunks_exact(V25_ROOT_LEN) {
            let mut node = [0u8; V25_ROOT_LEN];
            node.copy_from_slice(chunk);
            let mut idx = leaf_idx;
            let mut k = 0usize;
            if range.is_some() && idx >= min_cap[0] && idx <= max_cap[0] {
                level_bufs[0][(idx - min_cap[0]) as usize] = node;
            }
            while k < V25_UPPER_PATH_LEN && ((leaf_idx >> k) & 1) == 1 {
                let left = frontier[k];
                idx >>= 1;
                k += 1;
                node = v25_merkle_node(&pk_pp, (TZW5_SUBTREE_SHIFT as usize) + k, idx, &[left, node]);
                if range.is_some()
                    && k < V25_UPPER_PATH_LEN
                    && idx >= min_cap[k]
                    && idx <= max_cap[k]
                {
                    level_bufs[k][(idx - min_cap[k]) as usize] = node;
                }
            }
            if k == V25_UPPER_PATH_LEN {
                final_root = Some(node);
            } else {
                frontier[k] = node;
            }
            leaf_idx += 1;
        }
    }

    let computed_root = final_root.ok_or("internal error: upper fold did not reach level 32")?;
    if !bool::from(computed_root.ct_eq(&expected_root)) {
        return Err(format!(
            "offline .tzr5 fold root mismatch: computed {} != expected {}",
            encode_hex_0x(&computed_root),
            encode_hex_0x(&expected_root)
        ));
    }

    if verify_only {
        return Ok(json!({
            "verified": true,
            "xmss_pk": encode_hex_0x(pk.as_bytes()),
            "computed_root": encode_hex_0x(&computed_root),
            "subtrees_total": TZR5_TOTAL_SUBTREES,
            "written_count": 0,
        }));
    }

    let out_dir = out_dir.ok_or("--out-dir is required unless --verify-only is set")?;
    let cache = V25WitnessCache::new(out_dir)
        .map_err(|e| format!("init witness cache '{}': {e}", out_dir.display()))?;
    let (start, end) = range.unwrap();
    let mut first_written: Option<String> = None;
    let mut written = 0u32;

    for s in start..end {
        let l10 = level_bufs[0][(s - min_cap[0]) as usize];
        let mut upper_path = [[0u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN];
        for k in 0..V25_UPPER_PATH_LEN {
            let sib = (s >> k) ^ 1;
            upper_path[k] = level_bufs[k][(sib - min_cap[k]) as usize];
        }
        let wf = Tzw5WitnessFile::new(pk, s << TZW5_SUBTREE_SHIFT, l10, upper_path)
            .map_err(|e| format!("verify built witness subtree {s}: {e}"))?;
        let path = cache
            .store(wf)
            .map_err(|e| format!("store .tzw5 subtree {s}: {e}"))?;
        if first_written.is_none() {
            first_written = Some(path.display().to_string());
        }
        written += 1;
    }

    Ok(json!({
        "verified": true,
        "xmss_pk": encode_hex_0x(pk.as_bytes()),
        "computed_root": encode_hex_0x(&computed_root),
        "start_subtree": start,
        "end_subtree": end,
        "written_count": written,
        "first_file": first_written,
        "out_dir": out_dir.display().to_string(),
    }))
}
