//! 100% offline zero-secret `.tzr5` / `.tzr5v` public level-10 roots checkpoints and streaming
//! 22-level Merkle folder generating authenticated `544 B` `.tzw5` and `1,004 B` `.tzvr5`
//! witnesses in two-level sharded paths.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_core::crypto::lean_vrf::vrf_node;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::v25_vrf_witness::{Tzvr5WitnessFile, V25VrfWitnessCache};
use tz_signer_http::v25_witness::{
    v25_merkle_node, Tzw5WitnessFile, V25WitnessCache, TZW5_SUBTREE_SHIFT,
};
use tz_signer_wire::pq_v25::{
    LeanXmssV25PublicKey, V25_PUBLIC_PARAM_LEN, V25_ROOT_LEN, V25_UPPER_PATH_LEN,
};
use tz_signer_wire::pq_v25_vrf::{V25_VRF_ROOT_LEN, V25_VRF_UPPER_PATH_LEN};

pub const TZR5_MAGIC: [u8; 4] = *b"TZR5";
pub const TZR5_VERSION: u8 = 1;
pub const TZR5V_MAGIC: [u8; 4] = *b"TZRV";
pub const TZR5V_VERSION: u8 = 1;
pub const TZR5_HEADER_LEN: usize = 64;
pub const TZR5_TOTAL_SUBTREES: u32 = 1 << 22;
const IO_CHUNK_NODES: usize = 65_536;

const _: () = assert!(V25_UPPER_PATH_LEN == V25_VRF_UPPER_PATH_LEN);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Level10RootsHeader {
    pub slot_id: u8,
    pub public_param: [u8; V25_PUBLIC_PARAM_LEN],
    pub completed_subtrees: u32,
}

pub type Tzr5Header = Level10RootsHeader;

impl Level10RootsHeader {
    pub fn encode_with_magic(&self, magic: [u8; 4], version: u8) -> [u8; TZR5_HEADER_LEN] {
        let mut out = [0u8; TZR5_HEADER_LEN];
        out[0..4].copy_from_slice(&magic);
        out[4] = version;
        out[5] = self.slot_id;
        out[8..28].copy_from_slice(&self.public_param);
        out[28..32].copy_from_slice(&self.completed_subtrees.to_le_bytes());
        let tag: [u8; 32] = Sha256::digest(&out[..32]).into();
        out[32..64].copy_from_slice(&tag);
        out
    }

    pub fn decode_with_magic(
        raw: &[u8],
        magic: [u8; 4],
        version: u8,
        ext: &str,
    ) -> Result<Self, String> {
        if raw.len() != TZR5_HEADER_LEN {
            return Err(format!(
                "invalid {ext} header length: expected {TZR5_HEADER_LEN}, got {}",
                raw.len()
            ));
        }
        if raw[0..4] != magic || raw[4] != version || raw[6..8] != [0u8; 2] {
            return Err(format!("invalid {ext} magic/version header"));
        }
        let expected: [u8; 32] = Sha256::digest(&raw[..32]).into();
        if !bool::from(expected.ct_eq(&raw[32..64])) {
            return Err(format!("{ext} header SHA-256 checksum mismatch"));
        }
        let slot_id = raw[5];
        let mut public_param = [0u8; V25_PUBLIC_PARAM_LEN];
        public_param.copy_from_slice(&raw[8..28]);
        let completed_subtrees = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        if completed_subtrees > TZR5_TOTAL_SUBTREES {
            return Err(format!(
                "{ext} completed_subtrees {completed_subtrees} > {TZR5_TOTAL_SUBTREES}"
            ));
        }
        Ok(Self { slot_id, public_param, completed_subtrees })
    }

    pub fn encode(&self) -> [u8; TZR5_HEADER_LEN] {
        self.encode_with_magic(TZR5_MAGIC, TZR5_VERSION)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        Self::decode_with_magic(raw, TZR5_MAGIC, TZR5_VERSION, ".tzr5")
    }

    pub fn encode_vrf(&self) -> [u8; TZR5_HEADER_LEN] {
        self.encode_with_magic(TZR5V_MAGIC, TZR5V_VERSION)
    }

    pub fn decode_vrf(raw: &[u8]) -> Result<Self, String> {
        Self::decode_with_magic(raw, TZR5V_MAGIC, TZR5V_VERSION, ".tzr5v")
    }
}

pub fn read_roots_header<const ROOT_LEN: usize>(
    path: &Path,
    magic: [u8; 4],
    version: u8,
    ext: &str,
) -> Result<Level10RootsHeader, String> {
    let mut f = File::open(path).map_err(|e| format!("open '{}': {e}", path.display()))?;
    let meta = f.metadata().map_err(|e| format!("stat '{}': {e}", path.display()))?;
    let mut hdr_buf = [0u8; TZR5_HEADER_LEN];
    f.read_exact(&mut hdr_buf)
        .map_err(|e| format!("read {ext} header '{}': {e}", path.display()))?;
    let hdr = Level10RootsHeader::decode_with_magic(&hdr_buf, magic, version, ext)?;
    let expected_len = TZR5_HEADER_LEN as u64 + u64::from(hdr.completed_subtrees) * (ROOT_LEN as u64);
    if meta.len() != expected_len {
        return Err(format!(
            "{ext} file '{}' length {} != expected {} for {} subtrees",
            path.display(),
            meta.len(),
            expected_len,
            hdr.completed_subtrees
        ));
    }
    Ok(hdr)
}

pub fn read_tzr5_header(path: &Path) -> Result<Tzr5Header, String> {
    read_roots_header::<V25_ROOT_LEN>(path, TZR5_MAGIC, TZR5_VERSION, ".tzr5")
}

pub fn read_tzr5v_header(path: &Path) -> Result<Level10RootsHeader, String> {
    read_roots_header::<V25_VRF_ROOT_LEN>(path, TZR5V_MAGIC, TZR5V_VERSION, ".tzr5v")
}

/// Opens an existing fixed-root level-10 checkpoint (`.tzr5` or `.tzr5v`), strictly verifying its
/// SHA-256 header and auto-truncating any uncommitted trailing bytes left by an interrupted append
/// BEFORE the header update, or creates a fresh file. Rejects corrupt headers or truncated prefixes.
pub fn open_or_recover_roots_file<const ROOT_LEN: usize>(
    path: &Path,
    magic: [u8; 4],
    version: u8,
    ext: &str,
    slot_id: u8,
    public_param: [u8; V25_PUBLIC_PARAM_LEN],
) -> Result<(File, Level10RootsHeader, u64), String> {
    if path.exists() {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("open '{}' rw: {e}", path.display()))?;
        let meta = f.metadata().map_err(|e| format!("stat '{}': {e}", path.display()))?;
        let mut hdr_buf = [0u8; TZR5_HEADER_LEN];
        f.read_exact(&mut hdr_buf)
            .map_err(|e| format!("read {ext} header '{}': {e}", path.display()))?;
        let hdr = Level10RootsHeader::decode_with_magic(&hdr_buf, magic, version, ext)?;
        if hdr.slot_id != slot_id {
            return Err(format!(
                "{ext} '{}' slot_id {} != requested {slot_id}",
                path.display(),
                hdr.slot_id
            ));
        }
        if !bool::from(hdr.public_param.ct_eq(&public_param)) {
            return Err(format!(
                "{ext} '{}' public_param does not match TA ceremony public_param",
                path.display()
            ));
        }
        let expected_len =
            TZR5_HEADER_LEN as u64 + u64::from(hdr.completed_subtrees) * (ROOT_LEN as u64);
        if meta.len() < expected_len {
            return Err(format!(
                "{ext} file '{}' truncated: length {} < expected {} for {} committed subtrees",
                path.display(),
                meta.len(),
                expected_len,
                hdr.completed_subtrees
            ));
        }
        let recovered_trailing_bytes = meta.len() - expected_len;
        if recovered_trailing_bytes > 0 {
            f.set_len(expected_len).map_err(|e| {
                format!("truncate uncommitted {ext} tail '{}': {e}", path.display())
            })?;
            f.sync_all()
                .map_err(|e| format!("fsync recovered {ext} '{}': {e}", path.display()))?;
        }
        return Ok((f, hdr, recovered_trailing_bytes));
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir '{}': {e}", parent.display()))?;
    }
    let hdr = Level10RootsHeader { slot_id, public_param, completed_subtrees: 0 };
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("create '{}': {e}", path.display()))?;
    f.write_all(&hdr.encode_with_magic(magic, version))
        .map_err(|e| format!("write {ext} header '{}': {e}", path.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync '{}': {e}", path.display()))?;
    Ok((f, hdr, 0))
}

pub fn open_or_recover_tzr5(
    path: &Path,
    slot_id: u8,
    public_param: [u8; V25_PUBLIC_PARAM_LEN],
) -> Result<(File, Tzr5Header, u64), String> {
    open_or_recover_roots_file::<V25_ROOT_LEN>(
        path,
        TZR5_MAGIC,
        TZR5_VERSION,
        ".tzr5",
        slot_id,
        public_param,
    )
}

pub fn open_or_create_tzr5(
    path: &Path,
    slot_id: u8,
    public_param: [u8; V25_PUBLIC_PARAM_LEN],
) -> Result<(File, Tzr5Header), String> {
    let (f, hdr, _) = open_or_recover_tzr5(path, slot_id, public_param)?;
    Ok((f, hdr))
}

pub fn open_or_recover_tzr5v(
    path: &Path,
    slot_id: u8,
    public_param: [u8; V25_PUBLIC_PARAM_LEN],
) -> Result<(File, Level10RootsHeader, u64), String> {
    open_or_recover_roots_file::<V25_VRF_ROOT_LEN>(
        path,
        TZR5V_MAGIC,
        TZR5V_VERSION,
        ".tzr5v",
        slot_id,
        public_param,
    )
}

/// Appends sequential `(subtree_idx, root)` entries into a checkpoint file, calls `sync_data()`
/// FIRST so payload bytes are durable on disk before updating the SHA-256-authenticated header,
/// then writes the header and calls `sync_all()`.
pub fn append_roots<const ROOT_LEN: usize>(
    file: &mut File,
    hdr: &mut Level10RootsHeader,
    magic: [u8; 4],
    version: u8,
    ext: &str,
    roots: &[(u32, [u8; ROOT_LEN])],
) -> Result<usize, String> {
    if roots.is_empty() {
        return Ok(0);
    }
    let mut appended = 0usize;
    let offset = TZR5_HEADER_LEN as u64 + u64::from(hdr.completed_subtrees) * (ROOT_LEN as u64);
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("seek {ext} append: {e}"))?;
    let mut next_subtrees = hdr.completed_subtrees;
    for &(idx, root) in roots {
        if idx < next_subtrees {
            continue;
        }
        if idx != next_subtrees {
            return Err(format!(
                "{ext} non-contiguous level-10 subtree index {idx} (expected {next_subtrees})"
            ));
        }
        if next_subtrees >= TZR5_TOTAL_SUBTREES {
            return Err(format!(
                "{ext} completed_subtrees overflow (> {TZR5_TOTAL_SUBTREES})"
            ));
        }
        file.write_all(&root)
            .map_err(|e| format!("write {ext} root {idx}: {e}"))?;
        next_subtrees = next_subtrees
            .checked_add(1)
            .ok_or("completed_subtrees overflow")?;
        appended += 1;
    }
    if appended > 0 {
        file.sync_data()
            .map_err(|e| format!("sync_data {ext} payload before header update: {e}"))?;
        hdr.completed_subtrees = next_subtrees;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek {ext} header: {e}"))?;
        file.write_all(&hdr.encode_with_magic(magic, version))
            .map_err(|e| format!("update {ext} header: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("fsync {ext} header: {e}"))?;
    }
    Ok(appended)
}

pub fn append_tzr5_roots(
    file: &mut File,
    hdr: &mut Tzr5Header,
    roots: &[(u32, [u8; V25_ROOT_LEN])],
) -> Result<usize, String> {
    append_roots::<V25_ROOT_LEN>(file, hdr, TZR5_MAGIC, TZR5_VERSION, ".tzr5", roots)
}

pub fn append_tzr5v_roots(
    file: &mut File,
    hdr: &mut Level10RootsHeader,
    roots: &[(u32, [u8; V25_VRF_ROOT_LEN])],
) -> Result<usize, String> {
    append_roots::<V25_VRF_ROOT_LEN>(file, hdr, TZR5V_MAGIC, TZR5V_VERSION, ".tzr5v", roots)
}

pub struct FoldedLevel10Stream<const ROOT_LEN: usize> {
    pub computed_root: [u8; ROOT_LEN],
    pub min_cap: [u32; V25_UPPER_PATH_LEN],
    pub level_bufs: Vec<Vec<[u8; ROOT_LEN]>>,
}

fn validate_subtree_range(
    subtree_range: Option<(u32, u32)>,
    verify_only: bool,
) -> Result<Option<(u32, u32)>, String> {
    if verify_only {
        return Ok(None);
    }
    let Some((start, end)) = subtree_range else {
        return Err("provide --count or --leaf-start/--leaf-end (or pass --verify-only)".into());
    };
    if start >= end || end > TZR5_TOTAL_SUBTREES {
        return Err(format!(
            "invalid subtree range [{start}, {end}) (valid: 0..{TZR5_TOTAL_SUBTREES})"
        ));
    }
    Ok(Some((start, end)))
}

/// Streams a complete `2^22`-root checkpoint file in bounded RAM (`< 4 MiB` + target range
/// buffers), folding all 22 upper levels with `merge(level, parent_idx, left, right)`.
pub fn fold_level10_stream<const ROOT_LEN: usize, F>(
    roots_file: &Path,
    ext: &str,
    range: Option<(u32, u32)>,
    mut merge: F,
) -> Result<FoldedLevel10Stream<ROOT_LEN>, String>
where
    F: FnMut(usize, u32, &[u8; ROOT_LEN], &[u8; ROOT_LEN]) -> [u8; ROOT_LEN],
{
    let mut min_cap = [0u32; V25_UPPER_PATH_LEN];
    let mut max_cap = [0u32; V25_UPPER_PATH_LEN];
    let mut level_bufs: Vec<Vec<[u8; ROOT_LEN]>> = Vec::with_capacity(V25_UPPER_PATH_LEN);
    if let Some((start, end)) = range {
        for k in 0..V25_UPPER_PATH_LEN {
            let min_p = start >> k;
            let max_p = (end - 1) >> k;
            let lo = min_p & !1u32;
            let hi = max_p | 1u32;
            min_cap[k] = lo;
            max_cap[k] = hi;
            level_bufs.push(vec![[0u8; ROOT_LEN]; (hi - lo + 1) as usize]);
        }
    }

    let mut file =
        File::open(roots_file).map_err(|e| format!("open '{}': {e}", roots_file.display()))?;
    file.seek(SeekFrom::Start(TZR5_HEADER_LEN as u64))
        .map_err(|e| format!("seek {ext} body: {e}"))?;

    let mut frontier = [[0u8; ROOT_LEN]; V25_UPPER_PATH_LEN];
    let mut raw_chunk = vec![0u8; IO_CHUNK_NODES * ROOT_LEN];
    let mut final_root = None;
    let mut leaf_idx = 0u32;

    while leaf_idx < TZR5_TOTAL_SUBTREES {
        let batch = (TZR5_TOTAL_SUBTREES - leaf_idx).min(IO_CHUNK_NODES as u32) as usize;
        let byte_len = batch * ROOT_LEN;
        file.read_exact(&mut raw_chunk[..byte_len])
            .map_err(|e| format!("read {ext} body at subtree {leaf_idx}: {e}"))?;
        for chunk in raw_chunk[..byte_len].chunks_exact(ROOT_LEN) {
            let mut node = [0u8; ROOT_LEN];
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
                node = merge((TZW5_SUBTREE_SHIFT as usize) + k, idx, &left, &node);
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
    Ok(FoldedLevel10Stream { computed_root, min_cap, level_bufs })
}

/// Streams a complete `2^22`-root `.tzr5` file in bounded RAM (`< 4 MiB` + target range buffers),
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

    let range = validate_subtree_range(subtree_range, verify_only)?;
    let folded = fold_level10_stream::<V25_ROOT_LEN, _>(
        roots_file,
        ".tzr5",
        range,
        |level, idx, left, right| v25_merkle_node(&pk_pp, level, idx, &[*left, *right]),
    )?;
    if !bool::from(folded.computed_root.ct_eq(&expected_root)) {
        return Err(format!(
            "offline .tzr5 fold root mismatch: computed {} != expected {}",
            encode_hex_0x(&folded.computed_root),
            encode_hex_0x(&expected_root)
        ));
    }

    if verify_only {
        return Ok(json!({
            "verified": true,
            "xmss_pk": encode_hex_0x(pk.as_bytes()),
            "computed_root": encode_hex_0x(&folded.computed_root),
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
        let l10 = folded.level_bufs[0][(s - folded.min_cap[0]) as usize];
        let mut upper_path = [[0u8; V25_ROOT_LEN]; V25_UPPER_PATH_LEN];
        for (k, slot) in upper_path.iter_mut().enumerate() {
            let sib = (s >> k) ^ 1;
            *slot = folded.level_bufs[k][(sib - folded.min_cap[k]) as usize];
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
        "computed_root": encode_hex_0x(&folded.computed_root),
        "start_subtree": start,
        "end_subtree": end,
        "written_count": written,
        "first_file": first_written,
        "out_dir": out_dir.display().to_string(),
    }))
}

/// Pure offline streaming fold of a complete `2^22`-root `.tzr5v` file, returning the computed
/// 40-byte `vrf_root` and optionally verifying it in constant time against `expected_vrf_root`.
pub fn fold_vrf_roots_file(
    vrf_roots_file: &Path,
    expected_vrf_root: Option<&[u8; V25_VRF_ROOT_LEN]>,
) -> Result<[u8; V25_VRF_ROOT_LEN], String> {
    let hdr = read_tzr5v_header(vrf_roots_file)?;
    if hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
        return Err(format!(
            ".tzr5v '{}' is incomplete ({}/{} level-10 subtrees); finish ceremony first",
            vrf_roots_file.display(),
            hdr.completed_subtrees,
            TZR5_TOTAL_SUBTREES
        ));
    }
    let folded = fold_level10_stream::<V25_VRF_ROOT_LEN, _>(
        vrf_roots_file,
        ".tzr5v",
        None,
        |_level, _idx, left, right| vrf_node(left, right),
    )?;
    if let Some(expected) = expected_vrf_root {
        if !bool::from(folded.computed_root.ct_eq(expected)) {
            return Err(format!(
                "offline .tzr5v fold vrf_root mismatch: computed {} != expected {}",
                encode_hex_0x(&folded.computed_root),
                encode_hex_0x(expected)
            ));
        }
    }
    Ok(folded.computed_root)
}

/// Streams a complete `2^22`-root `.tzr5v` file in bounded RAM (`< 4 MiB` + target range buffers),
/// folds all 22 upper levels with `lean_vrf::vrf_node`, verifies the resulting level-32 root in
/// constant time against `vrf_root`, and optionally writes authenticated `1,004 B` `.tzvr5`
/// witness files into `out_dir` (two-level sharded layout).
pub fn fold_and_build_vrf_witnesses(
    vrf_roots_file: &Path,
    vrf_root: &[u8; V25_VRF_ROOT_LEN],
    out_dir: Option<&Path>,
    subtree_range: Option<(u32, u32)>,
    verify_only: bool,
) -> Result<Value, String> {
    let hdr = read_tzr5v_header(vrf_roots_file)?;
    if hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
        return Err(format!(
            ".tzr5v '{}' is incomplete ({}/{} level-10 subtrees); finish ceremony first",
            vrf_roots_file.display(),
            hdr.completed_subtrees,
            TZR5_TOTAL_SUBTREES
        ));
    }
    if *vrf_root == [0u8; V25_VRF_ROOT_LEN] {
        return Err("--vrf-root must not be all-zero".into());
    }

    let range = validate_subtree_range(subtree_range, verify_only)?;
    let folded = fold_level10_stream::<V25_VRF_ROOT_LEN, _>(
        vrf_roots_file,
        ".tzr5v",
        range,
        |_level, _idx, left, right| vrf_node(left, right),
    )?;
    if !bool::from(folded.computed_root.ct_eq(vrf_root)) {
        return Err(format!(
            "offline .tzr5v fold vrf_root mismatch: computed {} != expected {}",
            encode_hex_0x(&folded.computed_root),
            encode_hex_0x(vrf_root)
        ));
    }

    if verify_only {
        return Ok(json!({
            "verified": true,
            "vrf_root": encode_hex_0x(vrf_root),
            "computed_vrf_root": encode_hex_0x(&folded.computed_root),
            "subtrees_total": TZR5_TOTAL_SUBTREES,
            "written_count": 0,
        }));
    }

    let out_dir = out_dir.ok_or("--vrf-out-dir is required unless --verify-only is set")?;
    let cache = V25VrfWitnessCache::new(out_dir)
        .map_err(|e| format!("init VRF witness cache '{}': {e}", out_dir.display()))?;
    let (start, end) = range.unwrap();
    let mut first_written: Option<String> = None;
    let mut written = 0u32;

    for s in start..end {
        let l10 = folded.level_bufs[0][(s - folded.min_cap[0]) as usize];
        let mut upper_path = [[0u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN];
        for (k, slot) in upper_path.iter_mut().enumerate() {
            let sib = (s >> k) ^ 1;
            *slot = folded.level_bufs[k][(sib - folded.min_cap[k]) as usize];
        }
        let wf = Tzvr5WitnessFile::new(*vrf_root, u64::from(s) << TZW5_SUBTREE_SHIFT, l10, upper_path)
            .map_err(|e| format!("verify built VRF witness subtree {s}: {e}"))?;
        let path = cache
            .store(wf)
            .map_err(|e| format!("store .tzvr5 subtree {s}: {e}"))?;
        if first_written.is_none() {
            first_written = Some(path.display().to_string());
        }
        written += 1;
    }

    Ok(json!({
        "verified": true,
        "vrf_root": encode_hex_0x(vrf_root),
        "computed_vrf_root": encode_hex_0x(&folded.computed_root),
        "start_subtree": start,
        "end_subtree": end,
        "written_count": written,
        "first_file": first_written,
        "out_dir": out_dir.display().to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tz_signer_core::crypto::lean_vrf::{
        vrf_level10_root, vrf_prove_with_upper_path, vrf_verify,
    };
    use tz_signer_http::v25_vrf_witness::TZVR5_FILE_LEN;

    #[test]
    fn tzr5v_header_roundtrip_tail_recovery_and_corruption_rejects() {
        let tmp = tempfile::tempdir().unwrap();
        let pp = [0x3Au8; V25_PUBLIC_PARAM_LEN];
        let path = tmp.path().join("slot2.tzr5.vrf");

        let (mut f, mut hdr, rec) = open_or_recover_tzr5v(&path, 2, pp).unwrap();
        assert_eq!(rec, 0);
        assert_eq!(hdr.completed_subtrees, 0);

        let r0 = [0x11u8; V25_VRF_ROOT_LEN];
        let r1 = [0x22u8; V25_VRF_ROOT_LEN];
        assert_eq!(append_tzr5v_roots(&mut f, &mut hdr, &[(0, r0), (1, r1)]).unwrap(), 2);
        // Re-appending already-committed indices is a no-op; non-contiguous fails closed.
        assert_eq!(append_tzr5v_roots(&mut f, &mut hdr, &[(0, r0)]).unwrap(), 0);
        assert!(append_tzr5v_roots(&mut f, &mut hdr, &[(3, r1)]).is_err());
        drop(f);

        let read_hdr = read_tzr5v_header(&path).unwrap();
        assert_eq!(read_hdr, Level10RootsHeader { slot_id: 2, public_param: pp, completed_subtrees: 2 });
        // Cross-format decode (.tzr5v opened as .tzr5) must fail magic check.
        assert!(read_tzr5_header(&path).is_err());

        // Simulate crash mid-append (17 trailing uncommitted bytes) -> auto-truncates cleanly.
        {
            let mut app = OpenOptions::new().append(true).open(&path).unwrap();
            app.write_all(&[0xEE; 17]).unwrap();
        }
        let (_f2, hdr2, rec2) = open_or_recover_tzr5v(&path, 2, pp).unwrap();
        assert_eq!(rec2, 17);
        assert_eq!(hdr2.completed_subtrees, 2);
        assert_eq!(fs::metadata(&path).unwrap().len(), (TZR5_HEADER_LEN + 2 * V25_VRF_ROOT_LEN) as u64);

        // Wrong slot_id / public_param rejected.
        assert!(open_or_recover_tzr5v(&path, 3, pp).is_err());
        assert!(open_or_recover_tzr5v(&path, 2, [0x99; V25_PUBLIC_PARAM_LEN]).is_err());

        // Corrupted checksum and truncated committed prefix rejected.
        let mut raw = fs::read(&path).unwrap();
        let bad_chk = tmp.path().join("bad_chk.tzr5v");
        raw[10] ^= 0x01;
        fs::write(&bad_chk, &raw).unwrap();
        assert!(open_or_recover_tzr5v(&bad_chk, 2, pp).unwrap_err().contains("checksum"));

        let trunc = tmp.path().join("trunc.tzr5v");
        fs::write(&trunc, &fs::read(&path).unwrap()[..TZR5_HEADER_LEN + 20]).unwrap();
        assert!(open_or_recover_tzr5v(&trunc, 2, pp).unwrap_err().contains("truncated"));
    }

    #[test]
    fn tzr5v_full_stream_fold_and_tzvr5_witness_roundtrip_verifies_real_vrf_proof() {
        let tmp = tempfile::tempdir().unwrap();
        let vrf_seed = [0x5Cu8; 32];
        let pp = [0x44u8; V25_PUBLIC_PARAM_LEN];
        let l10_0 = vrf_level10_root(&vrf_seed, 0);
        let fill = [0xA5u8; V25_VRF_ROOT_LEN];

        let full_path = tmp.path().join("slot0_full.tzr5.vrf");
        let full_hdr = Level10RootsHeader {
            slot_id: 0,
            public_param: pp,
            completed_subtrees: TZR5_TOTAL_SUBTREES,
        };
        {
            let mut f = File::create(&full_path).unwrap();
            f.write_all(&full_hdr.encode_vrf()).unwrap();
            let mut chunk = vec![0xA5u8; IO_CHUNK_NODES * V25_VRF_ROOT_LEN];
            chunk[..V25_VRF_ROOT_LEN].copy_from_slice(&l10_0);
            f.write_all(&chunk).unwrap();
            chunk[..V25_VRF_ROOT_LEN].fill(0xA5);
            for _ in 1..(TZR5_TOTAL_SUBTREES as usize / IO_CHUNK_NODES) {
                f.write_all(&chunk).unwrap();
            }
        }
        assert_eq!(fs::metadata(&full_path).unwrap().len(), 167_772_224);

        // Compute exact level-32 root analytically using uniform fill siblings for levels 10..32:
        let mut sib = fill;
        let mut expected_root = l10_0;
        for _ in 0..V25_VRF_UPPER_PATH_LEN {
            expected_root = vrf_node(&expected_root, &sib);
            sib = vrf_node(&sib, &sib);
        }

        // Pure offline fold helper verifies computed_vrf_root == expected_root and rejects mismatch.
        let folded = fold_vrf_roots_file(&full_path, Some(&expected_root)).unwrap();
        assert_eq!(folded, expected_root);
        let mut wrong_root = expected_root;
        wrong_root[0] ^= 0xFF;
        assert!(fold_vrf_roots_file(&full_path, Some(&wrong_root)).is_err());

        // Verify-only mode and witness generation into cache -> exact 1,004 B .tzvr5 file!
        let vo = fold_and_build_vrf_witnesses(&full_path, &expected_root, None, None, true).unwrap();
        assert_eq!(vo["verified"], true);
        assert_eq!(vo["written_count"], 0);

        let out_dir = tmp.path().join("vrf_witness_cache");
        let built = fold_and_build_vrf_witnesses(
            &full_path,
            &expected_root,
            Some(&out_dir),
            Some((0, 1)),
            false,
        )
        .unwrap();
        assert_eq!(built["verified"], true);
        assert_eq!(built["written_count"], 1);
        let first_file = built["first_file"].as_str().unwrap();
        assert_eq!(fs::metadata(first_file).unwrap().len(), TZVR5_FILE_LEN as u64);

        // Load verified upper_path from cache and prove + verify a real b=32 leanVRF slot!
        let cache = V25VrfWitnessCache::new(&out_dir).unwrap();
        let upper_vec = cache.load_verified_upper_path(&expected_root, 7).unwrap();
        let upper_arr: [[u8; V25_VRF_ROOT_LEN]; V25_VRF_UPPER_PATH_LEN] =
            upper_vec.try_into().unwrap();
        let (out, proof) =
            vrf_prove_with_upper_path(&vrf_seed, &expected_root, 7, &upper_arr).unwrap();
        assert_eq!(vrf_verify(&expected_root, 7, &proof), Some(out));
    }
}
