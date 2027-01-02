//! Offline zero-secret `.tzr5`/`.tzr5v` public level-10 roots checkpoints and streaming
//! 22-level Merkle folder generating `544 B` `.tzw5` and `1,004 B` `.tzvr5` witnesses.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tz_signer_core::crypto::lean_vrf::vrf_node;
use tz_signer_http::api_types::encode_hex_0x;
use tz_signer_http::v25_witness::{
    v25_merkle_node, Tzvr5WitnessFile, Tzw5WitnessFile, V25VrfWitnessCache, V25WitnessCache,
    TZW5_SUBTREE_SHIFT,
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

    pub fn decode_with_magic(raw: &[u8], magic: [u8; 4], version: u8, ext: &str) -> Result<Self, String> {
        if raw.len() != TZR5_HEADER_LEN {
            return Err(format!("invalid {ext} header length: expected {TZR5_HEADER_LEN}, got {}", raw.len()));
        }
        if raw[0..4] != magic || raw[4] != version || raw[6..8] != [0u8; 2] {
            return Err(format!("invalid {ext} magic/version header"));
        }
        let expected: [u8; 32] = Sha256::digest(&raw[..32]).into();
        if !bool::from(expected.ct_eq(&raw[32..64])) {
            return Err(format!("{ext} header SHA-256 checksum mismatch"));
        }
        let mut public_param = [0u8; V25_PUBLIC_PARAM_LEN];
        public_param.copy_from_slice(&raw[8..28]);
        let completed_subtrees = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);
        if completed_subtrees > TZR5_TOTAL_SUBTREES {
            return Err(format!("{ext} completed_subtrees {completed_subtrees} > {TZR5_TOTAL_SUBTREES}"));
        }
        Ok(Self { slot_id: raw[5], public_param, completed_subtrees })
    }

    pub fn encode(&self) -> [u8; TZR5_HEADER_LEN] { self.encode_with_magic(TZR5_MAGIC, TZR5_VERSION) }
    pub fn decode(raw: &[u8]) -> Result<Self, String> { Self::decode_with_magic(raw, TZR5_MAGIC, TZR5_VERSION, ".tzr5") }
    pub fn encode_vrf(&self) -> [u8; TZR5_HEADER_LEN] { self.encode_with_magic(TZR5V_MAGIC, TZR5V_VERSION) }
    pub fn decode_vrf(raw: &[u8]) -> Result<Self, String> { Self::decode_with_magic(raw, TZR5V_MAGIC, TZR5V_VERSION, ".tzr5v") }
}

pub fn read_roots_header<const ROOT_LEN: usize>(path: &Path, magic: [u8; 4], version: u8, ext: &str) -> Result<Level10RootsHeader, String> {
    let mut f = File::open(path).map_err(|e| format!("open '{}': {e}", path.display()))?;
    let meta = f.metadata().map_err(|e| format!("stat '{}': {e}", path.display()))?;
    let mut buf = [0u8; TZR5_HEADER_LEN];
    f.read_exact(&mut buf).map_err(|e| format!("read {ext} header '{}': {e}", path.display()))?;
    let hdr = Level10RootsHeader::decode_with_magic(&buf, magic, version, ext)?;
    let expected = TZR5_HEADER_LEN as u64 + u64::from(hdr.completed_subtrees) * (ROOT_LEN as u64);
    if meta.len() != expected {
        return Err(format!("{ext} file '{}' length {} != expected {expected} for {} subtrees", path.display(), meta.len(), hdr.completed_subtrees));
    }
    Ok(hdr)
}

pub fn read_tzr5_header(path: &Path) -> Result<Tzr5Header, String> {
    read_roots_header::<V25_ROOT_LEN>(path, TZR5_MAGIC, TZR5_VERSION, ".tzr5")
}
pub fn read_tzr5v_header(path: &Path) -> Result<Level10RootsHeader, String> {
    read_roots_header::<V25_VRF_ROOT_LEN>(path, TZR5V_MAGIC, TZR5V_VERSION, ".tzr5v")
}

pub fn open_or_recover_roots_file<const ROOT_LEN: usize>(
    path: &Path, magic: [u8; 4], version: u8, ext: &str, slot_id: u8, public_param: [u8; V25_PUBLIC_PARAM_LEN],
) -> Result<(File, Level10RootsHeader, u64), String> {
    if path.exists() {
        let mut f = OpenOptions::new().read(true).write(true).open(path).map_err(|e| format!("open '{}' rw: {e}", path.display()))?;
        let meta = f.metadata().map_err(|e| format!("stat '{}': {e}", path.display()))?;
        let mut buf = [0u8; TZR5_HEADER_LEN];
        f.read_exact(&mut buf).map_err(|e| format!("read {ext} header '{}': {e}", path.display()))?;
        let hdr = Level10RootsHeader::decode_with_magic(&buf, magic, version, ext)?;
        if hdr.slot_id != slot_id { return Err(format!("{ext} '{}' slot_id {} != requested {slot_id}", path.display(), hdr.slot_id)); }
        if !bool::from(hdr.public_param.ct_eq(&public_param)) {
            return Err(format!("{ext} '{}' public_param does not match TA ceremony public_param", path.display()));
        }
        let expected = TZR5_HEADER_LEN as u64 + u64::from(hdr.completed_subtrees) * (ROOT_LEN as u64);
        if meta.len() < expected {
            return Err(format!("{ext} file '{}' truncated: length {} < expected {expected} for {} committed subtrees", path.display(), meta.len(), hdr.completed_subtrees));
        }
        let trailing = meta.len() - expected;
        if trailing > 0 {
            f.set_len(expected).map_err(|e| format!("truncate uncommitted {ext} tail '{}': {e}", path.display()))?;
            f.sync_all().map_err(|e| format!("fsync recovered {ext} '{}': {e}", path.display()))?;
        }
        return Ok((f, hdr, trailing));
    }
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(p).map_err(|e| format!("mkdir '{}': {e}", p.display()))?;
    }
    let hdr = Level10RootsHeader { slot_id, public_param, completed_subtrees: 0 };
    let mut f = OpenOptions::new().read(true).write(true).create_new(true).open(path).map_err(|e| format!("create '{}': {e}", path.display()))?;
    f.write_all(&hdr.encode_with_magic(magic, version)).map_err(|e| format!("write {ext} header '{}': {e}", path.display()))?;
    f.sync_all().map_err(|e| format!("fsync '{}': {e}", path.display()))?;
    Ok((f, hdr, 0))
}

pub fn open_or_recover_tzr5(path: &Path, slot_id: u8, pp: [u8; V25_PUBLIC_PARAM_LEN]) -> Result<(File, Tzr5Header, u64), String> {
    open_or_recover_roots_file::<V25_ROOT_LEN>(path, TZR5_MAGIC, TZR5_VERSION, ".tzr5", slot_id, pp)
}
pub fn open_or_create_tzr5(path: &Path, slot_id: u8, pp: [u8; V25_PUBLIC_PARAM_LEN]) -> Result<(File, Tzr5Header), String> {
    let (f, hdr, _) = open_or_recover_tzr5(path, slot_id, pp)?;
    Ok((f, hdr))
}
pub fn open_or_recover_tzr5v(path: &Path, slot_id: u8, pp: [u8; V25_PUBLIC_PARAM_LEN]) -> Result<(File, Level10RootsHeader, u64), String> {
    open_or_recover_roots_file::<V25_VRF_ROOT_LEN>(path, TZR5V_MAGIC, TZR5V_VERSION, ".tzr5v", slot_id, pp)
}

pub fn append_roots<const ROOT_LEN: usize>(
    file: &mut File, hdr: &mut Level10RootsHeader, magic: [u8; 4], version: u8, ext: &str, roots: &[(u32, [u8; ROOT_LEN])],
) -> Result<usize, String> {
    if roots.is_empty() { return Ok(0); }
    let initial_completed = hdr.completed_subtrees;
    let (mut prev_idx, mut next) = (None::<u32>, initial_completed);
    let mut to_append: Vec<&[u8; ROOT_LEN]> = Vec::new();
    for (idx, root) in roots {
        let idx = *idx;
        if let Some(prev) = prev_idx {
            if idx <= prev {
                return Err(format!("{ext} non-monotonic or duplicate subtree index {idx} (prev {prev})"));
            }
        }
        prev_idx = Some(idx);
        if idx < initial_completed { continue; }
        if idx != next { return Err(format!("{ext} non-contiguous level-10 subtree index {idx} (expected {next})")); }
        if next >= TZR5_TOTAL_SUBTREES { return Err(format!("{ext} completed_subtrees overflow (> {TZR5_TOTAL_SUBTREES})")); }
        to_append.push(root);
        next = next.checked_add(1).ok_or("completed_subtrees overflow")?;
    }
    if to_append.is_empty() { return Ok(0); }
    let mut payload = Vec::with_capacity(to_append.len() * ROOT_LEN);
    for r in &to_append { payload.extend_from_slice(*r); }
    let offset = TZR5_HEADER_LEN as u64 + u64::from(initial_completed) * (ROOT_LEN as u64);
    file.seek(SeekFrom::Start(offset)).map_err(|e| format!("seek {ext} append: {e}"))?;
    file.write_all(&payload).map_err(|e| format!("write {ext} payload: {e}"))?;
    file.sync_data().map_err(|e| format!("sync_data {ext} payload before header update: {e}"))?;
    hdr.completed_subtrees = next;
    file.seek(SeekFrom::Start(0)).map_err(|e| format!("seek {ext} header: {e}"))?;
    file.write_all(&hdr.encode_with_magic(magic, version)).map_err(|e| format!("update {ext} header: {e}"))?;
    file.sync_all().map_err(|e| format!("fsync {ext} header: {e}"))?;
    Ok(to_append.len())
}

pub fn append_tzr5_roots(file: &mut File, hdr: &mut Tzr5Header, roots: &[(u32, [u8; V25_ROOT_LEN])]) -> Result<usize, String> {
    append_roots::<V25_ROOT_LEN>(file, hdr, TZR5_MAGIC, TZR5_VERSION, ".tzr5", roots)
}
pub fn append_tzr5v_roots(file: &mut File, hdr: &mut Level10RootsHeader, roots: &[(u32, [u8; V25_VRF_ROOT_LEN])]) -> Result<usize, String> {
    append_roots::<V25_VRF_ROOT_LEN>(file, hdr, TZR5V_MAGIC, TZR5V_VERSION, ".tzr5v", roots)
}

pub struct FoldedLevel10Stream<const ROOT_LEN: usize> {
    pub computed_root: [u8; ROOT_LEN],
    pub min_cap: [u32; V25_UPPER_PATH_LEN],
    pub level_bufs: Vec<Vec<[u8; ROOT_LEN]>>,
}

fn validate_subtree_range(subtree_range: Option<(u32, u32)>, verify_only: bool) -> Result<Option<(u32, u32)>, String> {
    if verify_only { return Ok(None); }
    let (start, end) = subtree_range.ok_or("provide --count or --leaf-start/--leaf-end (or pass --verify-only)")?;
    if start >= end || end > TZR5_TOTAL_SUBTREES {
        return Err(format!("invalid subtree range [{start}, {end}) (valid: 0..{TZR5_TOTAL_SUBTREES})"));
    }
    Ok(Some((start, end)))
}

pub fn fold_level10_stream<const ROOT_LEN: usize, F>(
    roots_file: &Path, ext: &str, range: Option<(u32, u32)>, mut merge: F,
) -> Result<FoldedLevel10Stream<ROOT_LEN>, String>
where
    F: FnMut(usize, u32, &[u8; ROOT_LEN], &[u8; ROOT_LEN]) -> [u8; ROOT_LEN],
{
    let (mut min_cap, mut max_cap) = ([0u32; V25_UPPER_PATH_LEN], [0u32; V25_UPPER_PATH_LEN]);
    let mut level_bufs: Vec<Vec<[u8; ROOT_LEN]>> = Vec::with_capacity(V25_UPPER_PATH_LEN);
    if let Some((start, end)) = range {
        for k in 0..V25_UPPER_PATH_LEN {
            let (lo, hi) = ((start >> k) & !1u32, ((end - 1) >> k) | 1u32);
            min_cap[k] = lo;
            max_cap[k] = hi;
            level_bufs.push(vec![[0u8; ROOT_LEN]; (hi - lo + 1) as usize]);
        }
    }
    let mut file = File::open(roots_file).map_err(|e| format!("open '{}': {e}", roots_file.display()))?;
    file.seek(SeekFrom::Start(TZR5_HEADER_LEN as u64)).map_err(|e| format!("seek {ext} body: {e}"))?;
    let mut frontier = [[0u8; ROOT_LEN]; V25_UPPER_PATH_LEN];
    let mut raw_chunk = vec![0u8; IO_CHUNK_NODES * ROOT_LEN];
    let (mut final_root, mut leaf_idx) = (None, 0u32);

    while leaf_idx < TZR5_TOTAL_SUBTREES {
        let byte_len = (TZR5_TOTAL_SUBTREES - leaf_idx).min(IO_CHUNK_NODES as u32) as usize * ROOT_LEN;
        file.read_exact(&mut raw_chunk[..byte_len]).map_err(|e| format!("read {ext} body at subtree {leaf_idx}: {e}"))?;
        for chunk in raw_chunk[..byte_len].chunks_exact(ROOT_LEN) {
            let mut node = [0u8; ROOT_LEN];
            node.copy_from_slice(chunk);
            let (mut idx, mut k) = (leaf_idx, 0usize);
            if range.is_some() && idx >= min_cap[0] && idx <= max_cap[0] {
                level_bufs[0][(idx - min_cap[0]) as usize] = node;
            }
            while k < V25_UPPER_PATH_LEN && ((leaf_idx >> k) & 1) == 1 {
                let left = frontier[k];
                idx >>= 1;
                k += 1;
                node = merge((TZW5_SUBTREE_SHIFT as usize) + k, idx, &left, &node);
                if range.is_some() && k < V25_UPPER_PATH_LEN && idx >= min_cap[k] && idx <= max_cap[k] {
                    level_bufs[k][(idx - min_cap[k]) as usize] = node;
                }
            }
            if k == V25_UPPER_PATH_LEN { final_root = Some(node); } else { frontier[k] = node; }
            leaf_idx += 1;
        }
    }
    Ok(FoldedLevel10Stream { computed_root: final_root.ok_or("internal error: upper fold did not reach level 32")?, min_cap, level_bufs })
}

type EmitSummary = (u32, u32, u32, Option<String>);

#[allow(clippy::too_many_arguments)]
fn fold_and_emit_witnesses<const R: usize, M, S>(
    roots_file: &Path,
    ext: &str,
    expected_root: &[u8; R],
    mismatch_label: &str,
    range: Option<(u32, u32)>,
    verify_only: bool,
    merge: M,
    mut store_one: S,
) -> Result<([u8; R], Option<EmitSummary>), String>
where
    M: FnMut(usize, u32, &[u8; R], &[u8; R]) -> [u8; R],
    S: FnMut(u32, [u8; R], [[u8; R]; V25_UPPER_PATH_LEN]) -> Result<String, String>,
{
    let folded = fold_level10_stream::<R, _>(roots_file, ext, range, merge)?;
    if !bool::from(folded.computed_root.ct_eq(expected_root)) {
        return Err(format!(
            "offline {ext} fold {mismatch_label} mismatch: computed {} != expected {}",
            encode_hex_0x(&folded.computed_root), encode_hex_0x(expected_root)
        ));
    }
    if verify_only { return Ok((folded.computed_root, None)); }
    let (start, end) = range.unwrap();
    let (mut first_written, mut written) = (None, 0u32);
    for s in start..end {
        let l10 = folded.level_bufs[0][(s - folded.min_cap[0]) as usize];
        let mut upper_path = [[0u8; R]; V25_UPPER_PATH_LEN];
        for (k, slot) in upper_path.iter_mut().enumerate() {
            *slot = folded.level_bufs[k][(((s >> k) ^ 1) - folded.min_cap[k]) as usize];
        }
        let path = store_one(s, l10, upper_path)?;
        if first_written.is_none() { first_written = Some(path); }
        written += 1;
    }
    Ok((folded.computed_root, Some((start, end, written, first_written))))
}

pub fn fold_and_build_witnesses(
    roots_file: &Path, pk: &LeanXmssV25PublicKey, out_dir: Option<&Path>, subtree_range: Option<(u32, u32)>, verify_only: bool,
) -> Result<Value, String> {
    let hdr = read_tzr5_header(roots_file)?;
    if hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
        return Err(format!(".tzr5 '{}' is incomplete ({}/{TZR5_TOTAL_SUBTREES} level-10 subtrees); finish ceremony first", roots_file.display(), hdr.completed_subtrees));
    }
    let pk_pp = pk.try_public_param().map_err(|_| "invalid xmss_pk public_param".to_string())?;
    let expected_root = pk.try_root().map_err(|_| "invalid xmss_pk merkle_root".to_string())?;
    if !bool::from(hdr.public_param.ct_eq(&pk_pp)) { return Err(".tzr5 public_param does not match --xmss-pk public_param".into()); }
    let range = validate_subtree_range(subtree_range, verify_only)?;
    let cache = if verify_only { None } else {
        let d = out_dir.ok_or("--out-dir is required unless --verify-only is set")?;
        Some((d, V25WitnessCache::new(d).map_err(|e| format!("init witness cache '{}': {e}", d.display()))?))
    };
    let (computed, emitted) = fold_and_emit_witnesses::<V25_ROOT_LEN, _, _>(
        roots_file, ".tzr5", &expected_root, "root", range, verify_only,
        |level, idx, l, r| v25_merkle_node(&pk_pp, level, idx, &[*l, *r]),
        |s, l10, up| {
            let wf = Tzw5WitnessFile::new(pk, s << TZW5_SUBTREE_SHIFT, l10, up).map_err(|e| format!("verify built witness subtree {s}: {e}"))?;
            Ok(cache.as_ref().unwrap().1.store(wf).map_err(|e| format!("store .tzw5 subtree {s}: {e}"))?.display().to_string())
        },
    )?;
    Ok(match emitted {
        None => json!({ "verified": true, "xmss_pk": encode_hex_0x(pk.as_bytes()), "computed_root": encode_hex_0x(&computed), "subtrees_total": TZR5_TOTAL_SUBTREES, "written_count": 0 }),
        Some((start, end, written, first)) => json!({
            "verified": true, "xmss_pk": encode_hex_0x(pk.as_bytes()), "computed_root": encode_hex_0x(&computed),
            "start_subtree": start, "end_subtree": end, "written_count": written, "first_file": first, "out_dir": cache.unwrap().0.display().to_string(),
        }),
    })
}

pub fn fold_vrf_roots_file(vrf_roots_file: &Path, expected_vrf_root: Option<&[u8; V25_VRF_ROOT_LEN]>) -> Result<[u8; V25_VRF_ROOT_LEN], String> {
    let hdr = read_tzr5v_header(vrf_roots_file)?;
    if hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
        return Err(format!(".tzr5v '{}' is incomplete ({}/{TZR5_TOTAL_SUBTREES} level-10 subtrees); finish ceremony first", vrf_roots_file.display(), hdr.completed_subtrees));
    }
    let folded = fold_level10_stream::<V25_VRF_ROOT_LEN, _>(vrf_roots_file, ".tzr5v", None, |_, _, l, r| vrf_node(l, r))?;
    if let Some(expected) = expected_vrf_root {
        if !bool::from(folded.computed_root.ct_eq(expected)) {
            return Err(format!("offline .tzr5v fold vrf_root mismatch: computed {} != expected {}", encode_hex_0x(&folded.computed_root), encode_hex_0x(expected)));
        }
    }
    Ok(folded.computed_root)
}

pub fn fold_and_build_vrf_witnesses(
    vrf_roots_file: &Path, vrf_root: &[u8; V25_VRF_ROOT_LEN], out_dir: Option<&Path>, subtree_range: Option<(u32, u32)>, verify_only: bool,
) -> Result<Value, String> {
    let hdr = read_tzr5v_header(vrf_roots_file)?;
    if hdr.completed_subtrees != TZR5_TOTAL_SUBTREES {
        return Err(format!(".tzr5v '{}' is incomplete ({}/{TZR5_TOTAL_SUBTREES} level-10 subtrees); finish ceremony first", vrf_roots_file.display(), hdr.completed_subtrees));
    }
    if *vrf_root == [0u8; V25_VRF_ROOT_LEN] { return Err("--vrf-root must not be all-zero".into()); }
    let range = validate_subtree_range(subtree_range, verify_only)?;
    let cache = if verify_only { None } else {
        let d = out_dir.ok_or("--vrf-out-dir is required unless --verify-only is set")?;
        Some((d, V25VrfWitnessCache::new(d).map_err(|e| format!("init VRF witness cache '{}': {e}", d.display()))?))
    };
    let (computed, emitted) = fold_and_emit_witnesses::<V25_VRF_ROOT_LEN, _, _>(
        vrf_roots_file, ".tzr5v", vrf_root, "vrf_root", range, verify_only,
        |_, _, l, r| vrf_node(l, r),
        |s, l10, up| {
            let wf = Tzvr5WitnessFile::new(*vrf_root, u64::from(s) << TZW5_SUBTREE_SHIFT, l10, up).map_err(|e| format!("verify built VRF witness subtree {s}: {e}"))?;
            Ok(cache.as_ref().unwrap().1.store(wf).map_err(|e| format!("store .tzvr5 subtree {s}: {e}"))?.display().to_string())
        },
    )?;
    Ok(match emitted {
        None => json!({ "verified": true, "vrf_root": encode_hex_0x(vrf_root), "computed_vrf_root": encode_hex_0x(&computed), "subtrees_total": TZR5_TOTAL_SUBTREES, "written_count": 0 }),
        Some((start, end, written, first)) => json!({
            "verified": true, "vrf_root": encode_hex_0x(vrf_root), "computed_vrf_root": encode_hex_0x(&computed),
            "start_subtree": start, "end_subtree": end, "written_count": written, "first_file": first, "out_dir": cache.unwrap().0.display().to_string(),
        }),
    })
}
