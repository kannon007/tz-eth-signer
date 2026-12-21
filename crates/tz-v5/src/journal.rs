//! Existing, independently provisioned journal only. Never infer factory state
//! from missing media. A failed commit requires a fresh read before any retry.
use crate::{policy::*, storage::*};

pub trait Objects {
    fn read<const N: usize>(&self, id: &[u8]) -> Option<[u8; N]>;
    fn write(&mut self, id: &[u8], bytes: &[u8]) -> Option<()>;
}
pub const ANCHOR: &[u8] = b"tz5_anchor";
pub type Cold = [u8; 260];
pub fn ids(g: u64) -> [&'static [u8]; 3] {
    if g & 1 == 0 {
        [b"tz5_hot_a", b"tz5_cold_a", b"tz5_manifest_a"]
    } else {
        [b"tz5_hot_b", b"tz5_cold_b", b"tz5_manifest_b"]
    }
}
pub struct Journal<T> {
    pub io: T,
    pub binding: Hash,
    pub mode: Mode,
}
impl<T: Objects> Journal<T> {
    fn load(&self) -> Option<(u64, State, Cold)> {
        let a: Anchor = self.io.read(ANCHOR)?;
        let g = u64::from_le_bytes(a[..8].try_into().ok()?);
        let [hot, cold, f] = ids(g);
        let c: Cold = self.io.read(cold)?;
        let (_, s) = reopen(
            &a,
            &self.io.read(f)?,
            self.binding,
            self.mode,
            &self.io.read(hot)?,
            &c,
        )?;
        ranges(&c)?;
        Some((g, s, c))
    }
    pub fn recover(&self) -> Option<(u64, State)> {
        let (g, s, _) = self.load()?;
        Some((g, s))
    }
    /// Offline reservation only. No user-controlled command can call this.
    pub fn reserve(
        &mut self,
        d: Duty,
        actual: u32,
        coverage: &[(u64, u64)],
    ) -> Result<State, Reject> {
        let (g, s, c) = self.load().ok_or(Reject::Invalid)?;
        let (r, n) = ranges(&c).ok_or(Reject::Invalid)?;
        let new = inspect(s, self.mode, d, actual, coverage, &r[..n])?;
        let next = g.checked_add(1).ok_or(Reject::Invalid)?;
        let page = encode(new, self.mode).ok_or(Reject::Invalid)?;
        let (manifest, anchor) =
            prepare(next, self.binding, self.mode, &page, &c).ok_or(Reject::Invalid)?;
        let [hot, cold, f] = ids(next);
        for (id, bytes) in [(hot, page.as_slice()), (cold, &c[..]), (f, &manifest[..])] {
            self.io.write(id, bytes).ok_or(Reject::Invalid)?;
        }
        if self.io.read(hot) != Some(page)
            || self.io.read(cold) != Some(c)
            || self.io.read(f) != Some(manifest)
        {
            return Err(Reject::Invalid);
        }
        self.io.write(ANCHOR, &anchor).ok_or(Reject::Invalid)?;
        if self.recover() != Some((next, new)) {
            return Err(Reject::Invalid);
        }
        Ok(new)
    }
}
fn ranges(c: &Cold) -> Option<([(u64, u64); 16], usize)> {
    let n = u32::from_le_bytes(c[..4].try_into().ok()?) as usize;
    if n > 16 || c[4 + 16 * n..].iter().any(|&b| b != 0) {
        return None;
    }
    let mut r = [(0, 0); 16];
    let mut end = None;
    for (i, x) in r.iter_mut().take(n).enumerate() {
        let p = 4 + 16 * i;
        let a = u64::from_le_bytes(c[p..p + 8].try_into().ok()?);
        let b = u64::from_le_bytes(c[p + 8..p + 16].try_into().ok()?);
        if a >= b || b > END || end.is_some_and(|e| a <= e) {
            return None;
        }
        *x = (a, b);
        end = Some(b);
    }
    Some((r, n))
}
