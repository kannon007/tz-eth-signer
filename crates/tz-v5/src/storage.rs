//! Experimental single-validator subset. Requires an independently trusted
//! atomic anchor and immutable generation objects. No fallback on read errors.
use crate::policy::*;
pub use crate::swm_table::*;
use sha2::{Digest, Sha256};
pub type Hash = [u8; 32];
pub type Page = [u8; 84];
pub type Manifest = [u8; 111];
pub type Anchor = [u8; 40];
pub fn hash(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}
fn put(p: &mut Page, i: usize, x: u64) {
    p[i..i + 8].copy_from_slice(&x.to_le_bytes())
}
pub fn encode(s: State, m: Mode) -> Option<Page> {
    let mut p = [0; 84];
    if let Some((a, b)) = s.vote {
        if !shape(a, b) {
            return None;
        }
        put(&mut p, 0, a);
        put(&mut p, 8, b);
        p[80] |= 2;
    }
    if let Some(b) = s.block {
        put(&mut p, 16, b);
        p[80] |= 1;
    }
    if let Some(t) = s.slot {
        put(&mut p, 44, t);
        p[80] |= 128;
    }
    match m {
        Mode::Fixed => {
            if s.next != 0
                || s.mask > 31
                || (s.slot.is_none() && s.mask != 0)
                || s.general > ATT
                || !(BID..=SLOT).contains(&s.bid)
            {
                return None;
            }
            if let Some(x) = s.att {
                if !(ATT..BID).contains(&x) {
                    return None;
                }
                p[24..28].copy_from_slice(&(x as u32).to_le_bytes());
                put(&mut p, 28, u64::MAX);
            }
            put(&mut p, 36, s.mask);
            put(&mut p, 56, s.general | (s.bid << 32));
        }
        Mode::Orbit => {
            if s.next > END || s.mask != 0 || s.general != 0 || s.bid != 0 || s.att.is_some() {
                return None;
            }
            put(&mut p, 36, s.next);
        }
    }
    Some(p)
}
pub fn decode(p: &Page, m: Mode) -> Option<State> {
    let get = |i: usize| u64::from_le_bytes(p[i..i + 8].try_into().unwrap());
    let mut s = State {
        block: (p[80] & 1 != 0).then(|| get(16)),
        vote: (p[80] & 2 != 0).then(|| (get(0), get(8))),
        slot: (p[80] & 128 != 0).then(|| get(44)),
        ..Default::default()
    };
    match m {
        Mode::Fixed => {
            s.mask = get(36);
            s.general = get(56) & 0xffffffff;
            s.bid = get(56) >> 32;
            if get(28) != 0 {
                s.att = Some(get(24) & 0xffffffff)
            }
        }
        Mode::Orbit => s.next = get(36),
    }
    (encode(s, m)? == *p).then_some(s)
}
/// The binding must cover the validator, key, directory generation and policy.
pub fn prepare(
    g: u64,
    binding: Hash,
    m: Mode,
    page: &Page,
    cold: &[u8],
) -> Option<(Manifest, Anchor)> {
    decode(page, m)?;
    if g == 0 || cold.is_empty() {
        return None;
    }
    let mut f = [0; 111];
    f[..6].copy_from_slice(b"TZSW\x05B");
    f[6] = match m {
        Mode::Fixed => 1,
        Mode::Orbit => 2,
    };
    f[7..15].copy_from_slice(&g.to_le_bytes());
    f[15..47].copy_from_slice(&binding);
    f[47..79].copy_from_slice(&hash(page));
    f[79..].copy_from_slice(&hash(cold));
    let mut a = [0; 40];
    a[..8].copy_from_slice(&g.to_le_bytes());
    a[8..].copy_from_slice(&hash(&f));
    Some((f, a))
}
pub fn reopen(
    a: &Anchor,
    f: &Manifest,
    binding: Hash,
    m: Mode,
    page: &Page,
    cold: &[u8],
) -> Option<(u64, State)> {
    let g = u64::from_le_bytes(a[..8].try_into().ok()?);
    if prepare(g, binding, m, page, cold)? != (*f, *a) {
        return None;
    }
    Some((g, decode(page, m)?))
}
#[test]
fn canonical() {
    let s = State {
        bid: BID,
        ..Default::default()
    };
    let (s, _) = s
        .plan(Mode::Fixed, Duty::Aggregate(0), &[(0, END)], &[])
        .unwrap();
    let p = encode(s, Mode::Fixed).unwrap();
    assert_eq!(decode(&p, Mode::Fixed), Some(s));
    for i in [52, 81, 83, 80] {
        let mut q = p;
        q[i] ^= 128;
        assert!(decode(&q, Mode::Fixed).is_none());
    }
    let s = State {
        next: END,
        ..Default::default()
    };
    assert_eq!(
        decode(&encode(s, Mode::Orbit).unwrap(), Mode::Orbit),
        Some(s)
    );
}
