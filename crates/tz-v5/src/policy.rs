pub const END: u64 = 1 << 32;
pub const ATT: u64 = 32768;
pub const BID: u64 = ATT + (1 << 29);
pub const SLOT: u64 = BID + (1 << 30);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Duty {
    Block(u64),
    Aggregate(u64),
    Ptc(u64),
    Preference(u64),
    Envelope(u64),
    Vote(u64, u64),
    Exit,
    PreRegister,
    Bid,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Fixed,
    Orbit,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct State {
    pub block: Option<u64>,
    pub vote: Option<(u64, u64)>,
    pub slot: Option<u64>,
    pub mask: u64,
    pub next: u64,
    pub bid: u64,
    pub general: u64,
    pub att: Option<u64>,
}
pub fn shape(s: u64, t: u64) -> bool {
    crate::valid_vote(s, t)
}
impl State {
    pub fn protect(&mut self, d: Duty) -> Option<()> {
        match d {
            Duty::Block(b) => {
                if self.block.is_some_and(|x| x >= b) {
                    return None;
                }
                self.block = Some(b);
            }
            Duty::Vote(s, t) => {
                if !shape(s, t) || self.vote.is_some_and(|(a, b)| s < a || t <= b) {
                    return None;
                }
                self.vote = Some((s, t));
            }
            _ => {}
        }
        Some(())
    }
    /// Preflight only. Caller must commit the returned state before use.
    pub fn plan(
        mut self,
        mode: Mode,
        d: Duty,
        coverage: &[(u64, u64)],
        closed: &[(u64, u64)],
    ) -> Option<(Self, u32)> {
        self.protect(d)?;
        let fixed = mode == Mode::Fixed;
        let mut index = self.next;
        match d {
            Duty::Vote(_, t) => {
                if fixed {
                    index = ATT.checked_add(t)?;
                    if index >= BID || self.att.is_some_and(|a| a >= index) {
                        return None;
                    }
                    self.att = Some(index);
                }
            }
            Duty::Exit | Duty::PreRegister => {
                if fixed {
                    index = self.general;
                    if index >= ATT {
                        return None;
                    }
                    self.general += 1;
                }
            }
            Duty::Bid => {
                if fixed {
                    index = self.bid;
                    if !(BID..SLOT).contains(&index) {
                        return None;
                    }
                    self.bid += 1;
                }
            }
            other => {
                let (s, k) = match other {
                    Duty::Block(s) => (s, 0),
                    Duty::Aggregate(s) => (s, 1),
                    Duty::Ptc(s) => (s, 2),
                    Duty::Preference(s) => (s, 3),
                    Duty::Envelope(s) => (s, 4),
                    _ => return None,
                };
                if self.slot.is_some_and(|old| old > s) {
                    return None;
                }
                if self.slot != Some(s) {
                    self.mask = 0
                }
                self.slot = Some(s);
                if fixed {
                    index = (SLOT + k).checked_add(s.checked_mul(8)?)?;
                    if self.mask & (1 << k) != 0 {
                        return None;
                    }
                    self.mask |= 1 << k;
                }
            }
        }
        let valid = |ranges: &[(u64, u64)]| {
            ranges.iter().all(|&(a, b)| a < b && b <= END)
                && ranges.windows(2).all(|p| p[0].1 <= p[1].0)
        };
        let contains = |ranges: &[(u64, u64)]| ranges.iter().any(|&(a, b)| a <= index && index < b);
        if !valid(coverage) || !valid(closed) || !contains(coverage) || contains(closed) {
            return None;
        }
        if !fixed {
            self.next = index + 1
        }
        Some((self, index.try_into().ok()?))
    }
}
#[test]
fn sparse() {
    let c = &[(0, 131072), (SLOT, SLOT + 98304)];
    let u = &[(SLOT + 792, SLOT + 793)];
    let mut s = State::default();
    for i in 10..=100 {
        let result = s.plan(Mode::Fixed, Duty::Block(i), c, u);
        if i == 99 {
            assert!(result.is_none());
            continue;
        }
        let (new, leaf) = result.unwrap();
        assert_eq!(leaf as u64, SLOT + 8 * i);
        s = new;
    }
    assert!(s.plan(Mode::Fixed, Duty::Block(12288), c, u).is_none());
    assert!(s.plan(Mode::Orbit, Duty::Block(100), c, u).is_none());
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    Invalid,
    Uncovered,
    WrongLeaf,
    Closed,
    Protection,
}

/// Accept only a previously verified embedded index. Never grants signing authority.
pub fn inspect(
    state: State,
    mode: Mode,
    duty: Duty,
    actual: u32,
    coverage: &[(u64, u64)],
    closed: &[(u64, u64)],
) -> Result<State, Reject> {
    for set in [coverage, closed] {
        if set.iter().any(|&(a, b)| a >= b || b > END) || set.windows(2).any(|p| p[0].1 > p[1].0) {
            return Err(Reject::Invalid);
        }
    }
    let (new, i) = state
        .plan(mode, duty, &[(0, END)], &[])
        .ok_or(Reject::Protection)?;
    let has = |set: &[(u64, u64)]| set.iter().any(|&(a, b)| a <= i as u64 && (i as u64) < b);
    if !has(coverage) {
        return Err(Reject::Uncovered);
    }
    if actual != i {
        return Err(Reject::WrongLeaf);
    }
    if has(closed) {
        return Err(Reject::Closed);
    }
    Ok(new)
}

#[test]
fn boundaries() {
    let c = &[(0, 131072), (SLOT, SLOT + 98304)];
    for delta in 0..3 {
        for (mode, d, index) in [
            (
                Mode::Fixed,
                Duty::Block(12287 + delta),
                SLOT + 98296 + 8 * delta,
            ),
            (Mode::Fixed, Duty::Vote(0, 98303 + delta), 131071 + delta),
            (Mode::Orbit, Duty::Exit, 131071 + delta),
        ] {
            let s = State {
                next: if mode == Mode::Orbit { index } else { 0 },
                ..Default::default()
            };
            let got = inspect(s, mode, d, index as u32, c, &[]);
            if delta == 0 {
                assert!(got.is_ok());
                assert_eq!(
                    inspect(s, mode, d, index as u32 ^ 1, c, &[]),
                    Err(Reject::WrongLeaf)
                );
                assert_eq!(
                    inspect(s, mode, d, index as u32, c, &[(index, index + 1)]),
                    Err(Reject::Closed)
                );
            } else {
                assert_eq!(got, Err(Reject::Uncovered));
            }
        }
    }
}
#[test]
fn shared() {
    for (a, b) in [
        ((2, 8), (3, 7)),
        ((3, 7), (2, 8)),
        ((0, 0), (0, 0)),
        ((1, 7), (2, 7)),
    ] {
        let mut s = State::default();
        s.protect(Duty::Vote(a.0, a.1)).unwrap();
        assert!(s
            .plan(Mode::Orbit, Duty::Vote(b.0, b.1), &[(0, END)], &[])
            .is_none());
    }
    for (a, b) in [(7, 7), (8, 7)] {
        assert!(!shape(a, b))
    }
    for pop in [0, 17] {
        let mut s = State {
            next: pop + 1,
            ..Default::default()
        };
        for (k, d) in [Duty::Exit, Duty::PreRegister, Duty::Bid, Duty::Bid]
            .into_iter()
            .enumerate()
        {
            let (new, i) = s.plan(Mode::Orbit, d, &[(0, END)], &[]).unwrap();
            assert_eq!(i as u64, pop + 1 + k as u64);
            s = new;
        }
    }
}

/// Membership of the compact hot history. Sparse imported ranges are separate.
/// A jump closes every legal offset below the high-water slot, including those
/// never explicitly requested. Reserved offsets never enter this prefix.
impl State {
    pub fn fixed_closed(&self, leaf: u32) -> bool {
        let i = u64::from(leaf);
        if i < ATT {
            return i < self.general;
        }
        if i < BID {
            return self.att.is_some_and(|last| i <= last);
        }
        if i < SLOT {
            return i < self.bid;
        }
        let (slot, offset) = ((i - SLOT) / 8, (i - SLOT) % 8);
        offset < 5
            && self
                .slot
                .is_some_and(|last| slot < last || (slot == last && self.mask & (1 << offset) != 0))
    }
}
