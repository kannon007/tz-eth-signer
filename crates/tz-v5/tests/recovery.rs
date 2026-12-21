#![cfg(feature = "experimental-suites")]
use std::{fs, path::PathBuf};
use tz_v5::{journal::*, policy::*, storage::*};

struct Files {
    dir: PathBuf,
    cut: usize,
    writes: usize,
}
impl Files {
    fn path(&self, id: &[u8]) -> PathBuf {
        self.dir.join(std::str::from_utf8(id).unwrap())
    }
}
impl Objects for Files {
    fn read<const N: usize>(&self, id: &[u8]) -> Option<[u8; N]> {
        fs::read(self.path(id)).ok()?.try_into().ok()
    }
    fn write(&mut self, id: &[u8], bytes: &[u8]) -> Option<()> {
        self.writes += 1;
        if self.cut == 0 {
            fs::write(self.path(id), &bytes[..42]).ok()?;
            return None;
        }
        fs::write(self.path(id), bytes).ok()?;
        (self.writes != self.cut).then_some(())
    }
}
#[test]
fn cuts() {
    let build = hash(&fs::read(std::env::current_exe().unwrap()).unwrap());
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!(
            "cuts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::create_dir_all(&dir).unwrap();
    for (cut, name) in [
        "partial-hot",
        "after-hot",
        "after-cold",
        "after-manifest",
        "lost-ack",
        "anchor-only",
        "page-only",
        "manifest-only",
        "cold-only",
        "complete",
    ]
    .iter()
    .enumerate()
    {
        let p = dir.join(name);
        fs::create_dir(&p).unwrap();
        let mut io = Files {
            dir: p.clone(),
            cut: 99,
            writes: 0,
        };
        let binding = hash(b"fixture");
        let mode = Mode::Orbit;
        let page = encode(
            State {
                next: 1,
                ..Default::default()
            },
            mode,
        )
        .unwrap();
        let cold = [0; 260];
        let (f, a) = prepare(1, binding, mode, &page, &cold).unwrap();
        let [hot, c, m] = ids(1);
        io.write(hot, &page).unwrap();
        io.write(c, &cold).unwrap();
        io.write(m, &f).unwrap();
        io.write(ANCHOR, &a).unwrap();
        io.cut = cut;
        io.writes = 0;
        let mut journal = Journal { io, binding, mode };
        let rc = journal.reserve(Duty::Exit, 1, &[(0, END)]);
        assert_eq!(rc.is_ok(), cut > 4);
        if (5..=8).contains(&cut) {
            let [hot, c, m] = ids(2);
            let file = journal.io.path([ANCHOR, hot, m, c][cut - 5]);
            let mut bytes = fs::read(&file).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            fs::write(file, bytes).unwrap();
        }
        let mut reopened = Journal {
            io: Files {
                dir: p,
                cut: 99,
                writes: 0,
            },
            binding,
            mode,
        };
        let result = reopened.recover().map(|(g, s)| (g, s.next));
        println!("build={build:02x?} cut={name} rc={rc:?} reopen=(gen,next) {result:?}");
        assert_eq!(
            result,
            match cut {
                0..=3 => Some((1, 1)),
                4 | 9 => Some((2, 2)),
                _ => None,
            }
        );
        assert_eq!(
            reopened.reserve(Duty::Exit, 1, &[(0, END)]).is_ok(),
            cut < 4
        );
    }
}

#[test]
fn permanent_revoke() {
    use tz_v5::handover::revoke;
    let parent = std::env::temp_dir().join("tz-v5-recovery");
    fs::create_dir_all(&parent).unwrap();
    let dir = parent.join(format!(
        "revoke-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let disk = || Files {
        dir: dir.clone(),
        cut: 99,
        writes: 0,
    };
    let binding = hash(b"source");
    let mode = Mode::Orbit;
    let mut j = Journal {
        io: disk(),
        binding,
        mode,
    };
    let p = encode(
        State {
            next: 17,
            ..Default::default()
        },
        mode,
    )
    .unwrap();
    let cold = [0; 260];
    let (f, a) = prepare(1, binding, mode, &p, &cold).unwrap();
    let [h, c, m] = ids(1);
    j.io.write(h, &p).unwrap();
    j.io.write(c, &cold).unwrap();
    j.io.write(m, &f).unwrap();
    j.io.write(ANCHOR, &a).unwrap();
    let id = hash(b"transfer A");
    let tombstone = revoke(&mut j, a, id).unwrap();
    let mut reopened = Journal {
        io: disk(),
        binding,
        mode,
    };
    assert_eq!(revoke(&mut reopened, a, id), Some(tombstone));
    assert_eq!(revoke(&mut reopened, a, hash(b"transfer B")), None);
    assert!(reopened.recover().is_none());
    assert!(reopened.reserve(Duty::Exit, 17, &[(0, END)]).is_err());
}

#[test]
fn fixed_history() {
    use std::collections::BTreeSet;
    use tz_v5::handover::Closed;
    let root = std::env::temp_dir().join(format!(
        "history-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let binding = hash(b"A history");
    let open = || Journal {
        io: Files {
            dir: root.clone(),
            writes: 0,
            cut: 99,
        },
        binding,
        mode: Mode::Fixed,
    };
    let mut j = open();
    let s = State {
        bid: BID,
        general: ATT,
        att: Some(ATT),
        ..Default::default()
    };
    let p = encode(s, Mode::Fixed).unwrap();
    let mut c = Closed::default();
    let gap = (SLOT + 8 * 99) as u32;
    let sparse = [(gap, gap), (u32::MAX, u32::MAX)];
    c.import(&sparse).unwrap();
    let cold = c.encode();
    let (m, a) = prepare(1, binding, Mode::Fixed, &p, &cold).unwrap();
    let [h, b, f] = ids(1);
    for (id, data) in [(h, p.as_slice()), (b, &cold), (f, &m), (ANCHOR, &a)] {
        j.io.write(id, data).unwrap();
    }
    let check = |state: State, slot: u64| {
        let mut expected: BTreeSet<u32> = (0..=ATT as u32).collect();
        expected.extend([gap, u32::MAX, (SLOT + 8 * slot) as u32]);
        for x in 0..slot {
            for y in 0..5 {
                expected.insert((SLOT + 8 * x + y) as u32);
            }
        }
        let mut page = encode(state, Mode::Fixed).unwrap();
        let mut imported = Closed::default();
        for _ in 0..2 {
            imported.import(&sparse).unwrap();
            assert_eq!(imported.encode(), cold);
            let decoded = decode(&page, Mode::Fixed).unwrap();
            assert_eq!(decoded, state);
            let mut actual: BTreeSet<u32> = (0..=ATT as u32)
                .chain(SLOT as u32..(SLOT + 8 * (slot + 2)) as u32)
                .filter(|&i| decoded.fixed_closed(i))
                .collect();
            assert_eq!(decoded.bid, BID);
            assert_eq!(decoded.att, Some(ATT));
            for &(a, b) in imported.as_slice() {
                actual.extend((a..b).map(|i| i as u32));
            }
            assert_eq!(actual, expected);
            let bytes: Vec<_> = actual.iter().flat_map(|x| x.to_be_bytes()).collect();
            let hex: String = hash(&bytes).iter().map(|b| format!("{b:02x}")).collect();
            println!("slot={slot} count={} sha256={hex}", actual.len());
            if slot == 100 {
                assert_eq!(actual.len(), 33271);
                assert_eq!(
                    hex,
                    "30151afdb665fc37cf32b31a921a42cd7499db901e51bb6d7f875b97fb42340e"
                );
            }
            page = encode(decoded, Mode::Fixed).unwrap();
        }
    };
    for slot in [10, 98, 99, 100, 137] {
        let old = j.recover().unwrap();
        let result = j.reserve(Duty::Block(slot), (SLOT + 8 * slot) as u32, &[(0, END)]);
        j = open();
        let now = j.recover().unwrap();
        if slot == 99 {
            assert!(result.is_err());
            assert_eq!(old, now);
        } else {
            assert_eq!(result.unwrap(), now.1);
            assert_eq!(now.0, old.0 + 1);
        }
        check(now.1, now.1.slot.unwrap());
    }
}

/// Recovery is anchored to one complete generation.  A damaged selected
/// generation must lock the journal instead of falling back to an older page.
#[test]
fn selected_generation_tamper_locks_without_fallback() {
    let dir = std::env::temp_dir().join(format!(
        "tz5-tamper-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let binding = hash(b"tamper-binding");
    let mode = Mode::Orbit;
    let mut io = Files {
        dir: dir.clone(),
        cut: 99,
        writes: 0,
    };
    let cold = [0; 260];
    let page1 = encode(State { next: 1, ..Default::default() }, mode).unwrap();
    let (manifest1, anchor1) = prepare(1, binding, mode, &page1, &cold).unwrap();
    for (id, bytes) in [
        (ids(1)[0], page1.as_slice()),
        (ids(1)[1], &cold[..]),
        (ids(1)[2], &manifest1[..]),
        (ANCHOR, &anchor1[..]),
    ] {
        io.write(id, bytes).unwrap();
    }
    let page2 = encode(State { next: 2, ..Default::default() }, mode).unwrap();
    let (mut manifest2, anchor2) = prepare(2, binding, mode, &page2, &cold).unwrap();
    manifest2[90] ^= 1;
    for (id, bytes) in [
        (ids(2)[0], page2.as_slice()),
        (ids(2)[1], &cold[..]),
        (ids(2)[2], &manifest2[..]),
        (ANCHOR, &anchor2[..]),
    ] {
        io.write(id, bytes).unwrap();
    }
    let journal = Journal { io, binding, mode };
    assert!(journal.recover().is_none());
}

/// A shadow-page write may remain on media when the anchor update fails.  The
/// previous committed generation remains recoverable and can be retried.
#[test]
fn failed_anchor_update_keeps_previous_commit_retryable() {
    let dir = std::env::temp_dir().join(format!(
        "tz5-anchor-fail-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let binding = hash(b"anchor-fail-binding");
    let mode = Mode::Orbit;
    let mut io = Files {
        dir: dir.clone(),
        cut: 99,
        writes: 0,
    };
    let cold = [0; 260];
    let page = encode(State { next: 1, ..Default::default() }, mode).unwrap();
    let (manifest, anchor) = prepare(1, binding, mode, &page, &cold).unwrap();
    for (id, bytes) in [
        (ids(1)[0], page.as_slice()),
        (ids(1)[1], &cold[..]),
        (ids(1)[2], &manifest[..]),
        (ANCHOR, &anchor[..]),
    ] {
        io.write(id, bytes).unwrap();
    }
    io.writes = 0;
    // Fail while publishing the new manifest, before the anchor write. The
    // prior anchor must remain the sole committed generation.
    io.cut = 3;
    let mut journal = Journal { io, binding, mode };
    assert!(journal
        .reserve(Duty::Exit, 1, &[(0, END)])
        .is_err());
    assert_eq!(journal.recover(), Some((1, State { next: 1, ..Default::default() })));

    journal.io.cut = 99;
    journal.io.writes = 0;
    let state = journal.reserve(Duty::Exit, 1, &[(0, END)]).unwrap();
    assert_eq!(state.next, 2);
    assert_eq!(journal.recover().map(|(g, s)| (g, s.next)), Some((2, 2)));
}

/// Mixing a page from one generation with a manifest from another is rejected
/// even when both generations were individually valid.
#[test]
fn cross_generation_mix_is_rejected() {
    let dir = std::env::temp_dir().join(format!(
        "tz5-mix-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let binding = hash(b"mix-binding");
    let mode = Mode::Orbit;
    let mut io = Files { dir, cut: 99, writes: 0 };
    let cold = [0; 260];
    let page1 = encode(State { next: 1, ..Default::default() }, mode).unwrap();
    let (manifest1, anchor1) = prepare(1, binding, mode, &page1, &cold).unwrap();
    for (id, bytes) in [
        (ids(1)[0], page1.as_slice()),
        (ids(1)[1], &cold[..]),
        (ids(1)[2], &manifest1[..]),
        (ANCHOR, &anchor1[..]),
    ] {
        io.write(id, bytes).unwrap();
    }
    let page2 = encode(State { next: 2, ..Default::default() }, mode).unwrap();
    let (_, anchor2) = prepare(2, binding, mode, &page2, &cold).unwrap();
    io.write(ids(2)[0], &page2).unwrap();
    io.write(ids(2)[1], &cold).unwrap();
    io.write(ids(2)[2], &manifest1).unwrap();
    io.write(ANCHOR, &anchor2).unwrap();
    let journal = Journal { io, binding, mode };
    assert!(journal.recover().is_none());
}
