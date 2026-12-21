#![cfg(feature = "experimental-suites")]
use ed25519_dalek::{Signer, SigningKey};
use std::{fs, io::Write, path::PathBuf};
use tz_signer_core::{
    offline_v5::{admission::*, journal::*, policy::*, storage::*},
    v5_rotation::*,
};
struct Store(PathBuf);
impl Store {
    fn file(&self, id: &[u8]) -> PathBuf {
        self.0.join(std::str::from_utf8(id).unwrap())
    }
}
impl Objects for Store {
    fn read<const N: usize>(&self, id: &[u8]) -> Option<[u8; N]> {
        fs::read(self.file(id)).ok()?.try_into().ok()
    }
    fn write(&mut self, id: &[u8], data: &[u8]) -> Option<()> {
        let mut f = fs::File::create(self.file(id)).ok()?;
        f.write_all(data).ok()?;
        f.sync_all().ok()
    }
}
fn key() -> SigningKey {
    let mut s = [0; 32];
    getrandom::getrandom(&mut s).unwrap();
    SigningKey::from_bytes(&s)
}
#[test]
fn rotation() {
    let root = std::env::temp_dir().join(format!(
        "rotate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    for dir in ["old", "new"] {
        fs::create_dir(root.join(dir)).unwrap()
    }
    let old = key();
    let new = key();
    let cfg = Config {
        gvr: hash(b"synthetic genesis"),
        chain: 77,
        network: 0xfe,
        fork: *b"TEST",
        first: 0,
        until: 512,
        slots_per_epoch: 32,
        roles: PROPOSE | ATTEST | EXIT,
        mode: Mode::Orbit,
        versions: [1, 25, 5, 5],
        admins: hash(b"fixture roster"),
        policy: hash(b"fixture policy"),
        lease: [0, 15],
    };
    let auth = Authority {
        profile: cfg,
        directory_generation: 4,
        record: 17,
        validator: hash(b"validator"),
        old_key: hash(b"old-key"),
        new_key: hash(b"new-key"),
        source_admin: old.verifying_key().to_bytes(),
        target_admin: new.verifying_key().to_bytes(),
    };
    let open = |source| Journal {
        io: Store(root.join(if source { "old" } else { "new" })),
        binding: auth.binding(source),
        mode: Mode::Orbit,
    };
    let mut src = open(true);
    let mut dst = open(false);
    let s = State {
        block: Some(224),
        vote: Some((3, 7)),
        slot: Some(224),
        next: 101,
        ..Default::default()
    };
    let p = encode(s, Mode::Orbit).unwrap();
    let cold = [0; 260];
    let (f, a) = prepare(8, src.binding, src.mode, &p, &cold).unwrap();
    let [h, c, m] = ids(8);
    for (id, data) in [
        (h, p.as_slice()),
        (c, &cold[..]),
        (m, &f[..]),
        (ANCHOR, &a[..]),
    ] {
        src.io.write(id, data).unwrap()
    }
    dst.io.write(ANCHOR, &auth.pending()).unwrap();
    let mut r = Rotation {
        id: hash(b"handover"),
        source: a,
        snapshot: p,
        cold,
        destination_start: 102,
    };
    let sign = |r: &Rotation| old.sign(&auth.grant(r)).to_bytes();
    let sig = sign(&r);
    let now = Some(Clock {
        authenticated_slot: 224,
        durable_floor: 224,
    });
    assert!(auth
        .activate(&mut src, &mut dst, &r, &sig, &[0; 64], now)
        .is_none());
    assert!(src.recover().is_some() && dst.recover().is_none());
    assert!(auth.retire(&mut src, &r, &[0; 64]).is_none());
    let receipt = auth.retire(&mut src, &r, &sig).unwrap();
    drop(src);
    let mut src = open(true);
    assert!(src.recover().is_none());
    assert_eq!(auth.retire(&mut src, &r, &sig), Some(receipt));
    r.destination_start = 103;
    assert!(auth.retire(&mut src, &r, &sign(&r)).is_none());
    r.destination_start = 102;
    let target = new.sign(&auth.activate_message(&r, &receipt)).to_bytes();
    assert!(auth
        .activate(&mut src, &mut dst, &r, &sig, &target, None)
        .is_none());
    assert!(auth
        .activate(&mut src, &mut dst, &r, &sig, &[0; 64], now)
        .is_none());
    let inherited = auth
        .activate(&mut src, &mut dst, &r, &sig, &target, now)
        .unwrap();
    assert_eq!(
        (inherited.block, inherited.vote, inherited.next),
        (s.block, s.vote, 102)
    );
    drop(dst);
    let mut dst = open(false);
    assert_eq!(
        auth.activate(&mut src, &mut dst, &r, &sig, &target, now),
        Some(inherited)
    );
    let dir = auth.directory(false);
    let mut wrong = dir;
    wrong.roles = ATTEST;
    assert_eq!(
        cfg.check(&wrong, dst.binding, now, Duty::Block(224), inherited),
        Err(Denied::Directory)
    );
    let limited = cfg.binding(&wrong).unwrap();
    assert_eq!(
        cfg.check(&wrong, limited, now, Duty::Block(224), inherited),
        Err(Denied::Scope)
    );
    for time in [
        None,
        Some(Clock {
            authenticated_slot: 223,
            durable_floor: 224,
        }),
    ] {
        assert_eq!(
            cfg.check(&dir, dst.binding, time, Duty::Block(224), inherited),
            Err(Denied::Time)
        )
    }
    let mut unknown = cfg;
    unknown.versions[1] = 24;
    assert_eq!(unknown.digest(), Err(Denied::Configuration));
    let mut changed = cfg;
    changed.chain += 1;
    assert_ne!(cfg.init_id(), changed.init_id());
    for d in [Duty::Block(224), Duty::Vote(4, 7)] {
        assert_eq!(
            dst.authorized_reserve(&cfg, &dir, now, d, 102, &[(0, END)]),
            Err(Denied::History)
        );
    }
    let later = Some(Clock {
        authenticated_slot: 256,
        durable_floor: 224,
    });
    assert_eq!(
        dst.authorized_reserve(&cfg, &dir, later, Duty::Vote(2, 8), 102, &[(0, END)]),
        Err(Denied::History)
    );
    assert_eq!(dst.recover(), Some((1, inherited)));
    dst.authorized_reserve(&cfg, &dir, later, Duty::Vote(4, 8), 102, &[(0, END)])
        .unwrap();
    assert!(auth
        .activate(&mut src, &mut dst, &r, &sig, &target, later)
        .is_none());
    assert_eq!(open(false).recover().unwrap().1.next, 103);
    assert!(open(true).recover().is_none());
}
