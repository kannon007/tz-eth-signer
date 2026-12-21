#![cfg(feature = "experimental-suites")]

use tz_v5::boot_seal::*;
use tz_v5::storage::hash;

fn sample_init_id() -> [u8; 32] {
    compute_init_id_v5(b"v5-cfg-chain-1", b"admin-pk-set-m-of-n")
}

fn meta(init_id: [u8; 32], gen: u64, is_initial_state: bool, label: &[u8]) -> ObjectMeta {
    ObjectMeta { init_id, gen, is_initial_state, hash: hash(label) }
}

fn build_clean_s5_probe(init_id: [u8; 32], gen: u64) -> (DiskProbe, ManifestV5, AnchorV5) {
    let bsa = BootSeal::preparing(init_id).unwrap();
    let bsb = BootSeal::sealed(init_id).unwrap();
    let vault = meta(init_id, gen, gen == 1, b"vault-v5");
    let sdir = meta(init_id, gen, gen == 1, b"sdir-v5");
    let swm = meta(init_id, gen, gen == 1, b"swm-v5");
    let cold = meta(init_id, gen, gen == 1, b"cold-v5");
    let manifest = ManifestV5 {
        gen,
        init_id,
        active_sides_mask: ACTIVE_SIDE_BOOT_SEAL_BIT,
        hashes: SnapshotHashes {
            vault_hash: vault.hash,
            sdir_hash: sdir.hash,
            swm_hash: swm.hash,
            cold_hash: cold.hash,
            boot_seal_b_hash: bsb.hash().unwrap(),
        },
    };
    let anchor = AnchorV5::active(gen, manifest.hash().unwrap()).unwrap();
    let probe = DiskProbe {
        v4_objects: [SlotProbe::Missing; 6],
        boot_seal_a: ObjProbe::Valid(bsa),
        boot_seal_b: ObjProbe::Valid(bsb),
        vault: ObjProbe::Valid(vault),
        sdir: ObjProbe::Valid(sdir),
        swm: ObjProbe::Valid(swm),
        cold: ObjProbe::Valid(cold),
        manifest: ObjProbe::Valid(manifest),
        anchor: ObjProbe::Valid(anchor),
    };
    (probe, manifest, anchor)
}

#[test]
fn codecs_enforce_exact_sizes_integrity_and_revocation() {
    let id = sample_init_id();
    let prep = BootSeal::preparing(id).unwrap();
    let prep_raw = prep.encode().unwrap();
    assert_eq!(prep_raw.len(), BOOT_SEAL_LEN);
    assert_eq!(BOOT_SEAL_LEN, 88);
    assert_eq!(BootSeal::decode(&prep_raw), Ok(prep));

    let mut bad_bs = prep_raw;
    bad_bs[60] ^= 0x01;
    assert_eq!(BootSeal::decode(&bad_bs), Err(BootSealError::BadIntegrity));
    let mut bad_res = prep_raw;
    bad_res[6] = 1;
    assert_eq!(BootSeal::decode(&bad_res), Err(BootSealError::NonZeroReserved));
    assert_eq!(BootSeal::decode(&prep_raw[..87]), Err(BootSealError::BadLength));

    let sealed = BootSeal::sealed(id).unwrap();
    let sealed_raw = sealed.encode().unwrap();
    assert_eq!(BootSeal::decode(&sealed_raw), Ok(sealed));

    let (_, manifest, anchor) = build_clean_s5_probe(id, 1);
    let m_raw = manifest.encode().unwrap();
    assert_eq!(m_raw.len(), MANIFEST_V5_LEN);
    assert_eq!(MANIFEST_V5_LEN, 208);
    assert_eq!(ManifestV5::decode(&m_raw), Ok(manifest));

    let mut bad_mask = m_raw;
    bad_mask[5] = 0x20;
    assert_eq!(ManifestV5::decode(&bad_mask), Err(BootSealError::InvalidMaskOrFlags));

    let a_raw = anchor.encode().unwrap();
    assert_eq!(a_raw.len(), ANCHOR_V5_LEN);
    assert_eq!(ANCHOR_V5_LEN, 48);
    assert_eq!(AnchorV5::decode(&a_raw), Ok(anchor));
    assert!(!anchor.is_revoked());

    let rev = compute_revocation_anchor(id, &anchor, hash(b"transfer-1")).unwrap();
    assert!(rev.is_revoked());
    assert_eq!(rev.gen, 0);
    assert_eq!(rev.flags, ANCHOR_FLAG_REVOKED);
    let rev_raw = rev.encode().unwrap();
    assert_eq!(AnchorV5::decode(&rev_raw), Ok(rev));
}

#[test]
fn all_15_boot_seal_recovery_scenarios_with_two_reopens() {
    let id = sample_init_id();
    let other_id = compute_init_id_v5(b"other-cfg", b"other-admins");
    let (full_p5, _, _) = build_clean_s5_probe(id, 1);

    let reopen_twice = |probe: &DiskProbe| {
        let first = classify_disk(probe);
        let second = classify_disk(probe);
        assert_eq!(first, second);
        first
    };

    // 1. B0: factory empty
    let b0 = reopen_twice(&DiskProbe::empty());
    assert_eq!(b0, DiskClassification::B0);
    assert!(b0.can_begin_fresh_init());
    assert!(!b0.is_operational());

    // 2. P1: after S1 (BootSeal A only)
    let mut p = DiskProbe::empty();
    p.boot_seal_a = full_p5.boot_seal_a;
    let p1 = reopen_twice(&p);
    assert_eq!(p1, DiskClassification::P1 { init_id: id });
    assert!(p1.can_resume_init(id));
    assert!(!p1.can_resume_init(other_id));
    assert!(!p1.is_operational());

    // 3. P2: after S2 (Vault written)
    p.vault = full_p5.vault;
    let p2 = reopen_twice(&p);
    assert_eq!(p2, DiskClassification::P2 { init_id: id });
    assert!(p2.can_resume_init(id));
    assert!(!p2.is_operational());

    // 4. P3 (WriteSwmAndCold): after S3 (SDir written)
    p.sdir = full_p5.sdir;
    let p3a = reopen_twice(&p);
    assert_eq!(p3a, DiskClassification::P3 { init_id: id, step: P3ResumeStep::WriteSwmAndCold });
    assert!(p3a.can_resume_init(id));
    assert!(!p3a.is_operational());

    // 5. P3 boundary (WriteEmptyColdOnly): S4 interrupted between SWM and empty Cold
    p.swm = full_p5.swm;
    let p3b = reopen_twice(&p);
    assert_eq!(p3b, DiskClassification::P3 { init_id: id, step: P3ResumeStep::WriteEmptyColdOnly });
    assert!(p3b.can_resume_init(id));
    assert!(!p3b.is_operational());

    // 6. P4 (WriteBootSealB): after S4 (SWM + Cold written)
    p.cold = full_p5.cold;
    let p4a = reopen_twice(&p);
    assert_eq!(p4a, DiskClassification::P4 { init_id: id, step: P4ResumeStep::WriteBootSealB });
    assert!(p4a.can_resume_init(id));
    assert!(!p4a.is_operational());

    // 7. P4 boundary 1 (WriteManifest): S5 interrupted between BootSeal B and Manifest
    p.boot_seal_b = full_p5.boot_seal_b;
    let p4b = reopen_twice(&p);
    assert_eq!(p4b, DiskClassification::P4 { init_id: id, step: P4ResumeStep::WriteManifest });
    assert!(p4b.can_resume_init(id));
    assert!(!p4b.is_operational());

    // 8. P4 boundary 2 (CommitAnchor): S5 interrupted between Manifest and Anchor
    p.manifest = full_p5.manifest;
    let p4c = reopen_twice(&p);
    assert_eq!(p4c, DiskClassification::P4 { init_id: id, step: P4ResumeStep::CommitAnchor });
    assert!(p4c.can_resume_init(id));
    assert!(!p4c.is_operational());

    // 9. P5: sealed & operational (including LostAck idempotent reopen)
    p.anchor = full_p5.anchor;
    let p5 = reopen_twice(&p);
    assert_eq!(p5, DiskClassification::P5 { init_id: id, gen: 1 });
    assert!(p5.is_operational());
    assert!(!p5.can_begin_fresh_init());
    assert!(!p5.can_resume_init(id));

    // 10..14. T1..T5 torn initialization states -> hard stop
    let mut t1 = DiskProbe::empty();
    t1.boot_seal_a = ObjProbe::Corrupt;
    assert_eq!(reopen_twice(&t1), DiskClassification::T1);

    let mut t2 = DiskProbe::empty();
    t2.boot_seal_a = full_p5.boot_seal_a;
    t2.vault = ObjProbe::Corrupt;
    assert_eq!(reopen_twice(&t2), DiskClassification::T2);

    let mut t3 = t2;
    t3.vault = full_p5.vault;
    t3.sdir = ObjProbe::Corrupt;
    assert_eq!(reopen_twice(&t3), DiskClassification::T3);

    let mut t4a = t3;
    t4a.sdir = full_p5.sdir;
    t4a.swm = ObjProbe::Corrupt;
    assert_eq!(reopen_twice(&t4a), DiskClassification::T4);

    let mut t4b = t4a;
    t4b.swm = full_p5.swm;
    t4b.cold = ObjProbe::Corrupt;
    assert_eq!(reopen_twice(&t4b), DiskClassification::T4);

    let mut t5a = t4b;
    t5a.cold = full_p5.cold;
    t5a.boot_seal_b = ObjProbe::Corrupt;
    assert_eq!(reopen_twice(&t5a), DiskClassification::T5);

    let mut t5b = t5a;
    t5b.boot_seal_b = full_p5.boot_seal_b;
    t5b.manifest = ObjProbe::Corrupt;
    assert_eq!(reopen_twice(&t5b), DiskClassification::T5);
}

#[test]
fn fatal_faults_f1_to_f4_hard_stop_without_fallback() {
    let id = sample_init_id();
    let other_id = compute_init_id_v5(b"other-cfg", b"other-admins");
    let (full_p5, _, anchor1) = build_clean_s5_probe(id, 1);

    // F1: missing prefix (vault present without BootSeal A)
    let mut f1 = DiskProbe::empty();
    f1.vault = full_p5.vault;
    assert_eq!(classify_disk(&f1), DiskClassification::F1);
    assert!(classify_disk(&f1).is_hard_stop());

    // F2: identity conflict between BootSeal A and Vault
    let mut f2 = DiskProbe::empty();
    f2.boot_seal_a = full_p5.boot_seal_a;
    f2.vault = ObjProbe::Valid(meta(other_id, 1, true, b"vault-other"));
    assert_eq!(classify_disk(&f2), DiskClassification::F2);

    // F3: post-seal snapshot hash mismatch (tampered SWM; zero fallback!)
    let mut f3_tamper = full_p5;
    f3_tamper.swm = ObjProbe::Valid(meta(id, 1, true, b"swm-tampered"));
    assert_eq!(
        classify_disk(&f3_tamper),
        DiskClassification::F3(PostSealFault::SnapshotOrRollbackMismatch)
    );

    // F3: revoked anchor tombstone (gen == 0)
    let mut f3_revoked = full_p5;
    let rev = compute_revocation_anchor(id, &anchor1, hash(b"handover-7")).unwrap();
    f3_revoked.anchor = ObjProbe::Valid(rev);
    assert_eq!(
        classify_disk(&f3_revoked),
        DiskClassification::F3(PostSealFault::RevokedTombstone)
    );

    // F3: non-initial object without anchor (cannot prove never activated)
    let mut f3_non_init = DiskProbe::empty();
    f3_non_init.boot_seal_a = full_p5.boot_seal_a;
    f3_non_init.vault = ObjProbe::Valid(meta(id, 2, false, b"vault-gen2"));
    assert_eq!(
        classify_disk(&f3_non_init),
        DiskClassification::F3(PostSealFault::NonInitialWithoutAnchor)
    );

    // F4: ANY of the 6 V4 objects present OR corrupt/unreadable locks both empty and P5 disks
    for idx in 0..6 {
        for state in [SlotProbe::PresentValid, SlotProbe::CorruptOrReadError] {
            let mut mixed_empty = DiskProbe::empty();
            mixed_empty.v4_objects[idx] = state;
            assert_eq!(classify_disk(&mixed_empty), DiskClassification::F4);

            let mut mixed_p5 = full_p5;
            mixed_p5.v4_objects[idx] = state;
            assert_eq!(classify_disk(&mixed_p5), DiskClassification::F4);
            assert!(!classify_disk(&mixed_p5).is_operational());
        }
    }
}
