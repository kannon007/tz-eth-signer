#![cfg(feature = "experimental-suites")]

use tz_v5::admission::*;
use tz_v5::policy::{Duty, Mode, State};
use tz_v5::V5_MAX_VALIDATORS;

fn config(mode: Mode, roles: u8) -> Config {
    Config {
        gvr: [1; 32],
        chain: 1,
        network: 0xfe,
        fork: [2; 4],
        first: 0,
        until: 320,
        slots_per_epoch: 32,
        roles,
        mode,
        versions: [1, 25, 5, 5],
        admins: [3; 32],
        policy: [4; 32],
        lease: [0, 10],
    }
}

fn directory(roles: u8) -> Directory {
    Directory {
        validator: [5; 32],
        key: [6; 32],
        record: 7,
        generation: 1,
        roles,
    }
}

fn mk_pk(seed: u8) -> [u8; 40] {
    let mut pk = [seed; 40];
    pk[0] = seed.wrapping_add(1).max(1);
    pk[20] = seed.wrapping_add(2).max(1);
    pk
}

#[test]
fn config_digest_binds_all_identity_fields() {
    let base = config(Mode::Fixed, PROPOSE | ATTEST | EXIT);
    let digest = base.digest().unwrap();
    assert_ne!(digest, [0; 32]);
    assert_ne!(base.init_id().unwrap(), [0; 16]);

    let mut invalid = base;
    invalid.network = 0;
    assert_eq!(invalid.digest(), Err(Denied::Configuration));
    invalid = base;
    invalid.lease = [11, 10];
    assert_eq!(invalid.digest(), Err(Denied::Configuration));
    invalid = base;
    invalid.roles = 8;
    assert_eq!(invalid.digest(), Err(Denied::Configuration));
}

#[test]
fn directory_binding_and_clock_scope_checks() {
    let cfg = config(Mode::Fixed, PROPOSE | ATTEST);
    let dir = directory(PROPOSE | ATTEST);
    let sealed = cfg.binding(&dir).unwrap();
    assert_eq!(cfg.binding(&dir).unwrap(), sealed);

    let mut bad = dir;
    bad.key = [0; 32];
    assert_eq!(cfg.binding(&bad), Err(Denied::Directory));
    bad = dir;
    bad.generation = 0;
    assert_eq!(cfg.binding(&bad), Err(Denied::Directory));

    let ok_clock = Some(Clock { authenticated_slot: 64, durable_floor: 64 });
    assert_eq!(cfg.check(&dir, sealed, ok_clock, Duty::Block(64), State::default()), Ok(()));
    assert_eq!(cfg.check(&dir, sealed, ok_clock, Duty::Vote(1, 2), State::default()), Ok(()));
    assert_eq!(
        cfg.check(&dir, sealed, ok_clock, Duty::Vote(2, 2), State::default()),
        Err(Denied::Scope)
    );
    assert_eq!(
        cfg.check(
            &dir,
            sealed,
            Some(Clock { authenticated_slot: 64, durable_floor: 65 }),
            Duty::Block(64),
            State::default()
        ),
        Err(Denied::Time)
    );
    assert_eq!(cfg.check(&dir, sealed, ok_clock, Duty::Exit, State::default()), Err(Denied::Scope));

    let orbit = config(Mode::Orbit, EXIT);
    let orbit_dir = directory(EXIT);
    let orbit_sealed = orbit.binding(&orbit_dir).unwrap();
    assert_eq!(
        orbit.check(&orbit_dir, orbit_sealed, ok_clock, Duty::Exit, State::default()),
        Ok(())
    );
}

#[test]
fn validator_directory_v5_enforces_48_slots_eip8483_and_erc8517_uniqueness() {
    let cfg = config(Mode::Fixed, PROPOSE | ATTEST);
    let mut dir = ValidatorDirectoryV5::new(0);

    // Slot 0: Validator role requires 80 B pq_data with matching 40 B xmss_pk prefix.
    let pk0 = mk_pk(10);
    let mut pq_val = [0u8; EIP8483_VALIDATOR_PQ_DATA_LEN];
    pq_val[..40].copy_from_slice(&pk0);
    pq_val[40..].fill(0xbb);

    // Wrong length (40 B for Validator) rejected.
    assert_eq!(
        dir.register_slot(&cfg, 0, pk0, Eip8483Role::Validator, &pk0, None, PROPOSE),
        Err(Denied::Directory)
    );
    // Valid Validator registration succeeds.
    dir.register_slot(
        &cfg,
        0,
        pk0,
        Eip8483Role::Validator,
        &pq_val,
        Some(Erc8517Record { chain_id: 1, role: Eip8483Role::Validator, account: 7 }),
        PROPOSE | ATTEST,
    )
    .unwrap();
    assert_eq!(dir.active_count(), 1);

    // Slot 1: Builder role requires 40 B pq_data.
    let pk1 = mk_pk(11);
    dir.register_slot(
        &cfg,
        1,
        pk1,
        Eip8483Role::Builder,
        &pk1,
        Some(Erc8517Record { chain_id: 1, role: Eip8483Role::Builder, account: 7 }),
        PROPOSE,
    )
    .unwrap();

    // Same (chain_id=1, role=Validator, account=7) collision on slot 2 rejected!
    let pk2 = mk_pk(12);
    let mut pq_val2 = [0u8; 80];
    pq_val2[..40].copy_from_slice(&pk2);
    assert_eq!(
        dir.register_slot(
            &cfg,
            2,
            pk2,
            Eip8483Role::Validator,
            &pq_val2,
            Some(Erc8517Record { chain_id: 1, role: Eip8483Role::Validator, account: 7 }),
            PROPOSE
        ),
        Err(Denied::Directory)
    );

    // Reusing pk0 on slot 2 rejected (prevents cross-slot/cross-chain reuse)!
    assert_eq!(
        dir.register_slot(&cfg, 2, pk0, Eip8483Role::Validator, &pq_val, None, PROPOSE),
        Err(Denied::Directory)
    );

    // Mismatched ERC-8517 chain_id rejected!
    assert_eq!(
        dir.register_slot(
            &cfg,
            2,
            pk2,
            Eip8483Role::Validator,
            &pq_val2,
            Some(Erc8517Record { chain_id: 17000, role: Eip8483Role::Validator, account: 9 }),
            PROPOSE
        ),
        Err(Denied::Scope)
    );

    // Out-of-bounds slot_id >= 48 rejected!
    assert_eq!(
        dir.register_slot(&cfg, V5_MAX_VALIDATORS as u8, pk2, Eip8483Role::Validator, &pq_val2, None, PROPOSE),
        Err(Denied::Directory)
    );

    // Digest is deterministic and bound to Config (TZ-INIT-ID-V5 + TZ-DIRECTORY-V5).
    let d1 = dir.directory_digest(&cfg).unwrap();
    let mut cfg2 = cfg;
    cfg2.chain = 17000;
    let d2 = dir.directory_digest(&cfg2).unwrap();
    assert_ne!(d1, d2);
}
