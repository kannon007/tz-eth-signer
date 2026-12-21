//! Experimental rotation between two locally authenticated object stores.
//! Both writers must be quiesced under an external exclusive lease. There is
//! no network command. A remote party cannot substitute a host-supplied receipt.
use crate::crypto::admin_auth::verify_ed25519_strict;
use tz_v5::admission::{Clock, Config, Directory};
use tz_v5::{handover::revoke, journal::*, policy::*, storage::*};

/// Established by provisioning; never decoded from a transfer frame.
pub struct Authority {
    pub profile: Config,
    pub directory_generation: u64,
    pub record: u32,
    pub validator: Hash,
    pub old_key: Hash,
    pub new_key: Hash,
    pub source_admin: Hash,
    pub target_admin: Hash,
}
/// The destination is a separately provisioned unused key, with a non-serving
/// anchor. Its authorized first usable leaf includes every registration burn.
pub struct Rotation {
    pub id: Hash,
    pub source: Anchor,
    pub snapshot: Page,
    pub cold: Cold,
    pub destination_start: u64,
}
fn digest(parts: &[&[u8]]) -> Hash {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p)
    }
    h.finalize().into()
}
impl Authority {
    pub fn directory(&self, source: bool) -> Directory {
        Directory {
            validator: self.validator,
            key: if source { self.old_key } else { self.new_key },
            record: self.record,
            generation: self.directory_generation,
            roles: self.profile.roles,
        }
    }
    pub fn binding(&self, source: bool) -> Hash {
        self.profile
            .binding(&self.directory(source))
            .unwrap_or([0; 32])
    }
    pub fn pending(&self) -> Anchor {
        let mut a = [0; 40];
        a[8..].copy_from_slice(&digest(&[
            b"V5-PENDING-NEW-KEY",
            &self.binding(false),
            &self.target_admin,
        ]));
        a
    }
    pub fn grant(&self, r: &Rotation) -> Hash {
        digest(&[
            b"V5-RETIRE-ORBIT-KEY",
            &self.binding(true),
            &self.binding(false),
            &r.id,
            &r.source,
            &r.snapshot,
            &r.cold,
            &r.destination_start.to_be_bytes(),
            &self.source_admin,
            &self.target_admin,
        ])
    }
    pub fn activate_message(&self, r: &Rotation, receipt: &Anchor) -> Hash {
        digest(&[b"V5-ACTIVATE-ORBIT-KEY", &self.grant(r), receipt])
    }
    fn check<T: Objects>(
        &self,
        s: &Journal<T>,
        r: &Rotation,
        signature: &[u8; 64],
    ) -> Option<State> {
        if self.binding(true) == [0; 32]
            || self.binding(false) == [0; 32]
            || self.profile.mode != Mode::Orbit
            || self.old_key == self.new_key
            || self.source_admin == self.target_admin
            || r.id == [0; 32]
            || r.destination_start >= END
            || s.mode != Mode::Orbit
            || s.binding != self.binding(true)
        {
            return None;
        }
        verify_ed25519_strict(&self.source_admin, &self.grant(r), signature).ok()?;
        let g = u64::from_le_bytes(r.source[..8].try_into().ok()?);
        let (_, expected) = prepare(g, s.binding, s.mode, &r.snapshot, &r.cold)?;
        if r.source != expected {
            return None;
        }
        decode(&r.snapshot, s.mode)
    }
    pub fn retire<T: Objects>(
        &self,
        s: &mut Journal<T>,
        r: &Rotation,
        signature: &[u8; 64],
    ) -> Option<Anchor> {
        self.check(s, r, signature)?;
        revoke(s, r.source, self.grant(r))
    }
    pub fn activate<S: Objects, D: Objects>(
        &self,
        s: &mut Journal<S>,
        d: &mut Journal<D>,
        r: &Rotation,
        source_sig: &[u8; 64],
        target_sig: &[u8; 64],
        clock: Option<Clock>,
    ) -> Option<State> {
        let old = self.check(s, r, source_sig)?;
        // The destination must resume strictly after the source's durable cursor.
        // Allowing a lower (or equal) cursor would reopen already-used leaves on
        // the new key, even though the source anchor is permanently revoked.
        if r.destination_start <= old.next {
            return None;
        }
        if d.binding != self.binding(false) || d.mode != Mode::Orbit {
            return None;
        }
        let receipt: Anchor = s.io.read(ANCHOR)?;
        if receipt[..8] != [0; 8] {
            return None;
        }
        verify_ed25519_strict(
            &self.target_admin,
            &self.activate_message(r, &receipt),
            target_sig,
        )
        .ok()?;
        if self.retire(s, r, source_sig)? != receipt {
            return None;
        }
        let now = clock?;
        if now.authenticated_slot < now.durable_floor
            || now.authenticated_slot < self.profile.first
            || now.authenticated_slot >= self.profile.until
            || old.slot.is_some_and(|s| s > now.authenticated_slot)
        {
            return None;
        }
        let epoch = now.authenticated_slot / self.profile.slots_per_epoch;
        if epoch < self.profile.lease[0] || epoch > self.profile.lease[1] {
            return None;
        }
        let new = State {
            block: old.block,
            vote: old.vote,
            slot: old.slot,
            next: r.destination_start,
            ..Default::default()
        };
        let page = encode(new, d.mode)?;
        let empty = [0; 260];
        let (manifest, a) = prepare(1, d.binding, d.mode, &page, &empty)?;
        let cur: Anchor = d.io.read(ANCHOR)?;
        if cur == a {
            return d.recover().map(|(_, state)| state);
        }
        if cur != self.pending() {
            return None;
        }
        let [hot, cold, f] = ids(1);
        for (id, data) in [
            (hot, page.as_slice()),
            (cold, &empty[..]),
            (f, &manifest[..]),
        ] {
            d.io.write(id, data)?;
        }
        if d.io.read(hot) != Some(page)
            || d.io.read(cold) != Some(empty)
            || d.io.read(f) != Some(manifest)
        {
            return None;
        }
        if s.io.read(ANCHOR) != Some(receipt) || d.io.read(ANCHOR) != Some(cur) {
            return None;
        }
        d.io.write(ANCHOR, &a)?;
        (d.recover() == Some((1, new))).then_some(new)
    }
}
