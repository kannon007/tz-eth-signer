//! Local synthetic test domain only. No production route or raw digest interface.
use tz_v5::{journal::*, policy::*, storage::*};

pub trait OfflineKey {
    fn public(&self) -> [u8; 40];
    fn sign(&self, message: &[u8; 40], index: u32) -> [u8; 2264];
    fn try_sign(&self, message: &[u8; 40], index: u32) -> Option<[u8; 2264]> {
        Some(self.sign(message, index))
    }
    fn verify(&self, message: &[u8; 40], sig: &[u8; 2264]) -> bool;
}
pub struct OfflineSigner<'a, T, K> {
    journal: Journal<T>,
    key: &'a K,
    locked: bool,
}
#[derive(Debug, Eq, PartialEq)]
pub enum Failure {
    Locked,
    Media,
    Policy(Reject),
    Signature,
}
pub fn binding(pk: &[u8; 40], mode: Mode) -> Hash {
    let mut input = [0; 49];
    input[..8].copy_from_slice(b"V5TEST01");
    input[8] = if mode == Mode::Fixed { 1 } else { 2 };
    input[9..].copy_from_slice(pk);
    hash(&input)
}
impl<'a, T: Objects, K: OfflineKey> OfflineSigner<'a, T, K> {
    pub fn open(io: T, key: &'a K, mode: Mode) -> Result<Self, Failure> {
        let journal = Journal {
            io,
            binding: binding(&key.public(), mode),
            mode,
        };
        journal.recover().ok_or(Failure::Media)?;
        Ok(Self {
            journal,
            key,
            locked: false,
        })
    }
    pub fn state(&self) -> Option<(u64, State)> {
        self.journal.recover()
    }
    /// Synthetic vote or exit, always within the single test window.
    pub fn handle_offline_duty(&mut self, d: Duty) -> Result<([u8; 40], [u8; 2264]), Failure> {
        if self.locked {
            return Err(Failure::Locked);
        }
        let Some((_, s)) = self.state() else {
            self.locked = true;
            return Err(Failure::Media);
        };
        let mut msg = [0; 40];
        msg[..8].copy_from_slice(b"V5TEST01");
        let index = match (self.journal.mode, d) {
            (Mode::Fixed, Duty::Vote(a, b)) => {
                msg[8] = 1;
                msg[9..17].copy_from_slice(&a.to_be_bytes());
                msg[17..25].copy_from_slice(&b.to_be_bytes());
                ATT.checked_add(b).ok_or(Failure::Policy(Reject::Invalid))?
            }
            (Mode::Orbit, Duty::Exit) => {
                msg[8] = 2;
                s.next
            }
            _ => return Err(Failure::Policy(Reject::Invalid)),
        };
        let i = u32::try_from(index).map_err(|_| Failure::Policy(Reject::Uncovered))?;
        self.locked = true;
        match self.journal.reserve(d, i, &[(65536, 65538)]) {
            Err(Reject::Invalid) => return Err(Failure::Media),
            Err(e) => {
                self.locked = false;
                return Err(Failure::Policy(e));
            }
            Ok(_) => {}
        }
        let sig = self.key.try_sign(&msg, i).ok_or(Failure::Signature)?;
        if sig[..4] != i.to_be_bytes() || !self.key.verify(&msg, &sig) {
            return Err(Failure::Signature);
        }
        self.locked = false;
        Ok((msg, sig))
    }
}
