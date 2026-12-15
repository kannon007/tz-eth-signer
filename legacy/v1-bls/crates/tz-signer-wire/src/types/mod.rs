pub mod consensus;
pub mod gloas;
pub mod payload;

pub use consensus::*;
pub use gloas::*;
pub use payload::*;

use crate::codec::{Decoder, Encoder, WireDecode, WireEncode, WireError};

pub type Bytes20 = [u8; 20];
pub type Bytes32 = [u8; 32];
pub type Bytes48 = [u8; 48];
pub type Bytes64 = [u8; 64];
pub type Bytes96 = [u8; 96];
pub type Bytes256 = [u8; 256];
pub type Version = [u8; 4];
pub type Root = [u8; 32];
pub type Domain = [u8; 32];
pub type DomainType = [u8; 4];

// Mainnet / consensus-spec structural bounds.
pub const MAX_PROPOSER_SLASHINGS: usize = 16;
pub const MAX_ATTESTER_SLASHINGS_PHASE0: usize = 2;
pub const MAX_ATTESTATIONS_PHASE0: usize = 128;
pub const MAX_DEPOSITS_PHASE0: usize = 16;
pub const MAX_VOLUNTARY_EXITS: usize = 16;
pub const DEPOSIT_PROOF_LEN: usize = 33;
pub const MAX_VALIDATORS_PER_COMMITTEE: usize = 2048;
pub const MAX_COMMITTEES_PER_SLOT_MAINNET: usize = 64;
pub const MAX_COMMITTEES_PER_SLOT_MINIMAL: usize = 4;
/// Phase0 `Bitlist[2048]` SSZ bytes max: 2048/8 + 1 sentinel bit = 257 bytes.
pub const MAX_AGG_BITS_BYTES_PHASE0: usize = 257;
/// Electra+ `Bitlist[2048 * 64]` SSZ bytes max: 131072/8 + 1 sentinel bit = 16385 bytes.
pub const MAX_AGG_BITS_BYTES_ELECTRA: usize = 16385;
pub const MAX_COMMITTEE_BITS_BYTES: usize = 8;
pub const MAX_SYNC_COMMITTEE_BITS_BYTES: usize = 64;
pub const MAX_SYNC_SUBCOMMITTEE_BITS_BYTES: usize = 16;
pub const MAX_EXTRA_DATA_BYTES: usize = 32;
pub const MAX_BLOB_COMMITMENTS_PER_BLOCK: usize = 4096;
pub const MAX_WITHDRAWALS_PER_PAYLOAD: usize = 16;
pub const MAX_TRANSACTIONS_PER_PAYLOAD: usize = 1_048_576;
/// Wire-level per-payload transaction count ceiling for OP-TEE S-EL0 heap safety.
pub const MAX_WIRE_TRANSACTIONS_PER_PAYLOAD: usize = 32_768;
pub const MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD: usize = 16;
pub const MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD: usize = 2;
pub const MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
pub const MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD: usize = 16;
pub const MAX_BUILDER_AUTH_DATA_SIZE: usize = 4096;

/// Consensus network preset controlling `SLOTS_PER_EPOCH`, `MAX_COMMITTEES_PER_SLOT`, etc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum NetworkPreset {
    Mainnet = 0,
    Minimal = 1,
}

impl NetworkPreset {
    pub const fn slots_per_epoch(self) -> u64 {
        match self {
            NetworkPreset::Mainnet => 32,
            NetworkPreset::Minimal => 8,
        }
    }

    pub const fn max_committees_per_slot(self) -> usize {
        match self {
            NetworkPreset::Mainnet => MAX_COMMITTEES_PER_SLOT_MAINNET,
            NetworkPreset::Minimal => MAX_COMMITTEES_PER_SLOT_MINIMAL,
        }
    }

    pub const fn electra_aggregation_bits_limit(self) -> usize {
        MAX_VALIDATORS_PER_COMMITTEE * self.max_committees_per_slot()
    }

    pub const fn sync_committee_size(self) -> usize {
        match self {
            NetworkPreset::Mainnet => 512,
            NetworkPreset::Minimal => 32,
        }
    }

    pub const fn sync_committee_subcommittee_size(self) -> usize {
        match self {
            NetworkPreset::Mainnet => 128,
            NetworkPreset::Minimal => 8,
        }
    }
}

impl WireEncode for NetworkPreset {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(*self as u8);
    }
}

impl WireDecode for NetworkPreset {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            0 => Ok(NetworkPreset::Mainnet),
            1 => Ok(NetworkPreset::Minimal),
            t => Err(WireError::InvalidTag(t)),
        }
    }
}

/// Consensus fork version identifier matching `ethereum/remote-signing-api` v1.4.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ForkName {
    Phase0 = 0,
    Altair = 1,
    Bellatrix = 2,
    Capella = 3,
    Deneb = 4,
    Electra = 5,
    Fulu = 6,
    Gloas = 7,
}

impl WireEncode for ForkName {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(*self as u8);
    }
}

impl WireDecode for ForkName {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        match dec.read_u8()? {
            0 => Ok(ForkName::Phase0),
            1 => Ok(ForkName::Altair),
            2 => Ok(ForkName::Bellatrix),
            3 => Ok(ForkName::Capella),
            4 => Ok(ForkName::Deneb),
            5 => Ok(ForkName::Electra),
            6 => Ok(ForkName::Fulu),
            7 => Ok(ForkName::Gloas),
            t => Err(WireError::InvalidTag(t)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fork {
    pub previous_version: Version,
    pub current_version: Version,
    pub epoch: u64,
}

impl WireEncode for Fork {
    fn encode(&self, enc: &mut Encoder) {
        enc.write_fixed(&self.previous_version);
        enc.write_fixed(&self.current_version);
        enc.write_u64(self.epoch);
    }
}

impl WireDecode for Fork {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            previous_version: dec.read_fixed::<4>()?,
            current_version: dec.read_fixed::<4>()?,
            epoch: dec.read_u64()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkInfo {
    pub fork: Fork,
    pub genesis_validators_root: Root,
}

impl WireEncode for ForkInfo {
    fn encode(&self, enc: &mut Encoder) {
        self.fork.encode(enc);
        enc.write_fixed(&self.genesis_validators_root);
    }
}

impl WireDecode for ForkInfo {
    fn decode(dec: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            fork: Fork::decode(dec)?,
            genesis_validators_root: dec.read_fixed::<32>()?,
        })
    }
}
