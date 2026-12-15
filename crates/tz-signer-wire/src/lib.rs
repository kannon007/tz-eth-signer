#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod codec;
pub mod commands;
pub mod pq;
pub mod types;

pub use codec::{decode_frame, encode_frame, WireError, MAX_WIRE_MESSAGE_SIZE, WIRE_MAGIC, WIRE_VERSION};
pub use commands::*;
pub use pq::*;
pub use types::*;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn frame_roundtrip_and_bounds() {
        let req = InitRequest {
            genesis_validators_root: [0x11; 32],
            genesis_fork_version: [0x01, 0x02, 0x03, 0x04],
            chain_id: 1,
            network_class: NetworkClass::Mainnet,
            admin_policy: AdminPolicy {
                threshold: 1,
                signers: vec![AdminKey {
                    ed25519_pk: [0x22; 32],
                    xmss_pk: Some([0x33; 32]),
                }],
            },
            policy: PolicyConfig {
                preset: NetworkPreset::Mainnet,
                capella_fork_version: Some([0x03, 0, 0, 0]),
                allow_any_fee_recipient: false,
                fee_recipient_allowlist: vec![[0xaa; 20]],
                max_gas_limit: 36_000_000,
                allow_voluntary_exit: false,
                allow_deposit: false,
                pq_mode: PqConsensusMode::PqGasper8530,
            },
            epoch_lease: EpochLease { min_epoch: 0, max_epoch: 10_000 },
            region_bounds: LeafRegionBounds::default_regions(),
            pq_psk: Some([0x44; 32]),
        };
        let encoded = encode_frame(&req).unwrap();
        assert_eq!(&encoded[..4], &WIRE_MAGIC);
        assert_eq!(encoded[4], WIRE_VERSION);
        let decoded: InitRequest = decode_frame(&encoded).unwrap();
        assert_eq!(decoded, req);

        let mut trailing = encoded.clone();
        trailing.push(0x00);
        assert_eq!(decode_frame::<InitRequest>(&trailing), Err(WireError::TrailingBytes));

        let mut bad_magic = encoded.clone();
        bad_magic[0] = b'X';
        assert_eq!(decode_frame::<InitRequest>(&bad_magic), Err(WireError::BadMagic));

        let mut bad_ver = encoded;
        bad_ver[4] = 3;
        assert_eq!(decode_frame::<InitRequest>(&bad_ver), Err(WireError::UnsupportedVersion(3)));

        let oversized = vec![0u8; MAX_WIRE_MESSAGE_SIZE + 1];
        assert_eq!(decode_frame::<InitRequest>(&oversized), Err(WireError::TooLarge));
    }

    #[test]
    fn xmss_layer_sig_bytes_and_witness_roundtrip() {
        let layer = XmssLayerSig {
            randomizer: [0x5a; 16],
            chain_values: [[0x7c; 16]; XMSS_V],
            path: [[0x9e; 16]; XMSS_LAYER_HEIGHT],
        };
        let raw = layer.to_bytes();
        assert_eq!(raw.len(), XMSS_LAYER_SIG_LEN);
        assert_eq!(XmssLayerSig::from_bytes(&raw), layer);

        let witness = XmssWitness {
            bottom_root: [0x34; 16],
            top_signature: layer,
            bottom_path: [[0x12; 16]; XMSS_LAYER_HEIGHT],
        };
        let frame = encode_frame(&witness).unwrap();
        assert!(frame.len() < 1600);
        assert_eq!(decode_frame::<XmssWitness>(&frame).unwrap(), witness);
    }
}

