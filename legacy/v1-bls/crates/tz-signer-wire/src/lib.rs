#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod codec;
pub mod commands;
pub mod types;

pub use codec::{
    Decoder, Encoder, WireDecode, WireEncode, WireError, MAX_DECODE_ALLOC_BYTES,
    MAX_WIRE_MESSAGE_SIZE, WIRE_MAGIC, WIRE_VERSION,
};
pub use commands::*;
pub use types::*;

#[cfg(test)]
mod tests;
