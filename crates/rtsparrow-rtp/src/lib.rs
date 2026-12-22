//! RTP and RTCP (RFC 3550).

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

mod codec;
pub mod rtp;
mod ssrc;

pub use ssrc::SsrcIdentifier;
