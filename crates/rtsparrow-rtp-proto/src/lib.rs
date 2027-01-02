//! RTP and RTCP (RFC 3550).

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

mod codec;
mod error;
pub mod ntp;
pub mod rtcp;
pub mod rtp;
pub mod session;
mod ssrc;

pub use error::{Error, ErrorKind};
pub use ssrc::SsrcIdentifier;
