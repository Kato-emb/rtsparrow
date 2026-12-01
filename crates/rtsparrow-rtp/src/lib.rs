//! Sans-IO RTP and RTCP: packets and the RTP session (RFC 3550).
#![no_std]

extern crate alloc;

pub mod packet;
pub mod rtcp;
pub mod session;
