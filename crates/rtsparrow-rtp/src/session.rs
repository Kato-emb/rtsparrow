//! A participant in an RTP session (RFC 3550 §6.3).

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the participant that uses these is not in yet")
)]
mod conflicting_addresses;
mod instant;
mod interval;
mod linear_map;
mod member;
mod member_table;
mod participant;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the participant that uses these is not in yet")
)]
mod reception;

pub use instant::Instant;
pub use participant::Participant;
