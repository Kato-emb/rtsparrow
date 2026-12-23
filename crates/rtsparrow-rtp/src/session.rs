//! A participant in an RTP session (RFC 3550 §6.3).

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the participant that uses these is not in yet")
)]
mod conflicting_addresses;
mod instant;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the participant that uses these is not in yet")
)]
mod interval;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the participant that uses these is not in yet")
)]
mod linear_map;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the participant that uses these is not in yet")
)]
mod member;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the participant that uses these is not in yet")
)]
mod member_table;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the participant that uses these is not in yet")
)]
mod reception;

pub use instant::Instant;
