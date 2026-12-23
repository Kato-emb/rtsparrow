//! A participant in an RTP session (RFC 3550 §6.3).

mod instant;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the member table that keeps these is not in yet")
)]
mod member;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "the member table that keeps these is not in yet")
)]
mod reception;

pub use instant::Instant;
