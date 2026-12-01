//! Sans-IO RTP and RTCP: packets and the RTP session (RFC 3550).
#![no_std]

pub mod packet;
pub mod rtcp;

use core::fmt;

/// The items a function yields, formatted as a list by `Debug`.
struct List<F>(F);

impl<F, I> fmt::Debug for List<F>
where
    F: Fn() -> I,
    I: IntoIterator<Item: fmt::Debug>,
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries((self.0)()).finish()
    }
}
