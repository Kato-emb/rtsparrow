//! Application-defined packets: the experimental packets of an application.

use super::Error;
use crate::packet::Ssrc;

/// The octets of the SSRC or CSRC and the name.
const HEAD_LEN: usize = 8;

/// A packet whose meaning an application defines, under a name it picks.
///
/// APP: application-defined RTCP packet, RFC 3550 §6.7
#[doc(alias("APP", "application-defined"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApplicationDefined<'a> {
    subtype: u8,
    head: &'a [u8; HEAD_LEN],
    application_dependent_data: &'a [u8],
}

impl<'a> ApplicationDefined<'a> {
    /// Reads the contents of an application-defined packet: the octets after
    /// its header, without padding.
    pub(super) fn parse(subtype: u8, contents: &'a [u8]) -> Result<Self, Error> {
        let (head, application_dependent_data) =
            contents
                .split_first_chunk::<HEAD_LEN>()
                .ok_or(Error::ApplicationDefinedTruncated {
                    available: contents.len(),
                })?;
        Ok(Self {
            subtype,
            head,
            application_dependent_data,
        })
    }

    /// The 5 bits after the padding bit, which the application may use to
    /// tell apart the packets it defines under one name.
    pub fn subtype(&self) -> u8 {
        self.subtype
    }

    /// The source that sent the packet.
    #[doc(alias = "SSRC/CSRC")]
    pub fn ssrc(&self) -> Ssrc {
        let [first, second, third, fourth, ..] = *self.head;
        Ssrc::from(u32::from_be_bytes([first, second, third, fourth]))
    }

    /// The name the application picked, four ASCII characters, case
    /// significant; it is not checked.
    pub fn name(&self) -> [u8; 4] {
        let [.., first, second, third, fourth] = *self.head;
        [first, second, third, fourth]
    }

    /// The unpadded data, whose meaning the application defines. It may be
    /// empty, and its length can be any number of octets.
    pub fn application_dependent_data(&self) -> &'a [u8] {
        self.application_dependent_data
    }
}
