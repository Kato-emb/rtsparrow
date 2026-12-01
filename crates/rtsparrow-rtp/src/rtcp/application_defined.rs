//! Application-defined packets: the experimental packets of an application.

use core::fmt;

use super::header::{self, Header, MAX_COUNT, WORD_LEN};
use super::{EncodeError, Error, PacketType, Text};
use crate::packet::Ssrc;

/// The octets of the SSRC or CSRC and the name.
const HEAD_LEN: usize = 8;

/// A packet whose meaning an application defines, under a name it picks.
///
/// APP: application-defined RTCP packet, RFC 3550 §6.7
///
/// A packet read with [`Packet::decode`](super::Packet::decode) may not
/// encode: padding whose length is not a multiple of four is accepted on
/// reading, and leaves application-dependent data whose length is not a
/// multiple of four, which [`ApplicationDefined::encode`] refuses.
#[doc(alias("APP", "application-defined"))]
#[expect(
    clippy::exhaustive_structs,
    reason = "RFC 3550 fixes the fields of an application-defined packet, and callers build one with a struct literal"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApplicationDefined<'a> {
    /// The 5 bits after the padding bit, which the application may use to
    /// tell apart the packets it defines under one name; only 0 to 31
    /// encodes.
    pub subtype: u8,
    /// The source that sent the packet.
    #[doc(alias = "SSRC/CSRC")]
    pub ssrc: Ssrc,
    /// The name the application picked, four ASCII characters, case
    /// significant; it is not checked.
    pub name: [u8; 4],
    /// The unpadded data, whose meaning the application defines; it may be
    /// empty. Only a multiple of four octets encodes.
    pub application_dependent_data: &'a [u8],
}

impl<'a> ApplicationDefined<'a> {
    /// Reads the contents of an application-defined packet: the octets after
    /// its RTCP header, without padding.
    pub(super) fn decode(subtype: u8, contents: &'a [u8]) -> Result<Self, Error> {
        let (&head, application_dependent_data) =
            contents
                .split_first_chunk::<HEAD_LEN>()
                .ok_or(Error::ApplicationDefinedTruncated {
                    available: contents.len(),
                })?;
        let [
            ssrc_0,
            ssrc_1,
            ssrc_2,
            ssrc_3,
            name_0,
            name_1,
            name_2,
            name_3,
        ] = head;
        Ok(Self {
            subtype,
            ssrc: Ssrc::from(u32::from_be_bytes([ssrc_0, ssrc_1, ssrc_2, ssrc_3])),
            name: [name_0, name_1, name_2, name_3],
            application_dependent_data,
        })
    }

    /// The octets the packet takes when it is encoded, its RTCP header
    /// included.
    ///
    /// It is the length the encoding would have even when
    /// [`ApplicationDefined::encode`] refuses the packet.
    pub fn encoded_len(&self) -> usize {
        header::LEN
            .saturating_add(HEAD_LEN)
            .saturating_add(self.application_dependent_data.len())
    }

    /// Writes the packet, its RTCP header first, to the start of `dst`, and
    /// returns the octets written.
    ///
    /// The RTCP header has version 2, the padding bit clear, and the subtype.
    ///
    /// # Errors
    ///
    /// - [`EncodeError::SubtypeOutOfRange`]: the subtype exceeds 31.
    /// - [`EncodeError::ApplicationDependentDataMisaligned`]: the data are
    ///   not a multiple of four octets.
    /// - [`EncodeError::PacketTooLong`]: the packet is too long for the
    ///   length field.
    /// - [`EncodeError::BufferTooSmall`]: `dst` is shorter than
    ///   [`ApplicationDefined::encoded_len`].
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, EncodeError> {
        if self.subtype > MAX_COUNT {
            return Err(EncodeError::SubtypeOutOfRange {
                subtype: self.subtype,
            });
        }
        if self.application_dependent_data.len() % WORD_LEN != 0 {
            return Err(EncodeError::ApplicationDependentDataMisaligned {
                length: self.application_dependent_data.len(),
            });
        }
        let contents = self
            .ssrc
            .get()
            .to_be_bytes()
            .into_iter()
            .chain(self.name)
            .chain(self.application_dependent_data.iter().copied());
        let header = Header {
            packet_type: PacketType::APPLICATION_DEFINED,
            count: self.subtype,
        };
        header::encode(dst, header, self.encoded_len(), contents)
    }
}

impl fmt::Debug for ApplicationDefined<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ApplicationDefined")
            .field("subtype", &self.subtype)
            .field("ssrc", &self.ssrc)
            .field("name", &Text::from(self.name.as_slice()))
            .field(
                "application_dependent_data_len",
                &self.application_dependent_data.len(),
            )
            .finish()
    }
}
