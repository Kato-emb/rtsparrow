//! The application-defined packet (RFC 3550 §6.7).

use super::packet::{Header, Packet, PacketType};
use crate::codec::{Encode, Reader, Writer};
use crate::{Error, SsrcIdentifier};

/// The octets of a packet before its application-dependent data: the header, the
/// SSRC/CSRC identifier and the name.
const APPLICATION_DEFINED_LEN: usize = 12;

/// The application-defined packet (RFC 3550 §6.7).
#[doc(alias = "APP")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplicationDefined<'a> {
    /// The subtype, which this crate does not interpret.
    ///
    /// The value is at most 31. This is checked when encoding, and not when
    /// converting from a [`Packet`].
    pub subtype: u8,
    /// The SSRC/CSRC identifier.
    pub ssrc: SsrcIdentifier,
    /// The name, "interpreted as a sequence of four ASCII characters, with
    /// uppercase and lowercase characters treated as distinct" (RFC 3550 §6.7).
    ///
    /// Whether the octets are ASCII is not checked: a name that is not ASCII is
    /// an unrecognized name, and packets with unrecognized names "SHOULD be
    /// ignored", not rejected.
    pub name: [u8; 4],
    /// The application-dependent data, which this crate does not interpret. It
    /// may be empty.
    ///
    /// It is a whole number of 32-bit words. This is checked when encoding, and
    /// not when converting from a [`Packet`].
    pub data: &'a [u8],
}

impl ApplicationDefined<'_> {
    /// The number of octets the packet takes when encoded.
    pub fn encoded_len(&self) -> usize {
        <Self as Encode>::encoded_len(self)
    }

    /// Writes the packet to the start of `buf` and returns the length written.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::BufferTooSmall`] if `buf` is shorter than
    ///   [`encoded_len`](Self::encoded_len).
    /// - [`Error::CountTooLarge`] if `subtype` is above 31. The subtype takes the
    ///   five bits that hold the count in other packet types.
    /// - [`Error::IncompleteRtcpWord`] if `data` is not a whole number of 32-bit
    ///   words.
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header.
    pub fn encode_into(&self, buf: &mut [u8]) -> Result<usize, Error> {
        <Self as Encode>::encode_into(self, buf)
    }

    /// Returns the encoded packet.
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::CountTooLarge`] if `subtype` is above 31. The subtype takes the
    ///   five bits that hold the count in other packet types.
    /// - [`Error::IncompleteRtcpWord`] if `data` is not a whole number of 32-bit
    ///   words.
    /// - [`Error::TooManyRtcpWords`] if the packet has more than 65536 32-bit
    ///   words, counting the header.
    #[cfg(feature = "alloc")]
    pub fn to_vec(self) -> Result<alloc::vec::Vec<u8>, Error> {
        <Self as Encode>::to_vec(&self)
    }
}

impl<'a> TryFrom<Packet<'a>> for ApplicationDefined<'a> {
    type Error = Error;

    /// Reads the packet as an application-defined packet.
    ///
    /// The padding is discarded, so the result encodes without it. To send
    /// padding, use [`Packet`].
    ///
    /// # Errors
    ///
    /// In the order of the checks:
    ///
    /// - [`Error::UnexpectedPacketType`] if the packet type is not
    ///   [`PacketType::APPLICATION_DEFINED`].
    /// - [`Error::UnexpectedEnd`] if `body` ends within the SSRC/CSRC identifier
    ///   or the name.
    fn try_from(packet: Packet<'a>) -> Result<Self, Error> {
        if packet.packet_type != PacketType::APPLICATION_DEFINED {
            return Err(Error::UnexpectedPacketType);
        }
        let mut r = Reader::new(packet.body);
        Ok(Self {
            subtype: packet.count,
            ssrc: SsrcIdentifier::new(r.read_u32()?),
            name: *r.read_array()?,
            data: r.as_slice(),
        })
    }
}

impl Encode for ApplicationDefined<'_> {
    type Error = Error;

    fn encoded_len(&self) -> usize {
        APPLICATION_DEFINED_LEN.saturating_add(self.data.len())
    }

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), Error> {
        Header {
            padding: false,
            count: self.subtype,
            packet_type: PacketType::APPLICATION_DEFINED,
            packet_len: self.encoded_len(),
        }
        .encode(w)?;
        w.write_u32(self.ssrc.get())?;
        w.write_slice(&self.name)?;
        w.write_slice(self.data)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;

    use super::*;
    use crate::codec::Decode;

    /// Application-defined packets and their octets.
    const PACKETS: [(ApplicationDefined<'static>, &[u8]); 4] = [
        (
            app(0, *b"PING", &[]),
            &[
                0x80, 204, 0, 2, 0x12, 0x34, 0x56, 0x78, b'P', b'I', b'N', b'G',
            ],
        ),
        (
            app(31, *b"PiNg", &[1, 2, 3, 4]),
            &[
                0x9f, 204, 0, 3, 0x12, 0x34, 0x56, 0x78, b'P', b'i', b'N', b'g', 1, 2, 3, 4,
            ],
        ),
        (
            app(5, *b"ping", &[1, 2, 3, 4, 5, 6, 7, 8]),
            &[
                0x85, 204, 0, 4, 0x12, 0x34, 0x56, 0x78, b'p', b'i', b'n', b'g', 1, 2, 3, 4, 5, 6,
                7, 8,
            ],
        ),
        (
            app(1, [0x80, 0xff, 0, b'a'], &[]),
            &[0x81, 204, 0, 2, 0x12, 0x34, 0x56, 0x78, 0x80, 0xff, 0, b'a'],
        ),
    ];

    const fn app(subtype: u8, name: [u8; 4], data: &[u8]) -> ApplicationDefined<'_> {
        ApplicationDefined {
            subtype,
            ssrc: SsrcIdentifier::new(0x1234_5678),
            name,
            data,
        }
    }

    const fn app_packet(count: u8, body: &[u8]) -> Packet<'_> {
        Packet {
            packet_type: PacketType::APPLICATION_DEFINED,
            count,
            body,
            padding: 0,
        }
    }

    #[test]
    fn application_defined_reads_its_fields() {
        for (app, octets) in PACKETS {
            assert_eq!(
                ApplicationDefined::try_from(Packet::from_bytes(octets).unwrap()),
                Ok(app),
                "{octets:?}"
            );
        }
    }

    #[test]
    fn application_defined_drops_the_padding() {
        let [(_, octets), ..] = PACKETS;
        let padded = Packet {
            padding: 4,
            ..Packet::from_bytes(octets).unwrap()
        };
        let app = ApplicationDefined::try_from(padded).unwrap();
        let mut buf = [0; 12];
        assert_eq!(app.encode_into(&mut buf), Ok(12));
        assert_eq!(buf, octets);
    }

    #[test]
    fn application_defined_rejects_another_packet_type_first() {
        for packet_type in [PacketType::RECEIVER_REPORT, PacketType::GOODBYE] {
            for body in [&[0; 8][..], &[]] {
                let packet = Packet {
                    packet_type,
                    ..app_packet(0, body)
                };
                assert_eq!(
                    ApplicationDefined::try_from(packet),
                    Err(Error::UnexpectedPacketType)
                );
            }
        }
    }

    #[test]
    fn application_defined_rejects_a_body_that_ends_before_the_data() {
        for len in 0..8 {
            assert_eq!(
                ApplicationDefined::try_from(app_packet(0, [0; 8].get(..len).unwrap())),
                Err(Error::UnexpectedEnd),
                "{len} octets"
            );
        }
    }

    #[test]
    fn application_defined_does_not_check_the_subtype_and_the_data_when_converting() {
        let body = [0x12, 0x34, 0x56, 0x78, b'p', b'i', b'n', b'g', 1];
        assert_eq!(
            ApplicationDefined::try_from(app_packet(32, &body)),
            Ok(app(32, *b"ping", &[1]))
        );
    }

    #[test]
    fn application_defined_writes_the_packet_and_leaves_the_rest_of_the_buffer() {
        for (app, octets) in PACKETS {
            let mut buf = [0x5a; 24];
            assert_eq!(app.encoded_len(), octets.len());
            assert_eq!(app.encode_into(&mut buf), Ok(octets.len()));
            let (written, rest) = buf.split_at(octets.len());
            assert_eq!(written, octets);
            assert!(rest.iter().all(|&octet| octet == 0x5a));
        }
    }

    #[test]
    fn application_defined_rejects_a_short_buffer_first() {
        for (app, octets) in PACKETS {
            let mut buf = [0; 24];
            let short = buf.get_mut(..octets.len() - 1).unwrap();
            assert_eq!(app.encode_into(short), Err(Error::BufferTooSmall));
        }
        assert_eq!(
            app(32, *b"ping", &[1]).encode_into(&mut [0; 12]),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn application_defined_rejects_a_subtype_above_31_before_an_incomplete_word() {
        for data in [&[][..], &[1]] {
            assert_eq!(
                app(32, *b"ping", data).encode_into(&mut [0; 16]),
                Err(Error::CountTooLarge)
            );
        }
    }

    #[test]
    fn application_defined_rejects_data_with_an_incomplete_word() {
        for data in [&[1][..], &[1, 2], &[1, 2, 3]] {
            assert_eq!(
                app(31, *b"ping", data).encode_into(&mut [0; 16]),
                Err(Error::IncompleteRtcpWord)
            );
        }
    }

    #[test]
    fn application_defined_encodes_up_to_65536_words() {
        let octets = vec![0; 262_136];
        let mut buf = vec![0x5a; 262_148];
        let (longest, _) = octets.split_at(262_132);
        assert_eq!(app(0, *b"ping", longest).encode_into(&mut buf), Ok(262_144));
        assert_eq!(buf.get(..4), Some(&[0x80, 204, 0xff, 0xff][..]));
        assert_eq!(
            app(0, *b"ping", &octets).encode_into(&mut buf),
            Err(Error::TooManyRtcpWords)
        );
    }

    #[cfg(feature = "alloc")]
    #[test]
    fn application_defined_to_vec_holds_the_encoding() {
        for (app, octets) in PACKETS {
            assert_eq!(app.to_vec().unwrap(), octets);
        }
        assert_eq!(app(32, *b"ping", &[]).to_vec(), Err(Error::CountTooLarge));
    }
}
