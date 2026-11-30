//! RTP data packets: reading the header fields and the payload of one packet.

use core::fmt;

/// The octets of the fixed header, before the CSRC list.
const FIXED_HEADER_LEN: usize = 12;
/// The octets of one CSRC identifier.
const CSRC_LEN: usize = 4;
/// The octets of the header extension before its data.
const EXTENSION_HEADER_LEN: usize = 4;
/// The octets in one unit of the header extension's length field.
const EXTENSION_WORD_LEN: usize = 4;
/// The only version this crate reads.
const VERSION: u8 = 2;

/// One RTP packet, checked to be well-formed, that borrows the bytes it was
/// read from.
///
/// RTP packet, RFC 3550 §5.1
#[doc(alias = "RTP packet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Packet<'a> {
    bytes: &'a [u8],
    fixed_header: &'a [u8; FIXED_HEADER_LEN],
    csrc_list: &'a [u8],
    payload: &'a [u8],
}

impl<'a> Packet<'a> {
    /// Reads one datagram as an RTP packet.
    ///
    /// Any payload type is accepted, and so is an empty payload. A header
    /// extension is checked for its length and otherwise skipped.
    ///
    /// # Errors
    ///
    /// Returns the first of these that `bytes` breaks:
    ///
    /// - [`Error::FixedHeaderTruncated`]: it is shorter than the 12-octet
    ///   fixed header.
    /// - [`Error::UnsupportedVersion`]: the version is not 2.
    /// - [`Error::CsrcListOverrun`]: the CSRC list runs past the end.
    /// - [`Error::HeaderExtensionOverrun`]: the extension bit is set, and the
    ///   header extension runs past the end.
    /// - [`Error::PaddingLength`]: the padding bit is set, and the last octet,
    ///   the padding length, is zero or exceeds the octets after the header.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let (fixed_header, rest) =
            bytes
                .split_first_chunk::<FIXED_HEADER_LEN>()
                .ok_or(Error::FixedHeaderTruncated {
                    length: bytes.len(),
                })?;
        let [first_octet, ..] = *fixed_header;
        let version = first_octet >> 6;
        if version != VERSION {
            return Err(Error::UnsupportedVersion { version });
        }
        let has_padding = first_octet & 0x20 != 0;
        let has_extension = first_octet & 0x10 != 0;
        let csrc_count = first_octet & 0x0f;

        let (csrc_list, rest) = usize::from(csrc_count)
            .checked_mul(CSRC_LEN)
            .and_then(|len| rest.split_at_checked(len))
            .ok_or(Error::CsrcListOverrun {
                csrc_count,
                remaining: rest.len(),
            })?;

        let rest = if has_extension {
            let overrun = |length| Error::HeaderExtensionOverrun {
                length,
                remaining: rest.len(),
            };
            let (&[_, _, length_high, length_low], data) = rest
                .split_first_chunk::<EXTENSION_HEADER_LEN>()
                .ok_or(overrun(None))?;
            let length = u16::from_be_bytes([length_high, length_low]);
            usize::from(length)
                .checked_mul(EXTENSION_WORD_LEN)
                .and_then(|len| data.get(len..))
                .ok_or(overrun(Some(length)))?
        } else {
            rest
        };

        let payload = if has_padding {
            // The last octet may belong to the header when nothing follows it.
            // With no octets after the header, zero is refused explicitly, and
            // any positive padding length exceeds them.
            let padding_length = bytes.last().copied().unwrap_or_default();
            let invalid = Error::PaddingLength {
                padding_length,
                available: rest.len(),
            };
            if padding_length == 0 {
                return Err(invalid);
            }
            rest.len()
                .checked_sub(usize::from(padding_length))
                .and_then(|len| rest.get(..len))
                .ok_or(invalid)?
        } else {
            rest
        };

        Ok(Self {
            bytes,
            fixed_header,
            csrc_list,
            payload,
        })
    }

    /// Whether the marker bit is set; its meaning is defined by the profile
    /// and the payload format.
    #[doc(alias = "M")]
    pub fn marker(&self) -> bool {
        let [_, second_octet, ..] = *self.fixed_header;
        second_octet & 0x80 != 0
    }

    /// The format of the payload.
    #[doc(alias = "PT")]
    pub fn payload_type(&self) -> PayloadType {
        let [_, second_octet, ..] = *self.fixed_header;
        PayloadType(second_octet & 0x7f)
    }

    /// The sequence number, which increments by one for each packet sent.
    pub fn sequence_number(&self) -> u16 {
        let [_, _, high, low, ..] = *self.fixed_header;
        u16::from_be_bytes([high, low])
    }

    /// The sampling instant of the first octet of the payload.
    pub fn timestamp(&self) -> Timestamp {
        let [_, _, _, _, first, second, third, fourth, ..] = *self.fixed_header;
        Timestamp(u32::from_be_bytes([first, second, third, fourth]))
    }

    /// The source of the packet.
    #[doc(alias = "synchronization source")]
    pub fn ssrc(&self) -> Ssrc {
        let [.., first, second, third, fourth] = *self.fixed_header;
        Ssrc(u32::from_be_bytes([first, second, third, fourth]))
    }

    /// The sources that contributed to the payload, from 0 to 15, in the
    /// order the packet lists them.
    #[doc(alias("CSRC", "contributing source", "CC", "CSRC count"))]
    pub fn csrc_list(&self) -> impl ExactSizeIterator<Item = Ssrc> + 'a {
        // `chunks_exact(CSRC_LEN)` yields chunks of exactly `CSRC_LEN` octets
        // only, so the conversion never falls back to the default.
        self.csrc_list.chunks_exact(CSRC_LEN).map(|identifier| {
            Ssrc(u32::from_be_bytes(
                identifier.try_into().unwrap_or_default(),
            ))
        })
    }

    /// The payload, without the header, the header extension, and the
    /// padding. It may be empty.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// The bytes the packet was read from, whole.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// The format of an RTP payload, which a profile or a session description maps
/// to an encoding.
///
/// payload type, RFC 3550 §5.1
#[doc(alias = "PT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PayloadType(u8);

impl PayloadType {
    /// The payload type, from 0 to 127.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl TryFrom<u8> for PayloadType {
    type Error = PayloadTypeOutOfRange;

    /// Takes a value of the 7-bit field.
    ///
    /// # Errors
    ///
    /// Returns [`PayloadTypeOutOfRange`] for a value above 127.
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value <= 0x7f {
            Ok(Self(value))
        } else {
            Err(PayloadTypeOutOfRange(value))
        }
    }
}

/// A value above 127, which the 7-bit payload type cannot hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PayloadTypeOutOfRange(u8);

impl PayloadTypeOutOfRange {
    /// The value that was given.
    pub fn value(self) -> u8 {
        self.0
    }
}

impl fmt::Display for PayloadTypeOutOfRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "payload type {} is out of the range 0 to 127",
            self.0
        )
    }
}

impl core::error::Error for PayloadTypeOutOfRange {}

/// The sampling instant of a payload, in the clock of its payload format.
///
/// timestamp, RFC 3550 §5.1
///
/// It is neither a wall-clock nor a monotonic time: its clock rate is the
/// payload format's, and its initial value should be random.
#[doc(alias = "RTP timestamp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Timestamp(u32);

impl Timestamp {
    /// The timestamp as it is on the wire.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for Timestamp {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

/// The identifier of a source of RTP packets within a session; a CSRC
/// identifier is the SSRC identifier of a contributing source.
///
/// SSRC identifier, RFC 3550 §5.1
#[doc(alias("SSRC", "synchronization source", "CSRC"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ssrc(u32);

impl Ssrc {
    /// The identifier as it is on the wire.
    pub fn get(self) -> u32 {
        self.0
    }
}

impl From<u32> for Ssrc {
    fn from(value: u32) -> Self {
        Self(value)
    }
}

/// Why bytes are not a well-formed RTP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The bytes end within the 12-octet fixed header.
    #[non_exhaustive]
    FixedHeaderTruncated {
        /// The number of octets.
        length: usize,
    },
    /// The version is not 2.
    #[non_exhaustive]
    UnsupportedVersion {
        /// The version found.
        version: u8,
    },
    /// The CSRC list runs past the end of the bytes.
    #[non_exhaustive]
    CsrcListOverrun {
        /// The CSRC count found.
        csrc_count: u8,
        /// The octets after the fixed header.
        remaining: usize,
    },
    /// The extension bit is set, and the header extension runs past the end
    /// of the bytes.
    #[non_exhaustive]
    HeaderExtensionOverrun {
        /// The length of the header extension, in 32-bit words, or `None`
        /// when the bytes end within the four octets that hold it.
        length: Option<u16>,
        /// The octets after the CSRC list.
        remaining: usize,
    },
    /// The padding bit is set, and the padding length is zero or exceeds the
    /// octets after the header.
    #[non_exhaustive]
    PaddingLength {
        /// The padding length found, in the last octet.
        padding_length: u8,
        /// The octets after the CSRC list and the header extension.
        available: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::FixedHeaderTruncated { length } => write!(
                formatter,
                "packet length {length} is shorter than the 12-octet fixed header"
            ),
            Self::UnsupportedVersion { version } => {
                write!(formatter, "version {version} is not 2")
            }
            Self::CsrcListOverrun {
                csrc_count,
                remaining,
            } => write!(
                formatter,
                "the CSRC list of CSRC count {csrc_count} runs past the {remaining} octets after the fixed header"
            ),
            Self::HeaderExtensionOverrun {
                length: None,
                remaining,
            } => write!(
                formatter,
                "the header extension runs past the {remaining} octets after the CSRC list, which do not hold its length"
            ),
            Self::HeaderExtensionOverrun {
                length: Some(length),
                remaining,
            } => write!(
                formatter,
                "the header extension of length {length} runs past the {remaining} octets after the CSRC list"
            ),
            Self::PaddingLength {
                padding_length,
                available,
            } => write!(
                formatter,
                "padding length {padding_length} is zero or exceeds the {available} octets after the header"
            ),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    // Sent by FFmpeg; see tests/fixtures/ffmpeg/README.md.
    const H264: [&[u8]; 9] = [
        include_bytes!("../tests/fixtures/ffmpeg/h264/0000.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0001.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0002.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0003.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0004.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0005.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0006.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0007.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/h264/0008.bin"),
    ];
    const PCMU: [&[u8]; 3] = [
        include_bytes!("../tests/fixtures/ffmpeg/pcmu/0000.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/pcmu/0001.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/pcmu/0002.bin"),
    ];

    // Built for this test and read by FFmpeg's RTP receiver; see
    // tests/fixtures/rtpdec/README.md.
    const RTPDEC_PACKETS: [&[u8]; 6] = [
        include_bytes!("../tests/fixtures/rtpdec/packets/0000.bin"),
        include_bytes!("../tests/fixtures/rtpdec/packets/0001.bin"),
        include_bytes!("../tests/fixtures/rtpdec/packets/0002.bin"),
        include_bytes!("../tests/fixtures/rtpdec/packets/0003.bin"),
        include_bytes!("../tests/fixtures/rtpdec/packets/0004.bin"),
        include_bytes!("../tests/fixtures/rtpdec/packets/0005.bin"),
    ];
    const RTPDEC_PAYLOADS: &[u8] = include_bytes!("../tests/fixtures/rtpdec/payloads.raw");

    /// Everything a packet reads as.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Fields<'a> {
        marker: bool,
        payload_type: PayloadType,
        sequence_number: u16,
        timestamp: Timestamp,
        ssrc: Ssrc,
        csrc_list: Vec<Ssrc>,
        payload: &'a [u8],
    }

    impl<'a> Fields<'a> {
        fn of(packet: &Packet<'a>) -> Self {
            Self {
                marker: packet.marker(),
                payload_type: packet.payload_type(),
                sequence_number: packet.sequence_number(),
                timestamp: packet.timestamp(),
                ssrc: packet.ssrc(),
                csrc_list: packet.csrc_list().collect(),
                payload: packet.payload(),
            }
        }

        /// The fields tcpdump decodes from a packet with no CSRC list, header
        /// extension or padding: its payload is the last `payload_len` octets
        /// of `bytes`.
        fn from_tcpdump(bytes: &'a [u8], line: &TcpdumpLine) -> Self {
            Self {
                marker: line.marker,
                payload_type: PayloadType(line.payload_type),
                sequence_number: line.sequence_number,
                timestamp: Timestamp(line.timestamp),
                ssrc: Ssrc(line.ssrc),
                csrc_list: vec![],
                payload: bytes
                    .len()
                    .checked_sub(line.payload_len)
                    .and_then(|start| bytes.get(start..))
                    .unwrap(),
            }
        }
    }

    /// One line of `tcpdump -T rtp -v`, in the order tcpdump prints it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct TcpdumpLine {
        payload_len: usize,
        payload_type: u8,
        marker: bool,
        sequence_number: u16,
        timestamp: u32,
        ssrc: u32,
    }

    /// The first two octets, then sequence number `0x1234`, timestamp
    /// `0x0102_0304` and SSRC `0x0a0b_0c0d`, then `rest`.
    fn packet_with(first_octet: u8, second_octet: u8, rest: &[u8]) -> Vec<u8> {
        let mut bytes = vec![
            first_octet,
            second_octet,
            0x12,
            0x34,
            1,
            2,
            3,
            4,
            10,
            11,
            12,
            13,
        ];
        bytes.extend_from_slice(rest);
        bytes
    }

    /// A version 2 packet with marker clear and payload type 96, as
    /// [`packet_with`] builds it. `flags` is or-ed into the first octet:
    /// padding, extension, CSRC count.
    fn packet(flags: u8, rest: &[u8]) -> Vec<u8> {
        packet_with(0x80 | flags, 96, rest)
    }

    fn fields_of_built_packet<'a>(csrc_list: Vec<Ssrc>, payload: &'a [u8]) -> Fields<'a> {
        Fields {
            marker: false,
            payload_type: PayloadType(96),
            sequence_number: 0x1234,
            timestamp: Timestamp(0x0102_0304),
            ssrc: Ssrc(0x0a0b_0c0d),
            csrc_list,
            payload,
        }
    }

    /// Asserts that each packet reads as the line of tcpdump's output beside
    /// it.
    fn assert_reads_as_tcpdump(packets: &[&[u8]], tcpdump: &[TcpdumpLine]) {
        let read: Vec<_> = packets
            .iter()
            .map(|bytes| Fields::of(&Packet::parse(bytes).unwrap()))
            .collect();
        let expected: Vec<_> = packets
            .iter()
            .zip(tcpdump)
            .map(|(bytes, line)| Fields::from_tcpdump(bytes, line))
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn h264_packets_from_ffmpeg_read_as_tcpdump_decodes_them() {
        assert_reads_as_tcpdump(
            &H264,
            &[
                TcpdumpLine {
                    payload_len: 625,
                    payload_type: 96,
                    marker: false,
                    sequence_number: 1000,
                    timestamp: 466_536_297,
                    ssrc: 305_419_896,
                },
                TcpdumpLine {
                    payload_len: 1460,
                    payload_type: 96,
                    marker: false,
                    sequence_number: 1001,
                    timestamp: 466_536_297,
                    ssrc: 305_419_896,
                },
                TcpdumpLine {
                    payload_len: 837,
                    payload_type: 96,
                    marker: false,
                    sequence_number: 1002,
                    timestamp: 466_536_297,
                    ssrc: 305_419_896,
                },
                TcpdumpLine {
                    payload_len: 1434,
                    payload_type: 96,
                    marker: false,
                    sequence_number: 1003,
                    timestamp: 466_536_297,
                    ssrc: 305_419_896,
                },
                TcpdumpLine {
                    payload_len: 1460,
                    payload_type: 96,
                    marker: false,
                    sequence_number: 1004,
                    timestamp: 466_536_297,
                    ssrc: 305_419_896,
                },
                TcpdumpLine {
                    payload_len: 1460,
                    payload_type: 96,
                    marker: false,
                    sequence_number: 1005,
                    timestamp: 466_536_297,
                    ssrc: 305_419_896,
                },
                TcpdumpLine {
                    payload_len: 1180,
                    payload_type: 96,
                    marker: true,
                    sequence_number: 1006,
                    timestamp: 466_536_297,
                    ssrc: 305_419_896,
                },
                TcpdumpLine {
                    payload_len: 689,
                    payload_type: 96,
                    marker: true,
                    sequence_number: 1007,
                    timestamp: 466_545_297,
                    ssrc: 305_419_896,
                },
                TcpdumpLine {
                    payload_len: 1017,
                    payload_type: 96,
                    marker: true,
                    sequence_number: 1008,
                    timestamp: 466_554_297,
                    ssrc: 305_419_896,
                },
            ],
        );
    }

    #[test]
    fn pcmu_packets_from_ffmpeg_read_as_tcpdump_decodes_them() {
        assert_reads_as_tcpdump(
            &PCMU,
            &[
                TcpdumpLine {
                    payload_len: 160,
                    payload_type: 0,
                    marker: false,
                    sequence_number: 65534,
                    timestamp: 3_742_691_161,
                    ssrc: 2_271_560_481,
                },
                TcpdumpLine {
                    payload_len: 160,
                    payload_type: 0,
                    marker: false,
                    sequence_number: 65535,
                    timestamp: 3_742_691_321,
                    ssrc: 2_271_560_481,
                },
                TcpdumpLine {
                    payload_len: 160,
                    payload_type: 0,
                    marker: false,
                    sequence_number: 0,
                    timestamp: 3_742_691_481,
                    ssrc: 2_271_560_481,
                },
            ],
        );
    }

    #[test]
    fn csrc_lists_header_extensions_and_padding_leave_the_payload_ffmpeg_reads() {
        let read: Vec<_> = RTPDEC_PACKETS
            .iter()
            .map(|bytes| Fields::of(&Packet::parse(bytes).unwrap()))
            .collect();
        let csrc_lists = [
            vec![Ssrc(1), Ssrc(2)],
            (1..=15).map(Ssrc).collect(),
            vec![],
            vec![],
            vec![],
            vec![Ssrc(1), Ssrc(2)],
        ];
        let expected: Vec<_> = (1..=6_u16)
            .zip(csrc_lists)
            .zip(RTPDEC_PAYLOADS.chunks_exact(8))
            .map(|((sequence_number, csrc_list), payload)| Fields {
                marker: false,
                payload_type: PayloadType(0),
                sequence_number,
                timestamp: Timestamp(160_u32.checked_mul(u32::from(sequence_number)).unwrap()),
                ssrc: Ssrc(0x0a0b_0c0d),
                csrc_list,
                payload,
            })
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn a_packet_keeps_the_bytes_it_was_read_from() {
        let [bytes, ..] = H264;
        assert_eq!(Packet::parse(bytes).unwrap().as_bytes(), bytes);
    }

    #[test]
    fn a_packet_without_payload_is_accepted() {
        let bytes = packet(0, &[]);
        assert_eq!(
            Fields::of(&Packet::parse(&bytes).unwrap()),
            fields_of_built_packet(vec![], &[])
        );
    }

    #[test]
    fn every_payload_type_is_accepted() {
        let packets: Vec<_> = (0..=0x7f_u8)
            .map(|payload_type| packet_with(0x80, 0x80 | payload_type, &[]))
            .collect();
        let read: Vec<_> = packets
            .iter()
            .map(|bytes| Fields::of(&Packet::parse(bytes).unwrap()))
            .collect();
        let expected: Vec<_> = (0..=0x7f_u8)
            .map(|payload_type| Fields {
                marker: true,
                payload_type: PayloadType(payload_type),
                ..fields_of_built_packet(vec![], &[])
            })
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn padding_may_take_the_whole_payload() {
        let bytes = packet(0x20, &[0, 0, 3]);
        assert_eq!(
            Fields::of(&Packet::parse(&bytes).unwrap()),
            fields_of_built_packet(vec![], &[])
        );
    }

    #[test]
    fn bytes_shorter_than_the_fixed_header_are_refused() {
        let bytes = packet(0, &[]);
        assert_eq!(
            [Packet::parse(&[]), Packet::parse(bytes.get(..11).unwrap()),],
            [
                Err(Error::FixedHeaderTruncated { length: 0 }),
                Err(Error::FixedHeaderTruncated { length: 11 }),
            ]
        );
    }

    #[test]
    fn a_version_other_than_2_is_refused() {
        let read: Vec<_> = [0x00, 0x40, 0xc0]
            .into_iter()
            .map(|first_octet| Packet::parse(&packet_with(first_octet, 96, &[])).err())
            .collect();
        assert_eq!(
            read,
            [0, 1, 3].map(|version| Some(Error::UnsupportedVersion { version }))
        );
    }

    #[test]
    fn a_csrc_list_past_the_end_is_refused() {
        let bytes = packet(0x02, &[0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(
            Packet::parse(&bytes),
            Err(Error::CsrcListOverrun {
                csrc_count: 2,
                remaining: 7
            })
        );
    }

    #[test]
    fn a_header_extension_past_the_end_is_refused() {
        let without_length = packet(0x10, &[0xbe, 0xde, 0]);
        let with_length = packet(0x10, &[0xbe, 0xde, 0, 2, 1, 2, 3, 4, 5, 6, 7]);
        assert_eq!(
            [Packet::parse(&without_length), Packet::parse(&with_length),],
            [
                Err(Error::HeaderExtensionOverrun {
                    length: None,
                    remaining: 3
                }),
                Err(Error::HeaderExtensionOverrun {
                    length: Some(2),
                    remaining: 11
                }),
            ]
        );
    }

    #[test]
    fn a_padding_length_of_zero_or_past_the_payload_is_refused() {
        let zero = packet(0x20, &[0xaa, 0]);
        let past_the_payload = packet(0x20, &[0xaa, 3]);
        let in_the_header = packet(0x20, &[]);
        assert_eq!(
            [
                Packet::parse(&zero),
                Packet::parse(&past_the_payload),
                Packet::parse(&in_the_header),
            ],
            [
                Err(Error::PaddingLength {
                    padding_length: 0,
                    available: 2
                }),
                Err(Error::PaddingLength {
                    padding_length: 3,
                    available: 2
                }),
                Err(Error::PaddingLength {
                    padding_length: 13,
                    available: 0
                }),
            ]
        );
    }

    #[test]
    fn a_payload_type_above_127_is_out_of_range() {
        assert_eq!(
            [PayloadType::try_from(127), PayloadType::try_from(128)],
            [Ok(PayloadType(127)), Err(PayloadTypeOutOfRange(128))]
        );
    }
}
