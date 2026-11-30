//! RTCP: reading the control packets of an RTP session from one datagram.

mod report;

use core::fmt;

pub use report::{ReceiverReport, ReceptionReportBlock, SenderReport};

/// The octets of the header every RTCP packet starts with.
const COMMON_HEADER_LEN: usize = 4;
/// The octets in one unit of the length field.
const WORD_LEN: usize = 4;
/// The only version this crate reads.
const VERSION: u8 = 2;

/// RTCP packets sent together in one datagram, read one after another.
///
/// compound RTCP packet, RFC 3550 §6.1
///
/// Nothing is checked when it is made: each packet is checked as
/// [`CompoundPacket::iter`] reads it. Neither is the compound packet as a
/// whole: which packet comes first, and which packet may carry padding, is
/// left to the receiver.
#[doc(alias = "compound RTCP packet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompoundPacket<'a> {
    bytes: &'a [u8],
}

impl<'a> CompoundPacket<'a> {
    /// Takes the bytes of one datagram, unchecked.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Reads the RTCP packets in the order they appear, each found by its
    /// length field.
    ///
    /// The packets are of variable length, so each is checked as it is read:
    /// a packet that is not well-formed yields its error, and the iteration
    /// ends there; every later call returns `None`. The packets yielded
    /// before the error are well-formed and stay valid. The iteration ends
    /// without an error at the end of the bytes.
    ///
    /// # Errors
    ///
    /// - [`Error::HeaderTruncated`]: the bytes end within the four octets that
    ///   start a packet.
    /// - [`Error::UnsupportedVersion`]: the version is not 2.
    /// - [`Error::PacketOverrun`]: the packet its length gives runs past the
    ///   end.
    /// - [`Error::PaddingLength`]: the padding bit is set, and the last octet
    ///   of the packet, the padding length, is zero, not a multiple of four,
    ///   or exceeds the octets
    ///   after the header.
    /// - [`Error::SenderReportTruncated`]: a sender report is shorter than its
    ///   SSRC, its sender info and the report blocks its count gives.
    /// - [`Error::ReceiverReportTruncated`]: a receiver report is shorter than
    ///   its SSRC and the report blocks its count gives.
    pub fn iter(&self) -> impl Iterator<Item = Result<Packet<'a>, Error>> + 'a {
        let mut rest = Some(self.bytes);
        core::iter::from_fn(move || {
            let bytes = rest.take().filter(|bytes| !bytes.is_empty())?;
            match Packet::split_first(bytes) {
                Ok((packet, after)) => {
                    rest = Some(after);
                    Some(Ok(packet))
                }
                Err(error) => Some(Err(error)),
            }
        })
    }
}

/// One RTCP packet of a compound packet.
///
/// RTCP packet, RFC 3550 §6.1
#[doc(alias = "RTCP packet")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Packet<'a> {
    /// A sender report.
    SenderReport(SenderReport<'a>),
    /// A receiver report.
    ReceiverReport(ReceiverReport<'a>),
    /// A packet of a type this crate has no type for, kept as it is.
    Unrecognized(Unrecognized<'a>),
}

impl<'a> Packet<'a> {
    /// Reads the packet `bytes` starts with, and returns it with the octets
    /// after it.
    fn split_first(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let (&header, after_header) =
            bytes
                .split_first_chunk::<COMMON_HEADER_LEN>()
                .ok_or(Error::HeaderTruncated {
                    remaining: bytes.len(),
                })?;
        let [first_octet, packet_type, length_high, length_low] = header;
        let version = first_octet >> 6;
        if version != VERSION {
            return Err(Error::UnsupportedVersion { version });
        }
        let has_padding = first_octet & 0x20 != 0;
        let count = first_octet & 0x1f;

        // The length field is the length of the packet in 32-bit words minus
        // one: the words after the four octets of the header.
        let length = u16::from_be_bytes([length_high, length_low]);
        let (contents, after) = usize::from(length)
            .checked_mul(WORD_LEN)
            .and_then(|len| after_header.split_at_checked(len))
            .ok_or(Error::PacketOverrun {
                length,
                remaining: after_header.len(),
            })?;
        let unpadded = if has_padding {
            // Empty contents come of a length of 0, so the last octet of the
            // packet is then the 0 of its length field: reading 0 here, the
            // padding length is refused as it would be there.
            let padding_length = contents.last().copied().unwrap_or_default();
            let invalid = Error::PaddingLength {
                padding_length,
                available: contents.len(),
            };
            if padding_length == 0 || padding_length & 0x03 != 0 {
                return Err(invalid);
            }
            contents
                .len()
                .checked_sub(usize::from(padding_length))
                .and_then(|len| contents.get(..len))
                .ok_or(invalid)?
        } else {
            contents
        };

        let packet = match PacketType(packet_type) {
            PacketType::SENDER_REPORT => Self::SenderReport(SenderReport::parse(count, unpadded)?),
            PacketType::RECEIVER_REPORT => {
                Self::ReceiverReport(ReceiverReport::parse(count, unpadded)?)
            }
            _ => {
                // The header and the contents lie at the start of `bytes`, so
                // the split cannot fail and the fallback is never taken.
                let packet_len = COMMON_HEADER_LEN.saturating_add(contents.len());
                let (packet_bytes, _) = bytes.split_at_checked(packet_len).unwrap_or((bytes, &[]));
                Self::Unrecognized(Unrecognized {
                    packet_type: PacketType(packet_type),
                    count,
                    bytes: packet_bytes,
                })
            }
        };
        Ok((packet, after))
    }
}

/// The type of an RTCP packet, which tells how to read the rest of it.
///
/// packet type, RFC 3550 §6.4.1
#[doc(alias = "PT")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketType(u8);

impl PacketType {
    /// A sender report: 200.
    #[doc(alias = "SR")]
    pub const SENDER_REPORT: Self = Self(200);
    /// A receiver report: 201.
    #[doc(alias = "RR")]
    pub const RECEIVER_REPORT: Self = Self(201);

    /// The packet type as it is on the wire.
    pub fn get(self) -> u8 {
        self.0
    }
}

impl From<u8> for PacketType {
    fn from(value: u8) -> Self {
        Self(value)
    }
}

/// An RTCP packet of a type this crate has no type for, kept whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Unrecognized<'a> {
    packet_type: PacketType,
    count: u8,
    bytes: &'a [u8],
}

impl<'a> Unrecognized<'a> {
    /// The packet type.
    #[doc(alias = "PT")]
    pub fn packet_type(&self) -> PacketType {
        self.packet_type
    }

    /// The 5 bits after the padding bit, whose meaning the packet type gives.
    pub fn count(&self) -> u8 {
        self.count
    }

    /// All the octets of the packet, its header and any padding included.
    pub fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// A wallclock time, in seconds since 1900 in the upper 32 bits and the
/// fraction of a second in the lower 32.
///
/// NTP timestamp, RFC 3550 §4
#[doc(alias = "NTP timestamp")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NtpTimestamp(u64);

impl NtpTimestamp {
    /// The timestamp as it is on the wire.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl From<u64> for NtpTimestamp {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

/// Why the bytes of a compound packet do not hold a well-formed RTCP packet
/// where one starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The bytes end within the four octets that start a packet.
    #[non_exhaustive]
    HeaderTruncated {
        /// The octets left where the packet starts.
        remaining: usize,
    },
    /// The version is not 2.
    #[non_exhaustive]
    UnsupportedVersion {
        /// The version found.
        version: u8,
    },
    /// The packet its length gives runs past the end of the bytes.
    #[non_exhaustive]
    PacketOverrun {
        /// The length found: the length of the packet in 32-bit words minus
        /// one.
        length: u16,
        /// The octets after the four that start the packet.
        remaining: usize,
    },
    /// The padding bit is set, and the padding length is zero, not a multiple
    /// of four, or exceeds the octets after the header.
    #[non_exhaustive]
    PaddingLength {
        /// The padding length found, in the last octet of the packet.
        padding_length: u8,
        /// The octets of the packet after the four that start it.
        available: usize,
    },
    /// A sender report is shorter than its SSRC, its sender info and the
    /// report blocks its count gives.
    #[non_exhaustive]
    SenderReportTruncated {
        /// The reception report count found.
        reception_report_count: u8,
        /// The octets of the packet after the four that start it, without
        /// padding.
        available: usize,
    },
    /// A receiver report is shorter than its SSRC and the report blocks its
    /// count gives.
    #[non_exhaustive]
    ReceiverReportTruncated {
        /// The reception report count found.
        reception_report_count: u8,
        /// The octets of the packet after the four that start it, without
        /// padding.
        available: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::HeaderTruncated { remaining } => write!(
                formatter,
                "the {remaining} octets left end within the four that start an RTCP packet"
            ),
            Self::UnsupportedVersion { version } => {
                write!(formatter, "version {version} is not 2")
            }
            Self::PacketOverrun { length, remaining } => write!(
                formatter,
                "the RTCP packet of length {length} runs past the {remaining} octets after its header"
            ),
            Self::PaddingLength {
                padding_length,
                available,
            } => write!(
                formatter,
                "padding length {padding_length} is zero, not a multiple of four, or exceeds the {available} octets after the header"
            ),
            Self::SenderReportTruncated {
                reception_report_count,
                available,
            } => write!(
                formatter,
                "the sender report of reception report count {reception_report_count} does not fit in {available} octets"
            ),
            Self::ReceiverReportTruncated {
                reception_report_count,
                available,
            } => write!(
                formatter,
                "the receiver report of reception report count {reception_report_count} does not fit in {available} octets"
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
    const FFMPEG: [&[u8]; 4] = [
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0000.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0001.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0002.bin"),
        include_bytes!("../tests/fixtures/ffmpeg/rtcp/0003.bin"),
    ];
    // Written and read by aiortc; see tests/fixtures/aiortc/README.md.
    const AIORTC: [&[u8]; 4] = [
        include_bytes!("../tests/fixtures/aiortc/rtcp/0000.bin"),
        include_bytes!("../tests/fixtures/aiortc/rtcp/0001.bin"),
        include_bytes!("../tests/fixtures/aiortc/rtcp/0002.bin"),
        include_bytes!("../tests/fixtures/aiortc/rtcp/0003.bin"),
    ];

    /// Everything an RTCP packet reads as.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Read<'a> {
        SenderReport {
            ssrc: u32,
            ntp_timestamp: u64,
            rtp_timestamp: u32,
            sender_packet_count: u32,
            sender_octet_count: u32,
            report_blocks: Vec<Block>,
            profile_specific_extensions: &'a [u8],
        },
        ReceiverReport {
            ssrc: u32,
            report_blocks: Vec<Block>,
            profile_specific_extensions: &'a [u8],
        },
        Unrecognized {
            packet_type: u8,
            count: u8,
            bytes: &'a [u8],
        },
    }

    /// Everything a reception report block reads as.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Block {
        ssrc: u32,
        fraction_lost: u8,
        cumulative_number_of_packets_lost: i32,
        extended_highest_sequence_number_received: u32,
        interarrival_jitter: u32,
        last_sr_timestamp: u32,
        delay_since_last_sr: u32,
    }

    impl Block {
        fn of(block: &ReceptionReportBlock<'_>) -> Self {
            Self {
                ssrc: block.ssrc().get(),
                fraction_lost: block.fraction_lost(),
                cumulative_number_of_packets_lost: block.cumulative_number_of_packets_lost(),
                extended_highest_sequence_number_received: block
                    .extended_highest_sequence_number_received(),
                interarrival_jitter: block.interarrival_jitter(),
                last_sr_timestamp: block.last_sr_timestamp(),
                delay_since_last_sr: block.delay_since_last_sr(),
            }
        }
    }

    fn read(bytes: &[u8]) -> Vec<Result<Read<'_>, Error>> {
        CompoundPacket::new(bytes)
            .iter()
            .map(|packet| {
                packet.map(|packet| match packet {
                    Packet::SenderReport(report) => Read::SenderReport {
                        ssrc: report.ssrc().get(),
                        ntp_timestamp: report.ntp_timestamp().get(),
                        rtp_timestamp: report.rtp_timestamp().get(),
                        sender_packet_count: report.sender_packet_count(),
                        sender_octet_count: report.sender_octet_count(),
                        report_blocks: report
                            .report_blocks()
                            .map(|block| Block::of(&block))
                            .collect(),
                        profile_specific_extensions: report.profile_specific_extensions(),
                    },
                    Packet::ReceiverReport(report) => Read::ReceiverReport {
                        ssrc: report.ssrc().get(),
                        report_blocks: report
                            .report_blocks()
                            .map(|block| Block::of(&block))
                            .collect(),
                        profile_specific_extensions: report.profile_specific_extensions(),
                    },
                    Packet::Unrecognized(packet) => Read::Unrecognized {
                        packet_type: packet.packet_type().get(),
                        count: packet.count(),
                        bytes: packet.as_bytes(),
                    },
                })
            })
            .collect()
    }

    /// The octets of `bytes` from `start`, `len` of them.
    fn octets(bytes: &[u8], start: usize, len: usize) -> &[u8] {
        bytes.get(start..).and_then(|rest| rest.get(..len)).unwrap()
    }

    #[test]
    fn sender_reports_from_ffmpeg_read_as_aiortc_and_tcpdump_read_them() {
        // The fields as aiortc read them, and the lengths of the source
        // descriptions and the goodbye as tcpdump found them.
        let sender_infos = [
            (0xeeb8_0d92_d8d4_fdf3, 0xe628_b345, 0, 0),
            (0xeeb8_0d97_d999_9999, 0xe629_4f9d, 41, 41984),
            (0xeeb8_0d9c_f851_eb85, 0xe629_ef9d, 83, 84992),
            (0xeeb8_0d9e_8189_374b, 0xe62a_1f9d, 94, 96000),
        ];
        let read: Vec<_> = FFMPEG.iter().map(|bytes| read(bytes)).collect();
        let expected: Vec<_> = FFMPEG
            .iter()
            .zip(sender_infos)
            .map(
                |(
                    bytes,
                    (ntp_timestamp, rtp_timestamp, sender_packet_count, sender_octet_count),
                )| {
                    let mut packets = vec![
                        Ok(Read::SenderReport {
                            ssrc: 0x1234_5678,
                            ntp_timestamp,
                            rtp_timestamp,
                            sender_packet_count,
                            sender_octet_count,
                            report_blocks: vec![],
                            profile_specific_extensions: &[],
                        }),
                        Ok(Read::Unrecognized {
                            packet_type: 202,
                            count: 1,
                            bytes: octets(bytes, 28, 28),
                        }),
                    ];
                    if bytes.len() == 64 {
                        packets.push(Ok(Read::Unrecognized {
                            packet_type: 203,
                            count: 1,
                            bytes: octets(bytes, 56, 8),
                        }));
                    }
                    packets
                },
            )
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn reports_from_aiortc_read_as_aiortc_and_tcpdump_read_them() {
        let [
            sender_report,
            receiver_report,
            empty_receiver_report,
            full_receiver_report,
        ] = AIORTC;
        let block = |ssrc, fraction_lost, lost, extended, jitter, last_sr_timestamp, delay| Block {
            ssrc,
            fraction_lost,
            cumulative_number_of_packets_lost: lost,
            extended_highest_sequence_number_received: extended,
            interarrival_jitter: jitter,
            last_sr_timestamp,
            delay_since_last_sr: delay,
        };
        let thirty_one_blocks: Vec<_> = (0..31_u8)
            .map(|index| {
                let index32 = u32::from(index);
                block(
                    0x0100_0000 | index32,
                    index,
                    i32::from(index).checked_sub(15).unwrap(),
                    0x0002_0000 | index32,
                    index32.checked_mul(10).unwrap(),
                    index32.checked_mul(0x100).unwrap(),
                    index32.checked_mul(0x1_0000).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            [
                read(sender_report),
                read(receiver_report),
                read(empty_receiver_report),
                read(full_receiver_report),
            ],
            [
                vec![
                    Ok(Read::SenderReport {
                        ssrc: 0x1234_5678,
                        ntp_timestamp: 0xeeb8_0d97_d999_9999,
                        rtp_timestamp: 0xe629_4f9d,
                        sender_packet_count: 41,
                        sender_octet_count: 41984,
                        report_blocks: vec![
                            block(
                                0x0a0b_0c0d,
                                25,
                                -3,
                                0x0001_ffff,
                                1234,
                                0x0d97_d999,
                                0x0001_8000
                            ),
                            block(0x8765_4321, 255, 8_388_607, 0xffff_ffff, 0, 0, 0),
                        ],
                        profile_specific_extensions: &[],
                    }),
                    Ok(Read::Unrecognized {
                        packet_type: 202,
                        count: 1,
                        bytes: octets(sender_report, 76, 28),
                    }),
                    Ok(Read::Unrecognized {
                        packet_type: 203,
                        count: 1,
                        bytes: octets(sender_report, 104, 8),
                    }),
                ],
                vec![
                    Ok(Read::ReceiverReport {
                        ssrc: 0x0a0b_0c0d,
                        report_blocks: vec![block(
                            0x1234_5678,
                            0,
                            -8_388_608,
                            0x0001_0064,
                            7,
                            0xb80d_97d9,
                            0x0001_0000
                        )],
                        profile_specific_extensions: &[],
                    }),
                    Ok(Read::Unrecognized {
                        packet_type: 202,
                        count: 1,
                        bytes: octets(receiver_report, 32, 20),
                    }),
                ],
                vec![
                    Ok(Read::ReceiverReport {
                        ssrc: 0x0a0b_0c0d,
                        report_blocks: vec![],
                        profile_specific_extensions: &[],
                    }),
                    Ok(Read::Unrecognized {
                        packet_type: 203,
                        count: 1,
                        bytes: octets(empty_receiver_report, 8, 8),
                    }),
                ],
                vec![Ok(Read::ReceiverReport {
                    ssrc: 0x0a0b_0c0d,
                    report_blocks: thirty_one_blocks,
                    profile_specific_extensions: &[],
                })],
            ]
        );
    }

    #[test]
    fn the_octets_after_the_report_blocks_are_profile_specific_extensions() {
        let sender_report = [
            0x81, 200, 0, 13, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0,
            6, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 11, 0, 0, 0, 12, 0xe0,
            0xe1, 0xe2, 0xe3,
        ];
        let receiver_report = [
            0x80, 201, 0, 3, 0, 0, 0, 1, 0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7,
        ];
        assert_eq!(
            [read(&sender_report), read(&receiver_report)],
            [
                vec![Ok(Read::SenderReport {
                    ssrc: 1,
                    ntp_timestamp: 0x0000_0002_0000_0003,
                    rtp_timestamp: 4,
                    sender_packet_count: 5,
                    sender_octet_count: 6,
                    report_blocks: vec![Block {
                        ssrc: 7,
                        fraction_lost: 0,
                        cumulative_number_of_packets_lost: 8,
                        extended_highest_sequence_number_received: 9,
                        interarrival_jitter: 10,
                        last_sr_timestamp: 11,
                        delay_since_last_sr: 12,
                    }],
                    profile_specific_extensions: &[0xe0, 0xe1, 0xe2, 0xe3],
                })],
                vec![Ok(Read::ReceiverReport {
                    ssrc: 1,
                    report_blocks: vec![],
                    profile_specific_extensions: &[0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7],
                })],
            ]
        );
    }

    #[test]
    fn padding_is_not_part_of_a_report_but_stays_in_an_unrecognized_packet() {
        let receiver_report = [0xa0, 201, 0, 2, 0, 0, 0, 1, 0, 0, 0, 4];
        let application_defined = [0xa5, 204, 0, 2, 0, 0, 0, 1, 0, 0, 0, 4];
        assert_eq!(
            [read(&receiver_report), read(&application_defined)],
            [
                vec![Ok(Read::ReceiverReport {
                    ssrc: 1,
                    report_blocks: vec![],
                    profile_specific_extensions: &[],
                })],
                vec![Ok(Read::Unrecognized {
                    packet_type: 204,
                    count: 5,
                    bytes: &application_defined,
                })],
            ]
        );
    }

    #[test]
    fn no_bytes_hold_no_packet() {
        assert_eq!(read(&[]), vec![]);
    }

    #[test]
    fn the_packets_before_a_malformed_one_come_first_then_its_error_ends_the_iteration() {
        let empty_receiver_report = [0x80, 201, 0, 1, 0, 0, 0, 1];
        let followed_by = |rest: &[u8]| [empty_receiver_report.as_slice(), rest].concat();
        let first = Ok(Read::ReceiverReport {
            ssrc: 1,
            report_blocks: vec![],
            profile_specific_extensions: &[],
        });
        let cases = [
            followed_by(&[0x80, 201, 0]),
            followed_by(&[0x40, 201, 0, 0]),
            followed_by(&[0x80, 204, 0, 2, 0, 0, 0, 1]),
            followed_by(&[0xa0, 204, 0, 1, 0, 0, 0, 0]),
            followed_by(&[0xa0, 204, 0, 1, 0, 0, 0, 5]),
            followed_by(&[0xa0, 204, 0, 0]),
            followed_by(&[0xa0, 201, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1]),
            followed_by(&[
                0x80, 200, 0, 5, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5,
            ]),
            followed_by(&[0x81, 201, 0, 1, 0, 0, 0, 1]),
        ];
        let read: Vec<_> = cases.iter().map(|bytes| read(bytes)).collect();
        let errors = [
            Error::HeaderTruncated { remaining: 3 },
            Error::UnsupportedVersion { version: 1 },
            Error::PacketOverrun {
                length: 2,
                remaining: 4,
            },
            Error::PaddingLength {
                padding_length: 0,
                available: 4,
            },
            Error::PaddingLength {
                padding_length: 5,
                available: 4,
            },
            Error::PaddingLength {
                padding_length: 0,
                available: 0,
            },
            Error::PaddingLength {
                padding_length: 1,
                available: 8,
            },
            Error::SenderReportTruncated {
                reception_report_count: 0,
                available: 20,
            },
            Error::ReceiverReportTruncated {
                reception_report_count: 1,
                available: 4,
            },
        ];
        let expected: Vec<_> = errors
            .into_iter()
            .map(|error| vec![first.clone(), Err(error)])
            .collect();
        assert_eq!(read, expected);
    }

    #[test]
    fn nothing_follows_an_error() {
        let bytes = [0x40, 201, 0, 0, 0x80, 201, 0, 1, 0, 0, 0, 1];
        let compound_packet = CompoundPacket::new(&bytes);
        let mut iter = compound_packet.iter();
        assert_eq!(
            [iter.next(), iter.next()],
            [Some(Err(Error::UnsupportedVersion { version: 1 })), None]
        );
    }
}
