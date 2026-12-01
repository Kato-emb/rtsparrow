//! The RTCP header every RTCP packet starts with: reading it to find the
//! packet, and writing it before the packet's contents.

use super::{EncodeError, Error, PacketType};

/// The octets of the RTCP header.
pub(super) const LEN: usize = 4;
/// The octets in one unit of the length field.
pub(super) const WORD_LEN: usize = 4;
/// The largest value of the 5 bits after the padding bit.
pub(super) const MAX_COUNT: u8 = 31;
/// The only version this crate reads and writes.
const VERSION: u8 = 2;

/// What the RTCP header of a packet gives besides its length and padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Header {
    pub(super) packet_type: PacketType,
    /// The 5 bits after the padding bit.
    pub(super) count: u8,
}

/// The count of `len` elements, when it fits the 5 bits after the padding bit.
pub(super) fn count(len: usize) -> Option<u8> {
    u8::try_from(len).ok().filter(|count| *count <= MAX_COUNT)
}

/// Reads the RTCP header `bytes` starts with, and returns it with the
/// contents of the packet, without padding, and the octets after the packet.
pub(super) fn decode(bytes: &[u8]) -> Result<(Header, &[u8], &[u8]), Error> {
    let (&header, after_header) =
        bytes
            .split_first_chunk::<LEN>()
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
    // one: the words after the four octets of the RTCP header.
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
        // Why not refuse a padding length that is not a multiple of four,
        // as RFC 3550 §6.4.1 has it ("it will be a multiple of four"):
        // webrtc-rs pads the reason for leaving of a goodbye, and Pion
        // the data of an application-defined packet, with 1 to 3 octets
        // of it.
        if padding_length == 0 {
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
    let header = Header {
        packet_type: PacketType::from(packet_type),
        count,
    };
    Ok((header, unpadded, after))
}

/// Writes the RTCP header of a packet of `encoded_len` octets, then
/// `contents`, to the start of `dst`, and returns `encoded_len`.
///
/// The header has version 2 and the padding bit clear. `header.count` is at
/// most 31, and `encoded_len` is the four octets of the header and the octets
/// `contents` yields, a multiple of four: the caller has checked both.
pub(super) fn encode(
    dst: &mut [u8],
    header: Header,
    encoded_len: usize,
    contents: impl Iterator<Item = u8>,
) -> Result<usize, EncodeError> {
    // The length field is the length of the packet in 32-bit words minus
    // one, so a packet of `encoded_len` octets has `encoded_len / 4 - 1`.
    let length = (encoded_len / WORD_LEN)
        .checked_sub(1)
        .and_then(|length| u16::try_from(length).ok())
        .ok_or(EncodeError::PacketTooLong {
            length: encoded_len,
        })?;
    let available = dst.len();
    let packet = dst
        .get_mut(..encoded_len)
        .ok_or(EncodeError::BufferTooSmall {
            required: encoded_len,
            available,
        })?;
    let [length_high, length_low] = length.to_be_bytes();
    let octets = [
        VERSION << 6 | header.count,
        header.packet_type.get(),
        length_high,
        length_low,
    ];
    for (slot, octet) in packet.iter_mut().zip(octets.into_iter().chain(contents)) {
        *slot = octet;
    }
    Ok(encoded_len)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn a_header_that_does_not_give_a_well_formed_packet_is_refused() {
        let cases: [&[u8]; 6] = [
            &[0x80, 201, 0],
            &[0x40, 201, 0, 0],
            &[0x80, 204, 0, 2, 0, 0, 0, 1],
            &[0xa0, 204, 0, 1, 0, 0, 0, 0],
            &[0xa0, 204, 0, 1, 0, 0, 0, 5],
            &[0xa0, 204, 0, 0],
        ];
        let read: Vec<_> = cases.iter().map(|bytes| decode(bytes).err()).collect();
        assert_eq!(
            read,
            [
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
            ]
            .map(Some)
        );
    }
}
