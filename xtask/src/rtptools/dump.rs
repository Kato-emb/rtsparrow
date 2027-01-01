//! The file format of `rtpdump`.

use crate::Result;

const MAGIC: &[u8] = b"#!rtpplay1.0 ";
const HEADER_LEN: usize = 16;
const PACKET_HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Protocol {
    Rtp,
    Rtcp,
}

/// The packets of a dump file.
pub(crate) fn parse(dump: &[u8]) -> Result<Vec<(Protocol, &[u8])>> {
    let mut rest = dump
        .strip_prefix(MAGIC)
        .and_then(|rest| rest.splitn(2, |octet| *octet == b'\n').nth(1))
        .and_then(|rest| rest.get(HEADER_LEN..))
        .ok_or("not a dump file of rtpdump")?;
    let mut packets = Vec::new();
    while !rest.is_empty() {
        let (protocol, octets, after) = split_packet(rest)
            .ok_or_else(|| format!("packet {} of the dump file is incomplete", packets.len()))?;
        packets.push((protocol, octets));
        rest = after;
    }
    Ok(packets)
}

#[expect(
    clippy::disallowed_methods,
    reason = "`codec` is private to `rtsparrow-rtp-proto`, and the evidence must not depend on it"
)]
fn split_packet(rest: &[u8]) -> Option<(Protocol, &[u8], &[u8])> {
    let ([l0, l1, p0, p1, ..], rest) = rest.split_first_chunk::<PACKET_HEADER_LEN>()?;
    let len = usize::from(u16::from_be_bytes([*l0, *l1])).checked_sub(PACKET_HEADER_LEN)?;
    let rtp_len = usize::from(u16::from_be_bytes([*p0, *p1]));
    let (octets, after) = rest.split_at_checked(len)?;
    let protocol = if rtp_len == 0 {
        Protocol::Rtcp
    } else if rtp_len == len {
        Protocol::Rtp
    } else {
        // Not accepted as it is: a packet that was cut short when it was recorded
        // is not what was sent.
        return None;
    };
    Some((protocol, octets, after))
}

/// A dump file of one packet, at time zero.
#[expect(
    clippy::disallowed_methods,
    reason = "`codec` is private to `rtsparrow-rtp-proto`, and the evidence must not depend on it"
)]
pub(crate) fn build(protocol: Protocol, octets: &[u8]) -> Result<Vec<u8>> {
    let len = u16::try_from(octets.len().saturating_add(PACKET_HEADER_LEN))?;
    let rtp_len = match protocol {
        Protocol::Rtp => u16::try_from(octets.len())?,
        Protocol::Rtcp => 0,
    };
    Ok([
        MAGIC,
        b"0.0.0.0/0\n",
        &[0; HEADER_LEN],
        &len.to_be_bytes(),
        &rtp_len.to_be_bytes(),
        &[0; 4],
        octets,
    ]
    .concat())
}
