//! The settings of a session, and the values they take.

use alloc::string::String;
use core::fmt;
use core::num::NonZeroU32;

use crate::packet::PayloadType;

/// The default of [`Config::with_max_sources`].
const DEFAULT_MAX_SOURCES: usize = 64;
/// The payload types the 7-bit field holds.
pub(super) const PAYLOAD_TYPES: usize = 128;
/// The longest text of an SDES item, which its 8-bit length gives.
const MAX_CNAME_LEN: usize = 255;

/// The settings of a [`Session`](super::Session).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Config {
    pub(super) seed: [u8; 32],
    pub(super) cname: Cname,
    pub(super) lower_layer_headers_len: LowerLayerHeadersLen,
    pub(super) rtcp_bandwidth: Option<RtcpBandwidth>,
    pub(super) max_sources: usize,
    pub(super) clock_rates: [Option<ClockRate>; PAYLOAD_TYPES],
}

impl Config {
    /// The settings of a participant that draws its pseudorandom numbers from
    /// `seed`, is described by `cname`, and sends its compound RTCP packets
    /// under lower-layer headers of `lower_layer_headers_len`; with no clock
    /// rate set, and no RTCP bandwidth.
    ///
    /// The SSRC of the participant and the randomization of its RTCP
    /// transmission interval are drawn from `seed`: the same seed gives the
    /// same SSRC and the same sequence of random draws for the interval.
    /// Pass a seed of enough entropy, so that participants of one session do
    /// not draw the same sequence. The numbers are not of cryptographic
    /// strength. A seed of 32 zero octets draws only
    /// zeros: the SSRC is 0, and the interval is not randomized, the least
    /// the randomization can give every time.
    pub fn new(
        seed: [u8; 32],
        cname: Cname,
        lower_layer_headers_len: LowerLayerHeadersLen,
    ) -> Self {
        Self {
            seed,
            cname,
            lower_layer_headers_len,
            rtcp_bandwidth: None,
            max_sources: DEFAULT_MAX_SOURCES,
            clock_rates: [None; PAYLOAD_TYPES],
        }
    }

    /// Sets the RTCP bandwidth: the octets per second the compound RTCP
    /// packets of all the participants of the session take together.
    ///
    /// Without it, the RTCP transmission interval is the minimum interval,
    /// whatever the number of participants.
    #[doc(alias = "rtcp_bw")]
    #[must_use]
    pub fn with_rtcp_bandwidth(mut self, rtcp_bandwidth: RtcpBandwidth) -> Self {
        self.rtcp_bandwidth = Some(rtcp_bandwidth);
        self
    }

    /// Sets how many sources the session tracks at once; 64 by default.
    ///
    /// A datagram that would add a source is rejected while that many are
    /// tracked. With 0, every RTP packet is rejected.
    #[must_use]
    pub fn with_max_sources(mut self, max_sources: usize) -> Self {
        self.max_sources = max_sources;
        self
    }

    /// Sets the clock rate of the RTP timestamps of `payload_type`, replacing
    /// the one set before.
    ///
    /// The session rejects an RTP packet of a payload type with no clock rate
    /// set.
    #[must_use]
    pub fn with_clock_rate(mut self, payload_type: PayloadType, clock_rate: ClockRate) -> Self {
        // A payload type is below `PAYLOAD_TYPES`, so the slot is always
        // there.
        if let Some(slot) = self.clock_rates.get_mut(usize::from(payload_type.get())) {
            *slot = Some(clock_rate);
        }
        self
    }
}

/// The canonical name of a participant: an identifier that stays the same
/// when its SSRC changes, of at most 255 octets.
///
/// CNAME, RFC 3550 §6.5.1
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cname(String);

impl Cname {
    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Cname {
    type Error = CnameTooLong;

    /// Takes a name of at most 255 octets.
    ///
    /// # Errors
    ///
    /// Returns [`CnameTooLong`], holding `value`, when it is longer.
    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.len() > MAX_CNAME_LEN {
            Err(CnameTooLong(value))
        } else {
            Ok(Self(value))
        }
    }
}

/// A CNAME longer than the 255 octets the length of an SDES item gives.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CnameTooLong(String);

impl CnameTooLong {
    /// The name that was given.
    pub fn value(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CnameTooLong {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the CNAME of {} octets is longer than 255 octets",
            self.0.len()
        )
    }
}

impl core::error::Error for CnameTooLong {}

/// The octets of the transport and network protocol headers each packet
/// travels under, such as those of UDP and IP; link-level headers are not
/// counted.
///
/// RFC 3550 §6.2, §6.3
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LowerLayerHeadersLen(u16);

impl LowerLayerHeadersLen {
    /// UDP (RFC 768) over IPv4 (RFC 791) with no options: 8 + 20 octets.
    pub const UDP_IPV4: Self = Self(28);
    /// UDP (RFC 768) over IPv6 (RFC 8200) with no extension headers: 8 + 40
    /// octets.
    pub const UDP_IPV6: Self = Self(48);

    /// The octets.
    pub fn get(self) -> u16 {
        self.0
    }
}

impl From<u16> for LowerLayerHeadersLen {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

/// The octets per second the compound RTCP packets of all the participants of
/// a session take together; above 0.
///
/// RTCP bandwidth, RFC 3550 §6.2
#[doc(alias = "rtcp_bw")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RtcpBandwidth(NonZeroU32);

impl RtcpBandwidth {
    /// The octets per second.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for RtcpBandwidth {
    type Error = RtcpBandwidthZero;

    /// Takes an RTCP bandwidth in octets per second.
    ///
    /// # Errors
    ///
    /// Returns [`RtcpBandwidthZero`] for 0.
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        NonZeroU32::new(value).map(Self).ok_or(RtcpBandwidthZero)
    }
}

/// An RTCP bandwidth of 0 octets per second, over which no interval can be
/// computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RtcpBandwidthZero;

impl fmt::Display for RtcpBandwidthZero {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the RTCP bandwidth 0 is not above 0")
    }
}

impl core::error::Error for RtcpBandwidthZero {}

/// The rate of the clock of the RTP timestamps of a payload type, in Hz.
///
/// RTP timestamp clock rate, RFC 3550 §13
#[doc(alias = "RTP timestamp clock rate")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClockRate(NonZeroU32);

impl ClockRate {
    /// The clock rate, in Hz.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for ClockRate {
    type Error = ClockRateZero;

    /// Takes a clock rate in Hz.
    ///
    /// # Errors
    ///
    /// Returns [`ClockRateZero`] for 0.
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        NonZeroU32::new(value).map(Self).ok_or(ClockRateZero)
    }
}

/// A clock rate of 0 Hz, which no time converts to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ClockRateZero;

impl fmt::Display for ClockRateZero {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("clock rate 0 is not above 0")
    }
}

impl core::error::Error for ClockRateZero {}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn a_clock_rate_of_zero_is_out_of_range() {
        assert_eq!(
            [ClockRate::try_from(1), ClockRate::try_from(0)],
            [Ok(ClockRate(NonZeroU32::MIN)), Err(ClockRateZero)]
        );
    }

    #[test]
    fn an_rtcp_bandwidth_of_zero_is_out_of_range() {
        assert_eq!(
            [RtcpBandwidth::try_from(1), RtcpBandwidth::try_from(0)],
            [Ok(RtcpBandwidth(NonZeroU32::MIN)), Err(RtcpBandwidthZero)]
        );
    }

    #[test]
    fn a_cname_longer_than_255_octets_is_refused_and_handed_back() {
        // "é" takes two octets: 127 of them and one more octet make 255.
        let longest = "é".repeat(127) + "a";
        let too_long = longest.clone() + "a";
        assert_eq!(
            (
                Cname::try_from(longest.clone()),
                Cname::try_from(too_long.clone())
                    .map_err(|error| (error.value().to_string(), error.to_string())),
            ),
            (
                Ok(Cname(longest)),
                Err((
                    too_long,
                    "the CNAME of 256 octets is longer than 255 octets".to_string()
                ))
            )
        );
    }
}
