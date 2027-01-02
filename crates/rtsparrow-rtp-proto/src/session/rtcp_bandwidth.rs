/// The RTCP bandwidth of a session in bits per second, divided into two parameters: one for the
/// participants that are active data senders, and one for the others (RFC 3550 §6.2).
///
/// Each is what all those participants together use for RTCP packets, with the headers of the
/// lower-layer protocols. SDP has them as `b=RS:` and `b=RR:`, in bits per second too
/// (RFC 3556 §2).
///
/// Pass the same values to all participants: they "MUST use the same values so the same
/// interval will be calculated" (RFC 3550 §6.2). There is no default. "The RECOMMENDED default
/// values for these two parameters would be 1.25% and 3.75%" of the session bandwidth
/// (RFC 3550 §6.2), so 800 and 2,400 for 64 kbit/s.
///
/// The bandwidth for senders is a minimum: if the proportion of senders in the session is
/// greater than `senders` / (`senders` + `receivers`), all participants share the sum alike
/// (RFC 3550 §6.3.1).
///
/// # Turning RTCP off
///
/// To turn RTCP off, for receivers or for all, pass zero and not a small value. With a small
/// value, a participant still transmits, and its intervals are as long as the bandwidth
/// demands: with 1 bit per second for receivers and packets of 80 octets, they are 640 seconds
/// for each receiver in the session. The wait before a BYE packet can be as long.
///
/// - If only `senders` is zero, senders "are treated the same as non-senders" (RFC 3556 §2).
/// - If only `receivers` is zero, a participant that is not a sender transmits no reports.
///   RFC 3550 §6.2 says when that may be appropriate, and that it is NOT RECOMMENDED.
/// - If both are zero, the participant transmits no RTCP packet at all. But the bandwidth for
///   senders "SHOULD be kept non-zero" (RFC 3551 §2).
///
/// The participant keeps track of the sources in any case, so
/// [`poll_timeout`](super::Participant::poll_timeout) still returns times.
///
/// The specifications leave open what else follows. These are decisions of this crate:
///
/// - If `receivers` is zero, the calculated interval of a participant that is not a sender is
///   that of all participants sharing `senders`. RFC 3550 §6.3.1 only says that "the
///   implementation must avoid division by zero". Nothing is transmitted after that interval,
///   but the timeout of the members follows from it (RFC 3550 §6.3.5). So a source that sends
///   nothing for 25 seconds, or longer if the interval is, is no longer a member. Its reception
///   statistics start over when it sends again. With a bandwidth for receivers, its receiver
///   reports would keep it a member.
/// - If `receivers` is zero, a participant that is not a sender leaves without a BYE packet,
///   but transmits one after a collision of its SSRC identifier if it was a sender before,
///   because it "MUST send an RTCP BYE packet for the old identifier" (RFC 3550 §8.2).
/// - If both are zero, there is no BYE packet after a collision either. The bandwidth "applies
///   to the total bandwidth consumed by all RTCP packet types", with BYE packets
///   (RFC 3556 §2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RtcpBandwidth {
    /// The bandwidth for active data senders, in bits per second: S in RFC 3550.
    pub senders: u64,
    /// The bandwidth for the other participants, in bits per second: R in RFC 3550.
    pub receivers: u64,
}

impl RtcpBandwidth {
    /// Whether there is any bandwidth for a participant. `we_sent` is whether it is a sender.
    pub(super) const fn has_share(self, we_sent: bool) -> bool {
        self.receivers > 0 || (we_sent && self.senders > 0)
    }

    /// Whether there is no bandwidth for any participant.
    pub(super) const fn is_zero(self) -> bool {
        self.senders == 0 && self.receivers == 0
    }
}
