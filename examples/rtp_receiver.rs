//! Receives RTP packets of PCMU, and sends RTCP reports on them.
//!
//! ```text
//! cargo run --example rtp_receiver -- <local address> <remote address> <seconds>
//! ```
//!
//! The addresses are those for RTP, such as `127.0.0.1:5004`. RTCP uses the next higher ports.
//! The program takes part in the session for the seconds given, then leaves. It sends a BYE
//! packet then, unless it has sent no RTCP packet before.
//!
//! It ends on time only if the reader of its output keeps up: it waits for the output, a pipe
//! for example, before it does anything else. In a session of more than 50 members, or once
//! there were more than 64 other sources at a time, it also waits before it sends the BYE packet
//! (RFC 3550 §6.3.7).
//!
//! An error of a socket ends it early. If the system refuses to send to the remote address, that
//! is at the first RTCP packet, about 1 to 3 seconds after the start. An error of the output ends
//! it early too, such as at the next line after `head` has closed it.
//!
//! It prints a line for each RTP packet and for each packet of a compound RTCP packet: the
//! seconds since the start, `in` or `out`, and the main fields. A packet that it cannot accept
//! is printed as `rejected`, with the reason, and the program goes on.
//!
//! To try it, let ffmpeg send a tone in another terminal, for 10 seconds:
//!
//! ```text
//! cargo run --example rtp_receiver -- 127.0.0.1:5004 127.0.0.1:5006 15
//! ffmpeg -re -f lavfi -i sine=duration=10:sample_rate=8000 -c:a pcm_mulaw -f rtp rtp://127.0.0.1:5004
//! ```

mod endpoint;

use std::error::Error;

use endpoint::{Arguments, Endpoint};

fn main() -> Result<(), Box<dyn Error>> {
    let arguments = Arguments::parse()?;
    let mut endpoint = Endpoint::join(&arguments)?;
    while endpoint.now() < arguments.end {
        endpoint.poll()?;
    }
    endpoint.leave()
}
