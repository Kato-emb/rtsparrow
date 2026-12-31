//! The commands that work with rtptools.

mod dump;

use std::{
    fs,
    io::{self, Write},
    net::{Ipv4Addr, UdpSocket},
    path::Path,
    process::{Command, Stdio},
};

pub(crate) use dump::Protocol;

use crate::{Result, at, check};

/// Writes each packet of a dump file to a file.
pub(crate) fn extract(dump: &Path, output: &Path) -> Result<()> {
    let dump = at(dump, fs::read(dump))?;
    let packets = dump::parse(&dump)?;
    at(output, fs::create_dir_all(output))?;
    for (index, (protocol, octets)) in packets.iter().enumerate() {
        let protocol = match protocol {
            Protocol::Rtp => "rtp",
            Protocol::Rtcp => "rtcp",
        };
        let file = output.join(format!("{index:02}-{protocol}.bin"));
        at(&file, fs::write(&file, octets))?;
    }
    Ok(())
}

/// Writes the packet that `rtpsend` makes from a description.
pub(crate) fn send(rtptools: &Path, description: &Path, output: &Path) -> Result<()> {
    let (rtp, rtcp) = bind_port_pair()?;
    // One packet for each run: `rtpsend` does not clear its buffer between
    // packets, so octets it forgets to write would be those of the packet before.
    let rtpsend = rtptools.join("rtpsend");
    let status = Command::new(&rtpsend)
        .arg("-f")
        .arg(description)
        .arg(format!("127.0.0.1/{}", rtp.local_addr()?.port()))
        .status();
    check(&rtpsend, at(&rtpsend, status)?)?;

    let mut datagrams = Vec::new();
    for socket in [rtp, rtcp] {
        socket.set_nonblocking(true)?;
        loop {
            let mut datagram = vec![0; 65536];
            match socket.recv(&mut datagram) {
                Ok(len) => {
                    datagram.truncate(len);
                    datagrams.push(datagram);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
    }
    let [datagram] = datagrams.as_slice() else {
        return Err(format!("rtpsend sent {} packets, not 1", datagrams.len()).into());
    };
    at(output, fs::write(output, datagram))
}

/// Prints what `rtpdump` reads in a packet.
pub(crate) fn read(rtptools: &Path, protocol: Protocol, file: &Path) -> Result<()> {
    let dump = dump::build(protocol, &at(file, fs::read(file))?)?;
    let rtpdump = rtptools.join("rtpdump");
    let child = Command::new(&rtpdump)
        // Not `ascii`: it leaves out the octets after the header of an RTP packet.
        .args(["-F", "hex"])
        .stdin(Stdio::piped())
        // What `rtpdump` rejects in a packet is part of its reading.
        .stderr(io::stdout())
        .spawn();
    let mut child = at(&rtpdump, child)?;
    if let Some(stdin) = &mut child.stdin {
        stdin.write_all(&dump)?;
    }
    check(&rtpdump, child.wait()?)
}

/// Binds an even port, for RTP, and the next one, for RTCP.
fn bind_port_pair() -> Result<(UdpSocket, UdpSocket)> {
    for _ in 0..100 {
        let rtp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = rtp.local_addr()?.port();
        if port % 2 == 0 {
            if let Ok(rtcp) = UdpSocket::bind((Ipv4Addr::LOCALHOST, port.saturating_add(1))) {
                return Ok((rtp, rtcp));
            }
        }
    }
    Err("no free pair of ports".into())
}
