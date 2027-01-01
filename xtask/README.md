# xtask

The commands that make the fixtures of the tests, run as `cargo xtask <command>`.
The tests and CI do not run them: they read the committed fixtures.

## rtptools

The commands work with `rtpsend` and `rtpdump` of
[rtptools](https://github.com/irtlab/rtptools), at commit 520c0a3. Build it outside
this repository:

```sh
git clone https://github.com/irtlab/rtptools.git
cd rtptools
git checkout 520c0a3
./configure && make
```

Do not change its source. The fixtures are evidence because the tool is not ours.

```sh
# Write each packet of a dump file to <output directory>/<index>-<rtp|rtcp>.bin.
cargo xtask extract <rtptools>/bark.rtp <output directory>

# Write the packet that rtpsend makes from a description of one packet.
cargo xtask send --rtptools <rtptools> <description> <output file>

# Print what rtpdump reads in a packet.
cargo xtask read --rtptools <rtptools> <rtp|rtcp> <file>
```

In a reading, the time, the length and the address at the start are not in the
packet. The `len` of an RTCP packet is its length field: 32-bit words, without the
header.

A description has the form that `rtpdump -F ascii` prints, after a time:

```text
0.0 RTP v=2 p=0 x=0 cc=0 m=1 pt=96 seq=4660 ts=305419896 ssrc=0x89abcdef data=0102
0.0 RTCP (BYE p=0 count=1 len=1 (ssrc=0x1020304 ) )
```

`rtpsend` reports few mistakes, so compare the description with what `rtpdump`
reads:

- A space is needed before each closing parenthesis.
- An item that it does not know, or a value that it cannot parse, can become zero.
- `cc` comes before `csrc[0]`, and `ext_type`, `ext_len` and `ext_data` come after
  the CSRC list, in this order.
- Keep the text of an RTCP packet under 1024 octets, the size of its buffer. A longer
  one makes it crash.

That the two agree is not enough. The values that this crate decodes must agree
too, because on a little-endian host both programs have the same error in two
fields: the CSRC identifiers, which are in host byte order, and the first octet of
the cumulative number of packets lost.

## The encoder of `rtsparrow-rtp-proto`

For what `rtpsend` cannot make, the encoder of this repository makes the packet:

```sh
# Write the packets of tests/fixtures/encoder to <output directory>/<fixture>.bin.
cargo xtask encode <output directory>
```

The values are in `xtask/src/encoder.rs`. Such a packet is evidence only together
with what `rtpdump` reads in it. If the reading is not the values, do not commit the
packet.

## The code of RFC 3550, Appendix A

The RFC has C code that reads and writes packets, and that calculates the RTCP
transmission interval, the average size of the RTCP packets, the effect of a BYE packet
on the next transmission, and the statistics of a reception report block. It is not in
this repository: the command takes it out of the text of the RFC, which is at
<https://www.rfc-editor.org/rfc/rfc3550.txt>, compiles it in a temporary directory
with `xtask/src/appendix_a/harness.c`, and runs it. It needs GCC.

```sh
# Write the files of <fixtures directory>/appendix_a, from the other fixtures too.
cargo xtask appendix-a <text of RFC 3550> <fixtures directory>
```

The structures of the RFC are only valid on a big-endian host. The harness has GCC
give them that byte order with `#pragma scalar_storage_order`, and does not change
them. In the code, it puts a statement in place of the comments that stand for what
to do about a mistake. It replaces `drand48`, so that the random numbers are inputs.
