# RTCP packets written and read by Pion

No other implementation on hand writes application-defined RTCP packets.
These were written by Pion's `rtcp` package, a Go implementation of RTCP
independent of this repository, and read back by it.

- `github.com/pion/rtcp` v1.2.20, built with Go 1.27.4 (installed with `mise`
  for this alone).
- Taken on 2026-12-01.
- `rtcp/0000.bin` to `0003.bin`: one application-defined packet each, as
  `ApplicationDefined.Marshal` wrote it.
- `rtcp/0004.bin` to `0007.bin`: sender and receiver reports, written later
  the same day; see [Sender and receiver reports](#sender-and-receiver-reports).
- `rtcp/0008.bin` to `0015.bin`: source descriptions, goodbyes, a receiver
  report with profile-specific extensions and private extensions, written
  later the same day (`0015.bin` on 2026-12-02); see
  [Source descriptions and goodbyes](#source-descriptions-and-goodbyes).
- `rtcp/0016.bin` to `0019.bin`: the compound RTCP packets a receiving session
  is to write, written on 2026-12-02; see
  [Compound packets of a receiving session](#compound-packets-of-a-receiving-session).

Pion pads data whose length is not a multiple of four with the padding of the
RTCP header, every padding octet holding the padding length, where RFC 3550
§6.7 asks for data that is a multiple of 32 bits.

| Packet | Subtype | SSRC | Name | Data | Padding |
|---|---|---|---|---|---|
| `0000` | 5 | `0x12345678` | `TEST` | `hi` | 2 octets |
| `0001` | 0 | `0x0a0b0c0d` | `name` | `de ad be ef` | none |
| `0002` | 31 | `0x87654321` | `abcd` | none | none |
| `0003` | 1 | `0x01020304` | `pion` | `three` | 3 octets |

## Procedure

A module of its own, outside this repository, made with `go mod init` and
`go get github.com/pion/rtcp@latest`:

```
module pion-app-fixtures

go 1.27.4

require github.com/pion/rtcp v1.2.20 // indirect
```

```go
// Writes application-defined RTCP packets with pion/rtcp, reads each back with
// the same package, and prints what it reads.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/pion/rtcp"
)

func main() {
	out := os.Args[1]
	packets := []rtcp.ApplicationDefined{
		{SubType: 5, SSRC: 0x12345678, Name: "TEST", Data: []byte("hi")},
		{SubType: 0, SSRC: 0x0a0b0c0d, Name: "name", Data: []byte{0xde, 0xad, 0xbe, 0xef}},
		{SubType: 31, SSRC: 0x87654321, Name: "abcd", Data: []byte{}},
		{SubType: 1, SSRC: 0x01020304, Name: "pion", Data: []byte("three")},
	}
	for index, packet := range packets {
		data, err := packet.Marshal()
		if err != nil {
			panic(err)
		}
		name := fmt.Sprintf("%04d.bin", index)
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			panic(err)
		}
		var read rtcp.ApplicationDefined
		if err := read.Unmarshal(data); err != nil {
			panic(err)
		}
		fmt.Printf("%s (%d octets): subtype %d ssrc 0x%08x name %q data %x\n",
			name, len(data), read.SubType, read.SSRC, read.Name, read.Data)
	}
}
```

`go run . rtcp` writes the files and prints what Pion reads from each:

```
0000.bin (16 octets): subtype 5 ssrc 0x12345678 name "TEST" data 6869
0001.bin (16 octets): subtype 0 ssrc 0x0a0b0c0d name "name" data deadbeef
0002.bin (12 octets): subtype 31 ssrc 0x87654321 name "abcd" data 
0003.bin (20 octets): subtype 1 ssrc 0x01020304 name "pion" data 7468726565
```

tcpdump 4.99.6, as `../ffmpeg/README.md` describes, prints the packet type and
the length in octets only; aiortc does not read application-defined packets:

```
type-0xcc 16
type-0xcc 16
type-0xcc 12
type-0xcc 20
```

## Sender and receiver reports

`rtcp/0004.bin` to `0007.bin` hold one packet each, or a receiver report and a
packet of a type Pion has no type for, as `rtcp.Marshal` wrote them, from
values that the unit tests build in the same way. The unit tests check that
`encode` of those values gives these octets, and that they read as the values.

| File | Contents |
|---|---|
| `0004` | sender report with 3 report blocks, of cumulative numbers of packets lost -1, -8388608 and 8388607 |
| `0005` | receiver report with 31 report blocks |
| `0006` | the sender report of `0004`, with 8 octets of profile-specific extensions |
| `0007` | receiver report with no report block, then a packet of type 210, count 7 and 8 octets after its RTCP header |

Pion takes the cumulative number of packets lost as its 24 bits, so the
program passes a negative number as its two's complement. Pion writes the
RTCP header of the packet of type 210 with `Header.Marshal`, and the packet as
`RawPacket`.

`../aiortc/rtcp/0005.bin` and `0006.bin`, which aiortc wrote from the values of
`0004` and `0005`, are the same octets as these two.

A module of its own, as above:

```
module pion-report-writer

go 1.27.4

require github.com/pion/rtcp v1.2.20 // indirect
```

```go
// Writes sender reports, receiver reports and a packet of a type it has no
// type for with pion/rtcp, one packet or one series of packets a file, reads
// each file back with the same package, and prints what it reads.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/pion/rtcp"
)

// lost is a cumulative number of packets lost as the 24 bits Pion takes.
func lost(value int32) uint32 {
	return uint32(value) & 0xffffff
}

func main() {
	out := os.Args[1]
	blocks := []rtcp.ReceptionReport{
		{SSRC: 0x0a0b0c0d, FractionLost: 128, TotalLost: lost(-1), LastSequenceNumber: 0x00030005, Jitter: 42, LastSenderReport: 0x0da00123, Delay: 0x00028000},
		{SSRC: 0x87654321, FractionLost: 0, TotalLost: lost(-8388608), LastSequenceNumber: 0, Jitter: 0xffffffff, LastSenderReport: 0, Delay: 0},
		{SSRC: 0x11111111, FractionLost: 255, TotalLost: lost(8388607), LastSequenceNumber: 0xffffffff, Jitter: 0, LastSenderReport: 0xffffffff, Delay: 0xffffffff},
	}
	senderReport := rtcp.SenderReport{SSRC: 0x12345678, NTPTime: 0xeeb80da001234567, RTPTime: 0x80000001,
		PacketCount: 0xffffffff, OctetCount: 0x01020304, Reports: blocks}
	withExtensions := senderReport
	withExtensions.ProfileExtensions = []byte{0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7}
	var thirtyOne []rtcp.ReceptionReport
	for i := uint32(0); i < 31; i++ {
		thirtyOne = append(thirtyOne, rtcp.ReceptionReport{SSRC: 0x02000000 | i, FractionLost: uint8(i * 8),
			TotalLost: lost(int32(i)*1000 - 15000), LastSequenceNumber: 0x00050000 | i, Jitter: i, LastSenderReport: i << 16, Delay: i})
	}
	header := rtcp.Header{Count: 7, Type: 210, Length: 2}
	headerBytes, err := header.Marshal()
	if err != nil {
		panic(err)
	}
	raw := rtcp.RawPacket(append(headerBytes, 1, 2, 3, 4, 5, 6, 7, 8))
	files := [][]rtcp.Packet{
		{&senderReport},
		{&rtcp.ReceiverReport{SSRC: 0x0a0b0c0d, Reports: thirtyOne}},
		{&withExtensions},
		{&rtcp.ReceiverReport{SSRC: 0x0a0b0c0d}, &raw},
	}
	for index, packets := range files {
		data, err := rtcp.Marshal(packets)
		if err != nil {
			panic(err)
		}
		name := fmt.Sprintf("%04d.bin", index+4)
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			panic(err)
		}
		read, err := rtcp.Unmarshal(data)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s (%d octets):\n", name, len(data))
		for _, packet := range read {
			fmt.Printf("  %+v\n", packet)
		}
	}
}
```

`go run . rtcp` writes the files and prints what Pion reads back from each.
Each report block is the SSRC, the fraction lost and the cumulative number of
packets lost as 24 unsigned bits (16777215 is -1), and the extended highest
sequence number received:

```
0004.bin (100 octets):
  SenderReport from 12345678
	NTPTime:	17201513757606626663
	RTPTIme:	2147483649
	PacketCount:	4294967295
	OctetCount:	16909060
	SSRC    	Lost	LastSequence
	a0b0c0d	128/16777215	196613
	87654321	0/8388608	0
	11111111	255/8388607	4294967295
	Profile Extension Data: []

0005.bin (752 octets):
  ReceiverReport from a0b0c0d
	SSRC    	Lost	LastSequence
	2000000	0/16762216	327680
	2000001	8/16763216	327681
	2000002	16/16764216	327682
	2000003	24/16765216	327683
	2000004	32/16766216	327684
	2000005	40/16767216	327685
	2000006	48/16768216	327686
	2000007	56/16769216	327687
	2000008	64/16770216	327688
	2000009	72/16771216	327689
	200000a	80/16772216	327690
	200000b	88/16773216	327691
	200000c	96/16774216	327692
	200000d	104/16775216	327693
	200000e	112/16776216	327694
	200000f	120/0	327695
	2000010	128/1000	327696
	2000011	136/2000	327697
	2000012	144/3000	327698
	2000013	152/4000	327699
	2000014	160/5000	327700
	2000015	168/6000	327701
	2000016	176/7000	327702
	2000017	184/8000	327703
	2000018	192/9000	327704
	2000019	200/10000	327705
	200001a	208/11000	327706
	200001b	216/12000	327707
	200001c	224/13000	327708
	200001d	232/14000	327709
	200001e	240/15000	327710
	Profile Extension Data: []

0006.bin (108 octets):
  SenderReport from 12345678
	NTPTime:	17201513757606626663
	RTPTIme:	2147483649
	PacketCount:	4294967295
	OctetCount:	16909060
	SSRC    	Lost	LastSequence
	a0b0c0d	128/16777215	196613
	87654321	0/8388608	0
	11111111	255/8388607	4294967295
	Profile Extension Data: [224 225 226 227 228 229 230 231]

0007.bin (20 octets):
  ReceiverReport from a0b0c0d
	SSRC    	Lost	LastSequence
	Profile Extension Data: []

  RawPacket: [135 210 0 2 1 2 3 4 5 6 7 8]
```

## Source descriptions and goodbyes

`rtcp/0008.bin` to `0015.bin` hold one series of packets each, as
`rtcp.Marshal` wrote them from values. Pion ends the list of items of a chunk,
and pads a reason for leaving, with null octets up to the next 32-bit boundary,
as RFC 3550 §6.5 and §6.6 have it.

| File | Contents |
|---|---|
| `0008` | the values webrtc-rs wrote into `../webrtc-rs/rtcp/0000.bin`: empty receiver report; source description of 3 chunks |
| `0009` | the values of `../webrtc-rs/rtcp/0001.bin`: empty receiver report; goodbye of 2 sources with a reason for leaving of 18 octets |
| `0010` | the values of `../webrtc-rs/rtcp/0002.bin`: empty receiver report; goodbye of 1 source with a reason for leaving of 3 octets |
| `0011` | source description of 7 chunks: no item; items of texts of 0 to 3 octets; 5 items of types 2, 4, 5, 8 and 9, one of them UTF-8 beyond ASCII; an item of 255 octets |
| `0012` | source description of 31 chunks |
| `0013` | 7 goodbyes: no source and no reason; reasons of 1 to 4 octets; a reason of UTF-8 beyond ASCII; 31 sources and a reason of 255 octets |
| `0014` | receiver report with 1 report block, of cumulative number of packets lost -2, and 12 octets of profile-specific extensions |
| `0015` | source description of 1 chunk of 3 private extensions (RFC 3550 §6.5.8): a prefix length of 128 with its prefix string and a value string; a prefix length of 0 and no value string; a prefix of 3 octets and a value string of UTF-8 beyond ASCII |

The unit tests check that `encode` of the same values gives these octets, that
they read as those values, and that the packets of `../webrtc-rs/rtcp/` read
as the values of `0008` to `0010` and encode to their octets. `0008` and
`0009` differ from the octets webrtc-rs wrote only where webrtc-rs deviates
from RFC 3550: the last octet that ends a chunk (`02` where Pion writes `00`),
and the padding bit of the goodbye, which webrtc-rs sets to pad the reason
with one octet of padding where Pion writes a null octet. `0010` is the same
octets as `../webrtc-rs/rtcp/0002.bin`.

Pion takes the text of a private extension as it is, so the program writes
the prefix length octet, the prefix string and the value string into it.
`0015.bin` was added the day after the others, by the same program with the
last series added; it wrote `0008.bin` to `0014.bin` again as the same octets.

Pion writes no reason for leaving when the reason is empty, so no packet here
has an empty reason; see `../encode/README.md`.

A module of its own, as above:

```
module pion-value-writer

go 1.27.4

require github.com/pion/rtcp v1.2.20 // indirect
```

```go
// Writes source descriptions, goodbyes and a receiver report with
// profile-specific extensions with pion/rtcp, one series of packets a file,
// reads each file back with the same package, and prints what it reads.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pion/rtcp"
)

func item(itemType rtcp.SDESType, text string) rtcp.SourceDescriptionItem {
	return rtcp.SourceDescriptionItem{Type: itemType, Text: text}
}

func chunk(source uint32, items ...rtcp.SourceDescriptionItem) rtcp.SourceDescriptionChunk {
	return rtcp.SourceDescriptionChunk{Source: source, Items: items}
}

func main() {
	out := os.Args[1]
	receiverReport := &rtcp.ReceiverReport{SSRC: 0x0a0b0c0d}
	var note strings.Builder
	for i := 0; i < 255; i++ {
		note.WriteByte(byte('a' + i%26))
	}
	var thirtyOneChunks []rtcp.SourceDescriptionChunk
	var thirtyOneSources []uint32
	for i := uint32(0); i < 31; i++ {
		thirtyOneChunks = append(thirtyOneChunks, chunk(0x03000000|i, item(rtcp.SDESCNAME, fmt.Sprintf("source-%02d", i))))
		thirtyOneSources = append(thirtyOneSources, 0x04000000|i)
	}
	files := [][]rtcp.Packet{
		// The values webrtc-rs wrote into ../webrtc-rs/rtcp/0000.bin to 0002.bin.
		{receiverReport, &rtcp.SourceDescription{Chunks: []rtcp.SourceDescriptionChunk{
			chunk(0x0a0b0c0d, item(rtcp.SDESCNAME, "receiver@example.test"), item(rtcp.SDESName, "Receiver"),
				item(rtcp.SDESTool, "webrtc-rs rtcp")),
			chunk(0x12345678, item(rtcp.SDESCNAME, "a")),
			chunk(0x87654321, item(rtcp.SDESNote, note.String()), item(rtcp.SDESEmail, "")),
		}}},
		{receiverReport, &rtcp.Goodbye{Sources: []uint32{0x0a0b0c0d, 0x12345678}, Reason: "camera malfunction"}},
		{receiverReport, &rtcp.Goodbye{Sources: []uint32{0x0a0b0c0d}, Reason: "bye"}},
		// Source descriptions built from values.
		{&rtcp.SourceDescription{Chunks: []rtcp.SourceDescriptionChunk{
			chunk(1),
			chunk(2, item(rtcp.SDESCNAME, "")),
			chunk(3, item(rtcp.SDESCNAME, "a")),
			chunk(4, item(rtcp.SDESCNAME, "ab")),
			chunk(5, item(rtcp.SDESCNAME, "abc")),
			chunk(6, item(rtcp.SDESName, "Tōkyō 東京"), item(rtcp.SDESPhone, "+81 3 0000 0000"),
				item(rtcp.SDESLocation, "Tokyo"), item(rtcp.SDESPrivate, "\x03abcxyz"), item(rtcp.SDESType(9), "unregistered")),
			chunk(7, item(rtcp.SDESTool, strings.Repeat("x", 255))),
		}}},
		{&rtcp.SourceDescription{Chunks: thirtyOneChunks}},
		// Goodbyes built from values.
		{
			&rtcp.Goodbye{},
			&rtcp.Goodbye{Sources: []uint32{1}, Reason: "a"},
			&rtcp.Goodbye{Sources: []uint32{2}, Reason: "ab"},
			&rtcp.Goodbye{Sources: []uint32{3}, Reason: "abc"},
			&rtcp.Goodbye{Sources: []uint32{4}, Reason: "abcd"},
			&rtcp.Goodbye{Sources: []uint32{5}, Reason: "さようなら"},
			&rtcp.Goodbye{Sources: thirtyOneSources, Reason: strings.Repeat("y", 255)},
		},
		// A receiver report with profile-specific extensions.
		{&rtcp.ReceiverReport{SSRC: 0x0a0b0c0d, Reports: []rtcp.ReceptionReport{
			{SSRC: 0x12345678, FractionLost: 64, TotalLost: 0xfffffe, LastSequenceNumber: 0x00010203, Jitter: 99,
				LastSenderReport: 0x0da00123, Delay: 0x00010000},
		}, ProfileExtensions: []byte{0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb}}},
		// Private extensions: a prefix of 128 octets, an empty prefix and
		// value, and a value of UTF-8 beyond ASCII.
		{&rtcp.SourceDescription{Chunks: []rtcp.SourceDescriptionChunk{
			chunk(8, item(rtcp.SDESPrivate, "\x80"+strings.Repeat("p", 128)+"value"),
				item(rtcp.SDESPrivate, "\x00"), item(rtcp.SDESPrivate, "\x03abcvalue ü")),
		}}},
	}
	for index, packets := range files {
		data, err := rtcp.Marshal(packets)
		if err != nil {
			panic(err)
		}
		name := fmt.Sprintf("%04d.bin", index+8)
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			panic(err)
		}
		read, err := rtcp.Unmarshal(data)
		if err != nil {
			panic(err)
		}
		fmt.Printf("%s (%d octets):\n", name, len(data))
		for _, packet := range read {
			switch p := packet.(type) {
			case *rtcp.SourceDescription:
				fmt.Printf(" SDES chunks %d\n", len(p.Chunks))
				for _, c := range p.Chunks {
					fmt.Printf("  chunk 0x%08x items %d\n", c.Source, len(c.Items))
					for _, i := range c.Items {
						fmt.Printf("   item %d len %d %q\n", i.Type, len(i.Text), i.Text)
					}
				}
			case *rtcp.Goodbye:
				fmt.Printf(" BYE sources %d %x reason len %d %q\n", len(p.Sources), p.Sources, len(p.Reason), p.Reason)
			case *rtcp.ReceiverReport:
				fmt.Printf(" RR ssrc 0x%08x blocks %d extensions %x\n", p.SSRC, len(p.Reports), p.ProfileExtensions)
				for _, r := range p.Reports {
					fmt.Printf("  block ssrc 0x%08x fraction %d lost %d highest 0x%08x jitter %d lsr 0x%08x dlsr 0x%08x\n",
						r.SSRC, r.FractionLost, r.TotalLost, r.LastSequenceNumber, r.Jitter, r.LastSenderReport, r.Delay)
				}
			default:
				fmt.Printf(" other %T\n", p)
			}
		}
	}
}
```

`go run . rtcp` writes the files and prints what Pion reads back from each.
For a source description, each item is its type, its length and its text; for
a goodbye, the sources and the reason for leaving; a report block is printed
as in [Sender and receiver reports](#sender-and-receiver-reports):

```
0008.bin (340 octets):
 RR ssrc 0x0a0b0c0d blocks 0 extensions 
 SDES chunks 3
  chunk 0x0a0b0c0d items 3
   item 1 len 21 "receiver@example.test"
   item 2 len 8 "Receiver"
   item 6 len 14 "webrtc-rs rtcp"
  chunk 0x12345678 items 1
   item 1 len 1 "a"
  chunk 0x87654321 items 2
   item 7 len 255 "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstu"
   item 3 len 0 ""
0009.bin (40 octets):
 RR ssrc 0x0a0b0c0d blocks 0 extensions 
 BYE sources 2 [a0b0c0d 12345678] reason len 18 "camera malfunction"
0010.bin (20 octets):
 RR ssrc 0x0a0b0c0d blocks 0 extensions 
 BYE sources 1 [a0b0c0d] reason len 3 "bye"
0011.bin (384 octets):
 SDES chunks 7
  chunk 0x00000001 items 0
  chunk 0x00000002 items 1
   item 1 len 0 ""
  chunk 0x00000003 items 1
   item 1 len 1 "a"
  chunk 0x00000004 items 1
   item 1 len 2 "ab"
  chunk 0x00000005 items 1
   item 1 len 3 "abc"
  chunk 0x00000006 items 5
   item 2 len 14 "Tōkyō 東京"
   item 4 len 15 "+81 3 0000 0000"
   item 5 len 5 "Tokyo"
   item 8 len 7 "\x03abcxyz"
   item 9 len 12 "unregistered"
  chunk 0x00000007 items 1
   item 6 len 255 "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
0012.bin (500 octets):
 SDES chunks 31
  chunk 0x03000000 items 1
   item 1 len 9 "source-00"
  chunk 0x03000001 items 1
   item 1 len 9 "source-01"
  chunk 0x03000002 items 1
   item 1 len 9 "source-02"
  chunk 0x03000003 items 1
   item 1 len 9 "source-03"
  chunk 0x03000004 items 1
   item 1 len 9 "source-04"
  chunk 0x03000005 items 1
   item 1 len 9 "source-05"
  chunk 0x03000006 items 1
   item 1 len 9 "source-06"
  chunk 0x03000007 items 1
   item 1 len 9 "source-07"
  chunk 0x03000008 items 1
   item 1 len 9 "source-08"
  chunk 0x03000009 items 1
   item 1 len 9 "source-09"
  chunk 0x0300000a items 1
   item 1 len 9 "source-10"
  chunk 0x0300000b items 1
   item 1 len 9 "source-11"
  chunk 0x0300000c items 1
   item 1 len 9 "source-12"
  chunk 0x0300000d items 1
   item 1 len 9 "source-13"
  chunk 0x0300000e items 1
   item 1 len 9 "source-14"
  chunk 0x0300000f items 1
   item 1 len 9 "source-15"
  chunk 0x03000010 items 1
   item 1 len 9 "source-16"
  chunk 0x03000011 items 1
   item 1 len 9 "source-17"
  chunk 0x03000012 items 1
   item 1 len 9 "source-18"
  chunk 0x03000013 items 1
   item 1 len 9 "source-19"
  chunk 0x03000014 items 1
   item 1 len 9 "source-20"
  chunk 0x03000015 items 1
   item 1 len 9 "source-21"
  chunk 0x03000016 items 1
   item 1 len 9 "source-22"
  chunk 0x03000017 items 1
   item 1 len 9 "source-23"
  chunk 0x03000018 items 1
   item 1 len 9 "source-24"
  chunk 0x03000019 items 1
   item 1 len 9 "source-25"
  chunk 0x0300001a items 1
   item 1 len 9 "source-26"
  chunk 0x0300001b items 1
   item 1 len 9 "source-27"
  chunk 0x0300001c items 1
   item 1 len 9 "source-28"
  chunk 0x0300001d items 1
   item 1 len 9 "source-29"
  chunk 0x0300001e items 1
   item 1 len 9 "source-30"
0013.bin (464 octets):
 BYE sources 0 [] reason len 0 ""
 BYE sources 1 [1] reason len 1 "a"
 BYE sources 1 [2] reason len 2 "ab"
 BYE sources 1 [3] reason len 3 "abc"
 BYE sources 1 [4] reason len 4 "abcd"
 BYE sources 1 [5] reason len 15 "さようなら"
 BYE sources 31 [4000000 4000001 4000002 4000003 4000004 4000005 4000006 4000007 4000008 4000009 400000a 400000b 400000c 400000d 400000e 400000f 4000010 4000011 4000012 4000013 4000014 4000015 4000016 4000017 4000018 4000019 400001a 400001b 400001c 400001d 400001e] reason len 255 "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"
0014.bin (44 octets):
 RR ssrc 0x0a0b0c0d blocks 1 extensions e0e1e2e3e4e5e6e7e8e9eaeb
  block ssrc 0x12345678 fraction 64 lost 16777214 highest 0x00010203 jitter 99 lsr 0x0da00123 dlsr 0x00010000
0015.bin (164 octets):
 SDES chunks 1
  chunk 0x00000008 items 3
   item 8 len 134 "\x80ppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppvalue"
   item 8 len 1 "\x00"
   item 8 len 12 "\x03abcvalue ü"
```

## Compound packets of a receiving session

`rtcp/0016.bin` to `0026.bin` hold the compound RTCP packet that the session
tests (`src/session.rs`) expect `Session::poll_transmit` to write, as
`rtcp.Marshal` wrote it from values: a receiver report, or two, and a source
description of one chunk with the CNAME `receiver@example.com`, both from SSRC
0x11131517, the SSRC the tests' seed (the octets 1 to 32) draws. The tests
compare what the session writes with these octets.

| File | Report blocks |
|---|---|
| `0016` | none: an empty receiver report |
| `0017` | SSRC 0x12345678: fraction lost 0, cumulative number of packets lost 0, extended highest sequence number received 1008, interarrival jitter 1308, last SR timestamp 0x0d92d8d4 (the middle 32 bits of the NTP timestamp 0xeeb80d92d8d4fdf3 of the sender report in `../ffmpeg/rtcp/0000.bin`), delay since last SR 103006 (1.57174963 s in units of 1/65536 s) |
| `0018` | SSRC 1 to 32, each with extended highest sequence number received 1001 and every other field 0: 31 in the first receiver report, 1 in a second |
| `0019` | SSRC 0x12345678: fraction lost 85 (3 of 9 packets expected lost, times 256), cumulative number of packets lost 3, extended highest sequence number received 1009, every other field 0 |
| `0020` | SSRC 1 and 2, each with extended highest sequence number received 1001 and every other field 0 |
| `0021` | SSRC 3 and 1, in that order, each with extended highest sequence number received 1002 and every other field 0 |
| `0022` | SSRC 2, with extended highest sequence number received 1002 and every other field 0 |
| `0023` | SSRC 3 and 1, in that order, each with extended highest sequence number received 1003 and every other field 0 |
| `0024` | SSRC 1 to 31 of `0018`, in one receiver report |
| `0025` | SSRC 32 of `0018` |
| `0026` | SSRC 1, 2 and 3, each with extended highest sequence number received 1002 and every other field 0 |
| `0027` | none, and a goodbye of 0x11131517 without a reason for leaving after the source description: the compound BYE packet |
| `0028` | as `0027`, with the reason for leaving `camera malfunction` |

`0020` to `0023` are the compound packets of three sources written with room
for two report blocks (88 octets), which take turns; `0024` and `0025`, those
of 32 sources written with room for 31 blocks and then with room for all;
`0026`, that of the three sources written with room for all after a subset
that ended at source 2.
They were added later, by the same program with those packets added; it wrote `0016.bin` to `0019.bin` again as the same octets.
`0027` and `0028` were added later still, on 2026-12-02, with the goodbye that the program reads as well; it wrote `0016.bin` to `0026.bin` again as the same octets.

The values come from the inputs of each test, as its comment works out; the
interarrival jitter of `0017` is what the session reads of the source, which
the reception statistics tests check against RFC 3550 Appendix A.8.

A module of its own, as above:

```
module pion-session-reports

go 1.27.4

require github.com/pion/rtcp v1.2.20 // indirect
```

```go
// Writes, with pion/rtcp, the compound RTCP packets a receiving session is
// expected to write ("write <dir>"), or reads compound RTCP packets and prints
// every field Pion reads ("read <files>...").
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/pion/rtcp"
)

const ssrc = 0x11131517

func cname() *rtcp.SourceDescription {
	return &rtcp.SourceDescription{Chunks: []rtcp.SourceDescriptionChunk{
		{Source: ssrc, Items: []rtcp.SourceDescriptionItem{{Type: rtcp.SDESCNAME, Text: "receiver@example.com"}}},
	}}
}

// block is a report block of source with extended highest sequence number
// received highest, and every other field 0.
func block(source, highest uint32) rtcp.ReceptionReport {
	return rtcp.ReceptionReport{SSRC: source, LastSequenceNumber: highest}
}

func main() {
	if os.Args[1] == "read" {
		for _, path := range os.Args[2:] {
			data, err := os.ReadFile(path)
			if err != nil {
				panic(err)
			}
			packets, err := rtcp.Unmarshal(data)
			if err != nil {
				panic(err)
			}
			fmt.Printf("%s (%d octets):\n", filepath.Base(path), len(data))
			for _, packet := range packets {
				switch p := packet.(type) {
				case *rtcp.ReceiverReport:
					fmt.Printf(" RR ssrc 0x%08x blocks %d extensions %d\n", p.SSRC, len(p.Reports), len(p.ProfileExtensions))
					for _, r := range p.Reports {
						fmt.Printf("  block ssrc 0x%08x fraction %d lost %d highest %d jitter %d lsr 0x%08x dlsr %d\n",
							r.SSRC, r.FractionLost, r.TotalLost, r.LastSequenceNumber, r.Jitter, r.LastSenderReport, r.Delay)
					}
				case *rtcp.SourceDescription:
					fmt.Printf(" SDES chunks %d\n", len(p.Chunks))
					for _, c := range p.Chunks {
						for _, i := range c.Items {
							fmt.Printf("  chunk 0x%08x item %d %q\n", c.Source, i.Type, i.Text)
						}
					}
				case *rtcp.Goodbye:
					fmt.Printf(" BYE sources %d reason %q\n", len(p.Sources), p.Reason)
					for _, s := range p.Sources {
						fmt.Printf("  source 0x%08x\n", s)
					}
				default:
					fmt.Printf(" %T\n", p)
				}
			}
		}
		return
	}
	out := os.Args[2]
	var thirtyOne, one []rtcp.ReceptionReport
	for source := uint32(1); source <= 32; source++ {
		block := rtcp.ReceptionReport{SSRC: source, LastSequenceNumber: 1001}
		if source <= 31 {
			thirtyOne = append(thirtyOne, block)
		} else {
			one = append(one, block)
		}
	}
	files := [][]rtcp.Packet{
		// No source heard: an empty receiver report.
		{&rtcp.ReceiverReport{SSRC: ssrc}, cname()},
		// A source that sent a sender report and RTP packets.
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: []rtcp.ReceptionReport{
			{SSRC: 0x12345678, FractionLost: 0, TotalLost: 0, LastSequenceNumber: 1008, Jitter: 1308,
				LastSenderReport: 0x0d92d8d4, Delay: 103006},
		}}, cname()},
		// 32 sources: 31 report blocks, then one more receiver report.
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: thirtyOne}, &rtcp.ReceiverReport{SSRC: ssrc, Reports: one}, cname()},
		// A source of which 3 of the 9 packets expected were lost.
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: []rtcp.ReceptionReport{
			{SSRC: 0x12345678, FractionLost: 85, TotalLost: 3, LastSequenceNumber: 1009, Jitter: 0,
				LastSenderReport: 0, Delay: 0},
		}}, cname()},
		// Sources 1 to 3 with room for two report blocks, round-robin:
		// 1 and 2 at 1001; 3 and 1 at 1002; 2 at 1002 alone; 3 and 1 at 1003.
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: []rtcp.ReceptionReport{block(1, 1001), block(2, 1001)}}, cname()},
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: []rtcp.ReceptionReport{block(3, 1002), block(1, 1002)}}, cname()},
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: []rtcp.ReceptionReport{block(2, 1002)}}, cname()},
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: []rtcp.ReceptionReport{block(3, 1003), block(1, 1003)}}, cname()},
		// 32 sources with room for 31 report blocks: 1 to 31; then 32.
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: thirtyOne}, cname()},
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: one}, cname()},
		// Sources 1 to 3 after a subset that ended at 2, with room for all:
		// in the order of their SSRC, at 1002.
		{&rtcp.ReceiverReport{SSRC: ssrc, Reports: []rtcp.ReceptionReport{block(1, 1002), block(2, 1002), block(3, 1002)}}, cname()},
		// The compound BYE packet of a session that leaves: an empty receiver
		// report, the source description, and a goodbye without a reason; and
		// with one.
		{&rtcp.ReceiverReport{SSRC: ssrc}, cname(), &rtcp.Goodbye{Sources: []uint32{ssrc}}},
		{&rtcp.ReceiverReport{SSRC: ssrc}, cname(), &rtcp.Goodbye{Sources: []uint32{ssrc}, Reason: "camera malfunction"}},
	}
	for index, packets := range files {
		data, err := rtcp.Marshal(packets)
		if err != nil {
			panic(err)
		}
		name := fmt.Sprintf("%04d.bin", index+16)
		if err := os.WriteFile(filepath.Join(out, name), data, 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("%s (%d octets)\n", name, len(data))
	}
}
```

`go run . write rtcp` writes the files. `go run . read <files>` reads compound
RTCP packets: given what the session wrote in each of the four tests, Pion
read:

```
written0.bin (40 octets):
 RR ssrc 0x11131517 blocks 0 extensions 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written1.bin (64 octets):
 RR ssrc 0x11131517 blocks 1 extensions 0
  block ssrc 0x12345678 fraction 0 lost 0 highest 1008 jitter 1308 lsr 0x0d92d8d4 dlsr 103006
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written2.bin (816 octets):
 RR ssrc 0x11131517 blocks 31 extensions 0
  block ssrc 0x00000001 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
  block ssrc 0x00000002 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
  ... (28 more blocks of the same values, SSRC counting up)
  block ssrc 0x0000001f fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
 RR ssrc 0x11131517 blocks 1 extensions 0
  block ssrc 0x00000020 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written3.bin (64 octets):
 RR ssrc 0x11131517 blocks 1 extensions 0
  block ssrc 0x12345678 fraction 85 lost 3 highest 1009 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
```

aiortc 1.17.0 read the same octets as the same values, with this program, run
as `python read.py <files>` in the virtual environment of `../aiortc/README.md`:

```python
"""Read each compound RTCP packet file given with aiortc 1.17.0, and print every field it reads."""
import pathlib, sys
from aiortc.rtp import RtcpPacket, RtcpRrPacket, RtcpSdesPacket
for name in sys.argv[1:]:
    data = pathlib.Path(name).read_bytes()
    print(f"{pathlib.Path(name).name} ({len(data)} octets):")
    for packet in RtcpPacket.parse(data):
        if isinstance(packet, RtcpRrPacket):
            print(f" RR ssrc {packet.ssrc:#010x} blocks {len(packet.reports)}")
            for r in packet.reports:
                print(f"  block ssrc {r.ssrc:#010x} fraction {r.fraction_lost} lost {r.packets_lost} highest {r.highest_sequence} jitter {r.jitter} lsr {r.lsr:#010x} dlsr {r.dlsr}")
        elif isinstance(packet, RtcpSdesPacket):
            print(f" SDES chunks {len(packet.chunks)}")
            for chunk in packet.chunks:
                for item_type, value in chunk.items:
                    print(f"  chunk {chunk.ssrc:#010x} item {item_type} {value!r}")
        else:
            print(f" {type(packet).__name__}")
```

```
written0.bin (40 octets):
 RR ssrc 0x11131517 blocks 0
 SDES chunks 1
  chunk 0x11131517 item 1 b'receiver@example.com'
written1.bin (64 octets):
 RR ssrc 0x11131517 blocks 1
  block ssrc 0x12345678 fraction 0 lost 0 highest 1008 jitter 1308 lsr 0x0d92d8d4 dlsr 103006
 SDES chunks 1
  chunk 0x11131517 item 1 b'receiver@example.com'
written2.bin (816 octets):
 RR ssrc 0x11131517 blocks 31
  block ssrc 0x00000001 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
  block ssrc 0x00000002 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
  ... (28 more blocks of the same values, SSRC counting up)
  block ssrc 0x0000001f fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
 RR ssrc 0x11131517 blocks 1
  block ssrc 0x00000020 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 b'receiver@example.com'
written3.bin (64 octets):
 RR ssrc 0x11131517 blocks 1
  block ssrc 0x12345678 fraction 85 lost 3 highest 1009 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 b'receiver@example.com'
```

What the session wrote in each test was the same octets as the file of that
test.

Pion and aiortc read, with the programs above, what the session wrote in the
tests of the report blocks that do not all fit: the three sources with room
for two blocks, then none, then two, two and two (`written0.bin` to
`written4.bin`), and the 32 sources with room for 31 blocks and then for all
(`written5.bin`, `written6.bin`), and the three sources with room for all
after a subset (`written7.bin`). Each was the same octets as the file the
test expects (`0020`, `0016`, `0021`, `0022`, `0023`, `0024`, `0025`, `0026`), and
aiortc read the same values as Pion. Pion read:

```
written0.bin (88 octets):
 RR ssrc 0x11131517 blocks 2 extensions 0
  block ssrc 0x00000001 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
  block ssrc 0x00000002 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written1.bin (40 octets):
 RR ssrc 0x11131517 blocks 0 extensions 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written2.bin (88 octets):
 RR ssrc 0x11131517 blocks 2 extensions 0
  block ssrc 0x00000003 fraction 0 lost 0 highest 1002 jitter 0 lsr 0x00000000 dlsr 0
  block ssrc 0x00000001 fraction 0 lost 0 highest 1002 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written3.bin (64 octets):
 RR ssrc 0x11131517 blocks 1 extensions 0
  block ssrc 0x00000002 fraction 0 lost 0 highest 1002 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written4.bin (88 octets):
 RR ssrc 0x11131517 blocks 2 extensions 0
  block ssrc 0x00000003 fraction 0 lost 0 highest 1003 jitter 0 lsr 0x00000000 dlsr 0
  block ssrc 0x00000001 fraction 0 lost 0 highest 1003 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written5.bin (784 octets):
 RR ssrc 0x11131517 blocks 31 extensions 0
  block ssrc 0x00000001 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
  ... (29 more blocks of the same values, SSRC counting up)
  block ssrc 0x0000001f fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written6.bin (64 octets):
 RR ssrc 0x11131517 blocks 1 extensions 0
  block ssrc 0x00000020 fraction 0 lost 0 highest 1001 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
written7.bin (112 octets):
 RR ssrc 0x11131517 blocks 3 extensions 0
  block ssrc 0x00000001 fraction 0 lost 0 highest 1002 jitter 0 lsr 0x00000000 dlsr 0
  block ssrc 0x00000002 fraction 0 lost 0 highest 1002 jitter 0 lsr 0x00000000 dlsr 0
  block ssrc 0x00000003 fraction 0 lost 0 highest 1002 jitter 0 lsr 0x00000000 dlsr 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
```

### The compound BYE packets a session writes

On 2026-12-02, a program that drives `rtsparrow_rtp::session` through its
public API only, from a crate of its own that depends on this one by path,
joined a session of the tests' seed and CNAME, wrote its first compound RTCP
packet, left with no reason for leaving, with `camera malfunction`, with an
empty one, and with one of 255 octets of `x`, and saved each compound BYE
packet that `poll_transmit` then wrote (`written0.bin` to `written3.bin`).
The first two were the same octets as `0027.bin` and `0028.bin`. Pion read,
with the program above:

```
written0.bin (48 octets):
 RR ssrc 0x11131517 blocks 0 extensions 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
 BYE sources 1 reason ""
  source 0x11131517
written1.bin (68 octets):
 RR ssrc 0x11131517 blocks 0 extensions 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
 BYE sources 1 reason "camera malfunction"
  source 0x11131517
written2.bin (52 octets):
 RR ssrc 0x11131517 blocks 0 extensions 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
 BYE sources 1 reason ""
  source 0x11131517
written3.bin (304 octets):
 RR ssrc 0x11131517 blocks 0 extensions 0
 SDES chunks 1
  chunk 0x11131517 item 1 "receiver@example.com"
 BYE sources 1 reason "x...x" (255 octets of x)
  source 0x11131517
```

Pion reads an empty reason and no reason alike. aiortc 1.17.0, which reads no
reason for leaving, read the other fields alike, with this program run as
`python read_bye.py <files>` in the virtual environment of
`../aiortc/README.md`:

```python
"""Read each compound RTCP packet file given with aiortc 1.17.0, and print every field it reads; aiortc reads no reason for leaving."""
import pathlib, sys
from aiortc.rtp import RtcpPacket, RtcpRrPacket, RtcpSdesPacket, RtcpByePacket
for name in sys.argv[1:]:
    data = pathlib.Path(name).read_bytes()
    print(f"{pathlib.Path(name).name} ({len(data)} octets):")
    for packet in RtcpPacket.parse(data):
        if isinstance(packet, RtcpRrPacket):
            print(f" RR ssrc {packet.ssrc:#010x} blocks {len(packet.reports)}")
        elif isinstance(packet, RtcpSdesPacket):
            print(f" SDES chunks {len(packet.chunks)}")
            for chunk in packet.chunks:
                for item_type, value in chunk.items:
                    print(f"  chunk {chunk.ssrc:#010x} item {item_type} {value!r}")
        elif isinstance(packet, RtcpByePacket):
            print(f" BYE sources {[f'{s:#010x}' for s in packet.sources]}")
        else:
            print(f" {type(packet).__name__}")
```

```
written0.bin (48 octets):
 RR ssrc 0x11131517 blocks 0
 SDES chunks 1
  chunk 0x11131517 item 1 b'receiver@example.com'
 BYE sources ['0x11131517']
written1.bin (68 octets):
 RR ssrc 0x11131517 blocks 0
 SDES chunks 1
  chunk 0x11131517 item 1 b'receiver@example.com'
 BYE sources ['0x11131517']
written2.bin (52 octets):
 RR ssrc 0x11131517 blocks 0
 SDES chunks 1
  chunk 0x11131517 item 1 b'receiver@example.com'
 BYE sources ['0x11131517']
written3.bin (304 octets):
 RR ssrc 0x11131517 blocks 0
 SDES chunks 1
  chunk 0x11131517 item 1 b'receiver@example.com'
 BYE sources ['0x11131517']
```

tcpdump 4.99.6, given the files wrapped in UDP as `../ffmpeg/README.md`
describes, read the length in octets of the source description and of the
goodbye, and so where each RTCP packet ends:

```
 rr sdes 32 bye 8
 rr sdes 32 bye 28
 rr sdes 32 bye 12
 rr sdes 32 bye 264
```
