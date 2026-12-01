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
