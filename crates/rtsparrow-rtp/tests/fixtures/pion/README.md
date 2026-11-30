# RTCP packets written and read by Pion

No other implementation on hand writes application-defined RTCP packets.
These were written by Pion's `rtcp` package, a Go implementation of RTCP
independent of this repository, and read back by it.

- `github.com/pion/rtcp` v1.2.20, built with Go 1.27.4 (installed with `mise`
  for this alone).
- Taken on 2026-12-01.
- `rtcp/NNNN.bin`: one application-defined packet each, as
  `ApplicationDefined.Marshal` wrote it.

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
