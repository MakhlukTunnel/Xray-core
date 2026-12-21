// Independent Go peer for increment 189 transport/internet/grpc/encoding.
// Build from the read-only baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-grpc189-go \
//	  ~/workspace/projects/xray-rs/testing/interop/grpc/remoteaddr.go
//
// remoteAddrFromContext is unexported, so this driver prints
// "<index> <family> <String()>" through the exported
// common/net.ParseAddress it relies on, compared against the Rust
// parse_address_go in remoteaddr_test.rs. The three
// TestRemoteAddrFromContext cases are mirrored in that file and
// also run from the baseline itself. Keep the input list in sync.
package main

import (
	"fmt"

	"github.com/xtls/xray-core/common/net"
)

var inputs = []string{
	"2.2.2.2",
	"[2001:db8::1]",
	"2001:db8::9",
	"::ffff:198.51.100.9",
	" 198.51.100.10 ",
	" [2001:db8::1] ",
	"domain.example",
	"",
	"[]",
	"02.2.2.2",
	"198.51.100.8:80",
	"localhost",
	"0.0.0.0",
	"::",
	"[::1]",
	"fe80::1%eth0",
}

func main() {
	for i, input := range inputs {
		addr := net.ParseAddress(input)
		family := "domain"
		switch addr.Family() {
		case net.AddressFamilyIPv4:
			family = "ipv4"
		case net.AddressFamilyIPv6:
			family = "ipv6"
		}
		fmt.Printf("%d %s %s\n", i, family, addr.String())
	}
}
