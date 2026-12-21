// Independent Go peer for finalmask xdns interop.
// Modes: server (echo, prints listen addr), client <resolverAddr>
// (writes payloads through a Go xdns client, verifies echo).
package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

func config(resolverAddr string) *xdns.Config {
	return &xdns.Config{
		Domains: []*xdns.DomainProto{{
			Name:       "t.example.com",
			LenLimit:   255,
			LabelLimit: 63,
			Types:      []int32{16, 1},
			Edns0:      4096,
		}},
		Resolvers: []*xdns.ResolverProto{{
			Type: "udp",
			Addr: resolverAddr,
		}},
		ExtraPoll: 1,
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func main() {
	switch os.Args[1] {
	case "server":
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		fmt.Println(conn.LocalAddr().String())
		if f := os.Getenv("XDNS_ADDR_FILE"); f != "" {
			_ = os.WriteFile(f, []byte(conn.LocalAddr().String()), 0o644)
		}
		wrapped, err := config("").WrapPacketConnServer(conn, conn.LocalAddr(), nil)
		if err != nil {
			fail(err)
		}
		b := make([]byte, 4096)
		for {
			n, addr, err := wrapped.ReadFrom(b)
			if err != nil {
				fail(err)
			}
			if _, err := wrapped.WriteTo(b[:n], addr); err != nil {
				fail(err)
			}
		}
	case "client":
		dialer := &finalmask.Dialer{
			DialTCP: func(dest xnet.Destination) (net.Conn, error) {
				return net.Dial("tcp", dest.NetAddr())
			},
			DialUDP: func(dest xnet.Destination) (net.Conn, error) {
				pc, err := net.ListenPacket("udp", "")
				if err != nil {
					return nil, err
				}
				addr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
				if err != nil {
					return nil, err
				}
				return &xnet.PacketConnWrapper{PacketConn: pc, Dest: addr}, nil
			},
		}
		wrapped, err := config(os.Args[2]).WrapPacketConnClient(nil, nil, dialer)
		if err != nil {
			fail(err)
		}
		defer wrapped.Close()
		for _, payload := range [][]byte{[]byte("go-to-rust"), bytes.Repeat([]byte{0xA5}, 600)} {
			if _, err := wrapped.WriteTo(payload, &net.UDPAddr{}); err != nil {
				fail(err)
			}
			_ = wrapped.SetReadDeadline(time.Now().Add(15 * time.Second))
			b := make([]byte, 4096)
			n, _, err := wrapped.ReadFrom(b)
			if err != nil {
				fail(err)
			}
			if !bytes.Equal(b[:n], payload) {
				fail(fmt.Errorf("echo mismatch %d bytes", n))
			}
		}
		_ = buf.Size
		fmt.Println("go-to-rust-ok")
	}
}
