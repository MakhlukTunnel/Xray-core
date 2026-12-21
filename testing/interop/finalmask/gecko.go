// Independent Go peer for finalmask salamander/gecko interop.
// Modes:
//
//	gecko-server <port>       official gecko conn echo; prints READY
//	gecko-client <addr>       official gecko client: long-header
//	                          (fragmented) + short-header echo
//	                          round trips; prints OK
//	salamander-server <port>  official salamander header conn echo
//	                          over a raw UDP socket; prints READY
//	salamander-client <addr>  official salamander header conn
//	                          round trip; prints OK
package main

import (
	"fmt"
	stdnet "net"
	"os"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
)

const password = "average_password"

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func longPayload() []byte {
	payload := []byte{0xc0}
	for i := 0; i < 1199; i++ {
		payload = append(payload, byte(i%251))
	}
	return payload
}

func main() {
	switch os.Args[1] {
	case "gecko-server":
		raw, err := stdnet.ListenPacket("udp", "127.0.0.1:"+os.Args[2])
		if err != nil {
			fail(err)
		}
		cfg := &salamander.GeckoConfig{Password: password}
		conn, err := cfg.WrapPacketConnServer(raw, nil, nil)
		if err != nil {
			fail(err)
		}
		fmt.Println("READY")
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				fail(err)
			}
			if _, err := conn.WriteTo(buf[:n], addr); err != nil {
				fail(err)
			}
		}
	case "gecko-client":
		addr, err := stdnet.ResolveUDPAddr("udp", os.Args[2])
		if err != nil {
			fail(err)
		}
		raw, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		cfg := &salamander.GeckoConfig{Password: password}
		conn, err := cfg.WrapPacketConnClient(raw, nil, nil)
		if err != nil {
			fail(err)
		}
		for _, payload := range [][]byte{longPayload(), []byte("\x40short-header")} {
			if _, err := conn.WriteTo(payload, addr); err != nil {
				fail(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 4096)
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				fail(err)
			}
			if string(buf[:n]) != string(payload) {
				fail(fmt.Errorf("echo mismatch: %d vs %d bytes", n, len(payload)))
			}
		}
		fmt.Println("OK")
	case "salamander-server":
		raw, err := stdnet.ListenPacket("udp", "127.0.0.1:"+os.Args[2])
		if err != nil {
			fail(err)
		}
		cfg := &salamander.Config{Password: password}
		conn, err := cfg.WrapPacketConnServer(nil, nil, nil)
		if err != nil {
			fail(err)
		}
		size := conn.(interface{ Size() int }).Size()
		fmt.Println("READY")
		buf := make([]byte, 4096)
		for {
			n, addr, err := raw.ReadFrom(buf)
			if err != nil {
				fail(err)
			}
			plain, _, err := conn.ReadFrom(buf[:n])
			if err != nil {
				fail(err)
			}
			out := make([]byte, size+plain)
			copy(out[size:], buf[size:size+plain])
			m, err := conn.WriteTo(out, nil)
			if err != nil {
				fail(err)
			}
			if _, err := raw.WriteTo(out[:m], addr); err != nil {
				fail(err)
			}
		}
	case "salamander-client":
		addr, err := stdnet.ResolveUDPAddr("udp", os.Args[2])
		if err != nil {
			fail(err)
		}
		raw, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		cfg := &salamander.Config{Password: password}
		conn, err := cfg.WrapPacketConnClient(nil, nil, nil)
		if err != nil {
			fail(err)
		}
		size := conn.(interface{ Size() int }).Size()
		payload := []byte("salamander interop payload")
		out := make([]byte, size+len(payload))
		copy(out[size:], payload)
		n, err := conn.WriteTo(out, nil)
		if err != nil {
			fail(err)
		}
		if _, err := raw.WriteTo(out[:n], addr); err != nil {
			fail(err)
		}
		_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4096)
		n, _, err = raw.ReadFrom(buf)
		if err != nil {
			fail(err)
		}
		plain, _, err := conn.ReadFrom(buf[:n])
		if err != nil {
			fail(err)
		}
		if string(buf[size:size+plain]) != string(payload) {
			fail(fmt.Errorf("echo mismatch: %q", buf[size:size+plain]))
		}
		fmt.Println("OK")
	default:
		fail(fmt.Errorf("unknown mode %s", os.Args[1]))
	}
}
