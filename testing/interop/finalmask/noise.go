// Independent Go peer for finalmask noise interop.
// Modes: server <static|script> (prints port, records noise,
// echoes payload through the official noise server conn),
// client <static|script> <port> <scriptPath> (writes payload
// through the official noise client conn, verifies echo).
package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func config(mode, script string) *noise.Config {
	if mode == "script" {
		return &noise.Config{Script: script}
	}
	return &noise.Config{Items: []*noise.Item{{Packet: []byte("static-noise")}}}
}

func wantNoise(mode string) []byte {
	if mode == "script" {
		return []byte("script-noise")
	}
	return []byte("static-noise")
}

func main() {
	switch os.Args[1] {
	case "server":
		mode := os.Args[2]
		script := ""
		if len(os.Args) > 3 {
			script = os.Args[3]
		}
		raw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		conn, err := noise.NewConnServer(config(mode, script), raw)
		if err != nil {
			fail(err)
		}
		fmt.Println(raw.LocalAddr().(*net.UDPAddr).Port)
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 2048)
		var seen [][]byte
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				fail(err)
			}
			seen = append(seen, bytes.Clone(buf[:n]))
			if string(buf[:n]) == "payload" {
				if len(seen) != 2 || !bytes.Equal(seen[0], wantNoise(mode)) {
					fail(fmt.Errorf("unexpected datagrams %q", seen))
				}
				if _, err := conn.WriteTo([]byte("payload"), addr); err != nil {
					fail(err)
				}
				return
			}
		}
	case "client":
		mode, port, script := os.Args[2], os.Args[3], os.Args[4]
		raw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		conn, err := noise.NewConnClient(config(mode, script), raw)
		if err != nil {
			fail(err)
		}
		addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:"+port)
		if err != nil {
			fail(err)
		}
		if _, err := conn.WriteTo([]byte("payload"), addr); err != nil {
			fail(err)
		}
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 2048)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				fail(err)
			}
			if string(buf[:n]) == "payload" {
				return
			}
			if !bytes.Equal(buf[:n], wantNoise(mode)) {
				fail(fmt.Errorf("unexpected datagram %q", buf[:n]))
			}
		}
	default:
		fail(fmt.Errorf("unknown mode %s", os.Args[1]))
	}
}
