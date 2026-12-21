// Independent Go peer for finalmask header/custom interop.
// Modes: tcp-server, tcp-client <addr>, udp-server, udp-client <addr>,
// udp-standalone-server, udp-standalone-client <addr>.
// Servers print their listen address as the first stdout line.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask/header/custom"
)

func tcpConfig() *custom.TCPConfig {
	return &custom.TCPConfig{
		Clients: []*custom.TCPSequence{{Sequence: []*custom.TCPItem{
			{Rand: 2, RandMin: 0x2A, RandMax: 0x2A, Save: "txid"},
			{Packet: []byte("HELLO")},
		}}},
		Servers: []*custom.TCPSequence{{Sequence: []*custom.TCPItem{
			{Var: "txid"},
			{Packet: []byte("WORLD")},
		}}},
	}
}

func udpConfig() *custom.UDPConfig {
	return &custom.UDPConfig{
		Client: []*custom.UDPItem{
			{Rand: 2, RandMin: 0x2A, RandMax: 0x2A, Save: "txid"},
			{Packet: []byte("MAGIC")},
		},
		Server: []*custom.UDPItem{
			{Var: "txid"},
			{Packet: []byte("RESP")},
		},
	}
}

func standaloneConfig() *custom.UDPStandaloneConfig {
	return &custom.UDPStandaloneConfig{
		Client: []*custom.UDPItem{{Packet: []byte("HS-REQ!")}},
		Server: []*custom.UDPItem{{Packet: []byte("HS-RESP")}},
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func main() {
	mode := os.Args[1]
	switch mode {
	case "tcp-server":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		fmt.Println(ln.Addr().String())
		conn, err := ln.Accept()
		if err != nil {
			fail(err)
		}
		defer conn.Close()
		wrapped, err := tcpConfig().WrapConnServer(conn)
		if err != nil {
			fail(err)
		}
		_ = wrapped.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.Copy(wrapped, wrapped); err != nil {
			fail(err)
		}
	case "tcp-client":
		conn, err := net.Dial("tcp", os.Args[2])
		if err != nil {
			fail(err)
		}
		defer conn.Close()
		wrapped, err := tcpConfig().WrapConnClient(conn, nil, nil)
		if err != nil {
			fail(err)
		}
		_ = wrapped.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := wrapped.Write([]byte("hello-custom")); err != nil {
			fail(err)
		}
		buf := make([]byte, len("hello-custom"))
		if _, err := io.ReadFull(wrapped, buf); err != nil {
			fail(err)
		}
		fmt.Println(string(buf))
	case "udp-server", "udp-standalone-server":
		raw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		defer raw.Close()
		var conn net.PacketConn
		if mode == "udp-server" {
			conn, err = udpConfig().WrapPacketConnServer(raw, nil, nil)
		} else {
			conn, err = standaloneConfig().WrapPacketConnServer(raw, nil, nil)
		}
		if err != nil {
			fail(err)
		}
		fmt.Println(raw.LocalAddr().String())
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		buf := make([]byte, 4096)
		for i := 0; i < 2; i++ {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				fail(err)
			}
			if _, err := conn.WriteTo(buf[:n], addr); err != nil {
				fail(err)
			}
		}
	case "udp-client", "udp-standalone-client":
		raw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		defer raw.Close()
		var conn net.PacketConn
		if mode == "udp-client" {
			conn, err = udpConfig().WrapPacketConnClient(raw, nil, nil)
		} else {
			conn, err = standaloneConfig().WrapPacketConnClient(raw, nil, nil)
		}
		if err != nil {
			fail(err)
		}
		addr, err := net.ResolveUDPAddr("udp", os.Args[2])
		if err != nil {
			fail(err)
		}
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		for i := 0; i < 2; i++ {
			if _, err := conn.WriteTo([]byte("hello-custom"), addr); err != nil {
				fail(err)
			}
			buf := make([]byte, 4096)
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				fail(err)
			}
			fmt.Println(string(buf[:n]))
		}
	default:
		fail(fmt.Errorf("unknown mode %s", mode))
	}
}
