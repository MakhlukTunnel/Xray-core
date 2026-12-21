// Independent Go peer for finalmask filter interop.
// Modes:
//   tcp-server <blockedCIDR>  official filter listener, echo one conn
//   udp-server <blockedCIDR>  official filter packet conn, echo one packet
//   tcp-client <addr>         plain client: send "ping", print reply or EOF
//   udp-client <addr>         plain client: send "ping", print reply or TIMEOUT
// Servers print their listen address on stdout.
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/transport/internet/finalmask/filter"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func config(cidr string) *filter.Config {
	rules, err := geodata.ParseIPRules([]string{cidr})
	if err != nil {
		fail(err)
	}
	return &filter.Config{BlockedSourceIps: rules}
}

func main() {
	switch os.Args[1] {
	case "tcp-server":
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		l, err := config(os.Args[2]).Listen(raw)
		if err != nil {
			fail(err)
		}
		fmt.Println(raw.Addr().String())
		conn, err := l.Accept()
		if err != nil {
			fail(err)
		}
		defer conn.Close()
		io.Copy(conn, conn)
	case "udp-server":
		raw, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		conn, err := config(os.Args[2]).WrapPacketConnServer(raw, nil, nil)
		if err != nil {
			fail(err)
		}
		fmt.Println(raw.LocalAddr().String())
		buf := make([]byte, 64)
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			fail(err)
		}
		if _, err := conn.WriteTo(buf[:n], addr); err != nil {
			fail(err)
		}
		time.Sleep(200 * time.Millisecond)
	case "tcp-client":
		conn, err := net.DialTimeout("tcp", os.Args[2], 5*time.Second)
		if err != nil {
			fail(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			fmt.Println("EOF")
			return
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil || n == 0 {
			fmt.Println("EOF")
			return
		}
		fmt.Println(string(buf[:n]))
	case "udp-client":
		conn, err := net.Dial("udp", os.Args[2])
		if err != nil {
			fail(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			fail(err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil {
			fmt.Println("TIMEOUT")
			return
		}
		fmt.Println(string(buf[:n]))
	default:
		fail(fmt.Errorf("unknown mode %s", os.Args[1]))
	}
}
