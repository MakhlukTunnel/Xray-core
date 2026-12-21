// Independent Go peer for finalmask proxyprotocol interop.
// Modes:
//   server <version>                 official WrapConnServer echo;
//                                    prints listen addr, then
//                                    "SRC <remote> DST <local>"
//   client <addr> <version> <src|->  official WrapConnClient
//                                    (dialer source src:12345),
//                                    send "ping", print reply
//   plain-client <addr>              no header; print reply or EOF
package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/finalmask/proxyprotocol"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func version(text string) uint32 {
	var v uint32
	if _, err := fmt.Sscan(text, &v); err != nil {
		fail(err)
	}
	return v
}

func main() {
	switch os.Args[1] {
	case "server":
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		fmt.Println(raw.Addr().String())
		conn, err := raw.Accept()
		if err != nil {
			fail(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		wrapped, err := (&proxyprotocol.Config{Version: version(os.Args[2])}).WrapConnServer(conn)
		if err != nil {
			fail(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(wrapped, buf); err != nil {
			fmt.Println("ERR", err)
			return
		}
		fmt.Printf("SRC %s DST %s\n", wrapped.RemoteAddr(), wrapped.LocalAddr())
		if _, err := wrapped.Write(buf); err != nil {
			fail(err)
		}
		time.Sleep(200 * time.Millisecond)
	case "client":
		conn, err := net.DialTimeout("tcp", os.Args[2], 5*time.Second)
		if err != nil {
			fail(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		var dialer *finalmask.Dialer
		if os.Args[4] != "-" {
			dialer = &finalmask.Dialer{
				Source: &net.TCPAddr{IP: net.ParseIP(os.Args[4]), Port: 12345},
			}
		}
		wrapped, err := (&proxyprotocol.Config{Version: version(os.Args[3])}).WrapConnClient(conn, nil, dialer)
		if err != nil {
			fail(err)
		}
		if _, err := wrapped.Write([]byte("ping")); err != nil {
			fail(err)
		}
		buf := make([]byte, 64)
		n, err := wrapped.Read(buf)
		if err != nil || n == 0 {
			fmt.Println("EOF")
			return
		}
		fmt.Println(string(buf[:n]))
	case "plain-client":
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
	default:
		fail(fmt.Errorf("unknown mode %s", os.Args[1]))
	}
}
