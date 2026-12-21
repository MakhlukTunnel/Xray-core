// Observe the read-only primary's JSON socket builder and live system sockets.
package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"syscall"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

type testCase struct {
	Network, Address string
	Sockopt          json.RawMessage
}

func snapshot(conn syscall.Conn, tcp bool) map[string]any {
	raw, err := conn.SyscallConn()
	if err != nil {
		panic(err)
	}
	out := map[string]any{}
	err = raw.Control(func(fd uintptr) {
		integer := func(level, option int) int {
			v, err := unix.GetsockoptInt(int(fd), level, option)
			if err != nil {
				panic(err)
			}
			return v
		}
		out["mark"] = uint32(integer(unix.SOL_SOCKET, unix.SO_MARK))
		out["reuse"] = integer(unix.SOL_SOCKET, unix.SO_REUSEPORT) != 0
		if tcp {
			out["keepalive"] = integer(unix.SOL_SOCKET, unix.SO_KEEPALIVE) != 0
			out["idle"] = integer(unix.IPPROTO_TCP, unix.TCP_KEEPIDLE)
			out["interval"] = integer(unix.IPPROTO_TCP, unix.TCP_KEEPINTVL)
			out["count"] = integer(unix.IPPROTO_TCP, unix.TCP_KEEPCNT)
			name, err := unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
			if err != nil {
				panic(err)
			}
			out["congestion"] = name
		}
	})
	if err != nil {
		panic(err)
	}
	return out
}
func observe(c testCase) map[string]any {
	var opts conf.SocketConfig
	if err := json.Unmarshal(c.Sockopt, &opts); err != nil {
		return map[string]any{"error": true}
	}
	config, err := opts.Build()
	if err != nil {
		return map[string]any{"error": true}
	}
	var primary internet.DefaultListener
	if c.Network == "tcp" {
		addr, err := net.ResolveTCPAddr("tcp", c.Address)
		if err != nil {
			panic(err)
		}
		listener, err := primary.Listen(context.Background(), addr, config)
		if err != nil {
			return map[string]any{"error": true}
		}
		defer listener.Close()
		client, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			panic(err)
		}
		defer client.Close()
		accepted, err := listener.Accept()
		if err != nil {
			panic(err)
		}
		defer accepted.Close()
		return snapshot(accepted.(syscall.Conn), true)
	}
	addr, err := net.ResolveUDPAddr("udp", c.Address)
	if err != nil {
		panic(err)
	}
	socket, err := primary.ListenPacket(context.Background(), addr, config)
	if err != nil {
		return map[string]any{"error": true}
	}
	defer socket.Close()
	return snapshot(socket.(syscall.Conn), false)
}
func main() {
	var cases []testCase
	if err := json.NewDecoder(os.Stdin).Decode(&cases); err != nil {
		panic(err)
	}
	results := []map[string]any{}
	for _, c := range cases {
		results = append(results, observe(c))
	}
	if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
		panic(err)
	}
}
