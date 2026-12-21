// Independent config, FakeUDP and live core observer for the read-only primary.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
	"io"
	"net"
	"os"
	"syscall"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	switch os.Args[1] {
	case "build":
		var cases []json.RawMessage
		check(json.NewDecoder(os.Stdin).Decode(&cases))
		results := []any{}
		for _, raw := range cases {
			var config conf.DokodemoConfig
			err := json.Unmarshal(raw, &config)
			var data []byte
			if err == nil {
				built, e := config.Build()
				err = e
				if err == nil {
					data, err = proto.Marshal(built)
				}
			}
			results = append(results, map[string]any{"valid": err == nil, "wire": data})
		}
		check(json.NewEncoder(os.Stdout).Encode(results))
	case "fake":
		var cases []struct {
			Address string
			Mark    int
		}
		check(json.NewDecoder(os.Stdin).Decode(&cases))
		results := []any{}
		for _, c := range cases {
			addr, err := net.ResolveUDPAddr("udp", c.Address)
			check(err)
			conn, err := dokodemo.FakeUDP(addr, c.Mark)
			if err != nil {
				results = append(results, map[string]any{"error": true})
				continue
			}
			out := map[string]any{"error": false}
			raw, err := conn.(syscall.Conn).SyscallConn()
			check(err)
			check(raw.Control(func(fd uintptr) {
				get := func(level, opt int) int { v, e := unix.GetsockoptInt(int(fd), level, opt); check(e); return v }
				out["mark"] = uint32(get(unix.SOL_SOCKET, unix.SO_MARK))
				out["transparent"] = get(unix.SOL_IP, unix.IP_TRANSPARENT) != 0
				out["reuseaddr"] = get(unix.SOL_SOCKET, unix.SO_REUSEADDR) != 0
				out["reuseport"] = get(unix.SOL_SOCKET, unix.SO_REUSEPORT) != 0
			}))
			out["ip"] = conn.LocalAddr().(*net.UDPAddr).IP.String()
			check(conn.Close())
			results = append(results, out)
		}
		check(json.NewEncoder(os.Stdout).Encode(results))
	case "instance":
		data, err := os.ReadFile(os.Args[2])
		check(err)
		instance, err := core.StartInstance("json", data)
		check(err)
		defer instance.Close()
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
	default:
		panic(context.Canceled)
	}
}
