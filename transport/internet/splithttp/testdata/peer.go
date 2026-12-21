// Independent transport peer: imports the read-only primary Go implementation.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
	xh "github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"io"
	"net"
	"os"
	"strconv"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	args := os.Args[1:]
	data, err := os.ReadFile(args[1])
	must(err)
	if args[0] == "split" {
		var cases []struct {
			Max     int32   `json:"max"`
			Buffers []int32 `json:"buffers"`
		}
		must(json.Unmarshal(data, &cases))
		results := [][]int32{}
		for _, test := range cases {
			var buffers buf.MultiBuffer
			for _, size := range test.Buffers {
				buffers = append(buffers, buf.FromBytes(make([]byte, size)))
			}
			lengths := []int32{}
			for !buffers.IsEmpty() {
				var packet buf.MultiBuffer
				buffers, packet = buf.SplitSize(buffers, test.Max)
				lengths = append(lengths, packet.Len())
				buf.ReleaseMulti(packet)
			}
			buf.ReleaseMulti(buffers)
			results = append(results, lengths)
		}
		must(json.NewEncoder(os.Stdout).Encode(results))
		return
	}
	if args[0] == "config" {
		var cases []json.RawMessage
		must(json.Unmarshal(data, &cases))
		results := []any{}
		for _, raw := range cases {
			var cfg conf.SplitHTTPConfig
			err := json.Unmarshal(raw, &cfg)
			var built *xh.Config
			if err == nil {
				message, buildErr := cfg.Build()
				err = buildErr
				if err == nil {
					built = message.(*xh.Config)
				}
			}
			if err != nil {
				results = append(results, map[string]any{"valid": false})
				continue
			}
			results = append(results, map[string]any{"valid": true, "path": built.GetNormalizedPath(), "method": built.GetNormalizedUplinkHTTPMethod(), "placement": built.GetNormalizedUplinkDataPlacement(), "padding": built.GetNormalizedXPaddingBytes(), "chunks": built.GetNormalizedUplinkChunkSize(), "table": built.SessionIDTable, "session": built.GenerateSessionID(), "xmuxConnections": built.Xmux.GetNormalizedMaxConnections(), "xmuxRequests": built.Xmux.GetNormalizedHMaxRequestTimes()})
		}
		must(json.NewEncoder(os.Stdout).Encode(results))
		return
	}
	if args[0] == "instance" {
		if os.Getenv("XRAY_XHTTP_PEER_DEBUG") != "" {
			var config map[string]any
			must(json.Unmarshal(data, &config))
			config["log"] = map[string]any{"loglevel": "debug", "error": "/dev/stderr", "access": "/dev/stderr"}
			data, err = json.Marshal(config)
			must(err)
		}
		instance, err := core.StartInstance("json", data)
		must(err)
		defer instance.Close()
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	var config struct {
		XHTTP conf.SplitHTTPConfig `json:"xhttpSettings"`
		TLS   *conf.TLSConfig      `json:"tlsSettings"`
	}
	must(json.Unmarshal(data, &config))
	settings, err := config.XHTTP.Build()
	must(err)
	stream := &internet.MemoryStreamConfig{ProtocolName: "splithttp", ProtocolSettings: settings}
	if config.TLS != nil {
		stream.SecurityType = "tls"
		stream.SecuritySettings, err = config.TLS.Build()
		must(err)
	}
	if args[0] == "server" {
		port, err := strconv.Atoi(args[2])
		must(err)
		listener, err := xh.ListenXH(context.Background(), xnet.LocalHostIP, xnet.Port(port), stream, func(conn stat.Connection) { go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }() })
		must(err)
		defer listener.Close()
		fmt.Println(listener.Addr())
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	address, err := net.ResolveTCPAddr("tcp", args[2])
	must(err)
	if args[0] == "client-pipeline" {
		conn, err := xh.Dial(context.Background(), xnet.TCPDestination(xnet.IPAddress(address.IP), xnet.Port(address.Port)), stream)
		must(err)
		defer conn.Close()
		payload := make([]byte, 24576)
		for i := range payload {
			payload[i] = byte(i*31 + 5 + (i/1024)*13)
		}
		_, err = conn.Write(payload)
		must(err)
		echo := make([]byte, len(payload))
		_, err = io.ReadFull(conn, echo)
		must(err)
		for i := range payload {
			if payload[i] != echo[i] {
				panic("pipeline echo mismatch")
			}
		}
		fmt.Println("ok")
		return
	}
	if args[0] == "client-many" {
		var held []net.Conn
		for i := 0; i < 6; i++ {
			conn, err := xh.Dial(context.Background(), xnet.TCPDestination(xnet.IPAddress(address.IP), xnet.Port(address.Port)), stream)
			must(err)
			payload := []byte("first-upload")
			_, err = conn.Write(payload)
			must(err)
			data := make([]byte, len(payload))
			_, err = io.ReadFull(conn, data)
			must(err)
			if string(data) != string(payload) {
				panic("first payload mismatch")
			}
			held = append(held, conn)
		}
		held[0].Close()
		held = held[1:]
		for _, conn := range held {
			payload := []byte("after-other-flows")
			_, err = conn.Write(payload)
			must(err)
			data := make([]byte, len(payload))
			_, err = io.ReadFull(conn, data)
			must(err)
			if string(data) != string(payload) {
				panic("second payload mismatch")
			}
		}
		for _, conn := range held {
			conn.Close()
		}
		fmt.Println("ok")
		return
	}
	conn, err := xh.Dial(context.Background(), xnet.TCPDestination(xnet.IPAddress(address.IP), xnet.Port(address.Port)), stream)
	must(err)
	defer conn.Close()
	payload := make([]byte, 32768)
	for i := range payload {
		payload[i] = byte(i*31 + 7)
	}
	_, err = conn.Write(payload)
	must(err)
	echoed := make([]byte, len(payload))
	_, err = io.ReadFull(conn, echoed)
	must(err)
	for i := range payload {
		if echoed[i] != payload[i] {
			panic("payload mismatch")
		}
	}
	fmt.Println("ok")
}
