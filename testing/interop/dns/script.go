// Compare the complete official core's DNS feature with the same JSON and Lua files in Rust.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	wire "github.com/miekg/dns"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"io"
	"net"
	"os"
	"strings"
	"sync"
)

// Two independent local UDP endpoints. Capture every question before replying.
func serve() {
	var lock sync.Mutex
	events := []string{}
	addresses := []string{}
	for i := 0; i < 2; i++ {
		sock, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		addresses = append(addresses, "udp+local://"+sock.LocalAddr().String())
		server := &wire.Server{PacketConn: sock, Handler: wire.HandlerFunc(func(w wire.ResponseWriter, r *wire.Msg) {
			q := r.Question[0]
			lock.Lock()
			events = append(events, fmt.Sprintf("%d %s %s", i, q.Name, wire.TypeToString[q.Qtype]))
			lock.Unlock()
			value := "192.0.2.11"
			ttl := 30
			if q.Name == "other.test." {
				value = "198.51.100.1"
			}
			if i == 1 {
				value = "203.0.113.7"
				ttl = 60
			}
			if q.Qtype == wire.TypeAAAA {
				value = "2001:db8::11"
			}
			record, err := wire.NewRR(fmt.Sprintf("%s %d IN %s %s", q.Name, ttl, wire.TypeToString[q.Qtype], value))
			if err != nil {
				panic(err)
			}
			msg := new(wire.Msg)
			msg.SetReply(r)
			msg.Answer = []wire.RR{record}
			if err := w.WriteMsg(msg); err != nil {
				panic(err)
			}
		})}
		go server.ActivateAndServe()
		defer server.Shutdown()
	}
	enc := json.NewEncoder(os.Stdout)
	enc.Encode(addresses)
	io.Copy(io.Discard, os.Stdin)
	lock.Lock()
	enc.Encode(events)
	lock.Unlock()
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "serve" {
		serve()
		return
	}
	var input struct {
		Config   json.RawMessage
		Requests []struct {
			Domain string
			Mask   int
		}
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		panic(err)
	}
	out := json.NewEncoder(os.Stdout)
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(input.Config))
	if err != nil {
		panic(err)
	}
	server, err := core.New(cfg)
	if err != nil {
		if !strings.Contains(err.Error(), "failed to prepare DNS script") {
			panic(err)
		}
		out.Encode("prepare")
		return
	}
	defer server.Close()
	if err := server.Start(); err != nil {
		if !strings.Contains(err.Error(), "failed to initialize DNS script") {
			panic(err)
		}
		out.Encode("initialize")
		return
	}
	client := server.GetFeature(dns.ClientType()).(dns.Client)
	for _, q := range input.Requests {
		ips, ttl, err := client.LookupIP(q.Domain, dns.IPOption{IPv4Enable: q.Mask&1 != 0, IPv6Enable: q.Mask&2 != 0, FakeEnable: q.Mask&4 != 0})
		if err != nil {
			if errors.Is(err, dns.ErrEmptyResponse) {
				out.Encode("empty")
				continue
			}
			matched := false
			for _, key := range []string{"invalid TTL", "native IP slice", "error or string", "execution failed", "blocked", "deadline exceeded", "requires a domain"} {
				if strings.Contains(err.Error(), key) {
					out.Encode(key)
					matched = true
					break
				}
			}
			if !matched {
				panic(err)
			}
			continue
		}
		out.Encode([]any{ips, ttl})
	}
}
