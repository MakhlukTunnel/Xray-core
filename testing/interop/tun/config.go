// Build inside the official Xray module. Never creates a TUN or starts Xray.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/miekg/dns"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/tun"
	"google.golang.org/protobuf/proto"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "check" {
		var answers [][]byte
		if err := json.NewDecoder(os.Stdin).Decode(&answers); err != nil {
			panic(err)
		}
		if len(answers) != 4 && len(answers) != 2 {
			panic("expected A and AAAA per IP family")
		}
		for i, wire := range answers {
			var msg dns.Msg
			if err := msg.Unpack(wire); err != nil {
				panic(err)
			}
			if msg.Id != 0x1234 || !msg.Response || msg.Rcode != 0 || len(msg.Answer) != 1 || len(msg.Question) != 1 || msg.Question[0].Name != "tun.test." {
				panic(msg.String())
			}
			typ := []uint16{dns.TypeA, dns.TypeAAAA}[i%2]
			if msg.Question[0].Qtype != typ || msg.Answer[0].Header().Rrtype != typ || msg.Answer[0].Header().Ttl != 10 {
				panic(msg.String())
			}
			if typ == dns.TypeA && msg.Answer[0].(*dns.A).A.String() != "192.0.2.44" {
				panic(msg.String())
			}
			if typ == dns.TypeAAAA && msg.Answer[0].(*dns.AAAA).AAAA.String() != "2001:db8::44" {
				panic(msg.String())
			}
		}
		fmt.Println(len(answers), "verified replies")
		return
	}
	var cases []json.RawMessage
	if err := json.NewDecoder(os.Stdin).Decode(&cases); err != nil {
		panic(err)
	}
	out := json.NewEncoder(os.Stdout)
	for _, raw := range cases {
		var cfg conf.TunConfig
		if err := json.Unmarshal(raw, &cfg); err != nil {
			out.Encode(nil)
			continue
		}
		built, err := cfg.Build()
		if err != nil {
			out.Encode(nil)
			continue
		}
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(built)
		if err != nil {
			panic(err)
		}
		if err := out.Encode([]any{wire, tun.BlocksSystemDNS(built.(*tun.Config).AutoSystemWfpBlockLeak)}); err != nil {
			panic(err)
		}
	}
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		query := new(dns.Msg)
		query.SetQuestion("tun.test.", typ)
		query.Id = 0x1234
		wire, err := query.Pack()
		if err != nil {
			panic(err)
		}
		if err := out.Encode(wire); err != nil {
			panic(err)
		}
	}
}
