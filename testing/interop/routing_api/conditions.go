// Generate condition fixtures using the read-only primary router implementation.
// Run this file individually; client.go is a separate executable.
package main

import (
	"encoding/json"
	router "github.com/xtls/xray-core/app/router"
	command "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"google.golang.org/protobuf/proto"
	"os"
)

type outcome struct {
	Context []byte
	Match   bool
}
type fixture struct {
	Name     string
	Rule     []byte
	Error    bool
	Outcomes []outcome
}

type discardLog struct{}

func (discardLog) Handle(log.Message) {}

func main() {
	log.RegisterHandler(discardLog{})
	base := &command.RoutingContext{InboundTag: "socks", TargetDomain: "EXAMPLE.COM", TargetIPs: [][]byte{{127, 0, 0, 1}}, SourceIPs: [][]byte{{127, 0, 0, 2}}, TargetPort: 80, SourcePort: 1234, Network: xnet.Network_TCP, Protocol: "http", User: "a@example.com", LocalIPs: [][]byte{{127, 0, 0, 1}}, LocalPort: 1080, VlessRoute: 1234, Attributes: map[string]string{"X-Token": "secret", ":method": "GET", ":path": "/route"}}
	inputs := []*command.RoutingContext{base}
	clone := func() *command.RoutingContext { return proto.Clone(base).(*command.RoutingContext) }
	for _, value := range []string{"example.com", "example.com.", "a.example.com", "a.example.com.", "notexample.com", "", "EXAMPLE.COM", "sub.EXAMPLE.COM", "."} {
		c := clone()
		c.TargetDomain = value
		inputs = append(inputs, c)
	}
	for _, value := range []string{"http", "HTTP", "http/1.1", "tls", ""} {
		c := clone()
		c.Protocol = value
		inputs = append(inputs, c)
	}
	for _, value := range []string{"a@example.com", "A@example.com", "regexp:", "", "other"} {
		c := clone()
		c.User = value
		inputs = append(inputs, c)
	}
	for _, value := range []string{"socks", "SOCKS", "", "other"} {
		c := clone()
		c.InboundTag = value
		inputs = append(inputs, c)
	}
	for _, value := range []uint32{0, 79, 80, 81, 65535} {
		c := clone()
		c.TargetPort = value
		c.SourcePort = value
		inputs = append(inputs, c)
	}
	for _, value := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
		c := clone()
		c.Network = value
		inputs = append(inputs, c)
	}
	for _, value := range [][]byte{{127, 0, 0, 1}, {127, 0, 0, 2}, {192, 0, 2, 1}, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, nil} {
		c := clone()
		c.TargetIPs = nil
		c.SourceIPs = nil
		if value != nil {
			c.TargetIPs = [][]byte{value}
			c.SourceIPs = [][]byte{value}
		}
		inputs = append(inputs, c)
	}
	for _, value := range []uint32{0, 1080, 1234, 65535, 65536, 66616} {
		c := clone()
		c.LocalPort = value
		c.VlessRoute = value
		inputs = append(inputs, c)
	}
	for _, value := range [][]byte{{127, 0, 0, 1}, {192, 0, 2, 1}, nil} {
		c := clone()
		c.LocalIPs = nil
		if value != nil {
			c.LocalIPs = [][]byte{value}
		}
		inputs = append(inputs, c)
	}
	for _, value := range []map[string]string{nil, {}, {"x-token": "secret"}, {"X-TOKEN": "SECRET"}, {"x-token": "secret", ":method": "POST"}} {
		c := clone()
		c.Attributes = value
		inputs = append(inputs, c)
	}
	rules := []struct {
		name string
		rule *router.RoutingRule
	}{
		{"ineffective", &router.RoutingRule{}},
		{"local-port", &router.RoutingRule{LocalPortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 1080, To: 1080}}}}},
		{"local-port-empty", &router.RoutingRule{LocalPortList: &xnet.PortList{}}},
		{"vless-route", &router.RoutingRule{VlessRouteList: &xnet.PortList{Range: []*xnet.PortRange{{From: 1234, To: 1234}}}}},
		{"vless-route-zero", &router.RoutingRule{VlessRouteList: &xnet.PortList{Range: []*xnet.PortRange{{From: 0, To: 0}}}}},
		{"attribute", &router.RoutingRule{Attributes: map[string]string{"x-token": "^secret$"}}},
		{"attribute-uppercase", &router.RoutingRule{Attributes: map[string]string{"X-TOKEN": "^secret$"}}},
		{"attribute-and", &router.RoutingRule{Attributes: map[string]string{"x-token": "^secret$", ":method": "GET"}}},
		{"attribute-empty", &router.RoutingRule{Attributes: map[string]string{"x-token": ""}}},
		{"inbound", &router.RoutingRule{InboundTag: []string{"socks"}}},
		{"empty-inbound", &router.RoutingRule{InboundTag: []string{""}}},
		{"tcp", &router.RoutingRule{Networks: []xnet.Network{xnet.Network_TCP}}},
		{"udp", &router.RoutingRule{Networks: []xnet.Network{xnet.Network_UDP}}},
		{"protocol", &router.RoutingRule{Protocol: []string{"http"}}},
		{"uppercase-protocol", &router.RoutingRule{Protocol: []string{"HTTP"}}},
		{"empty-protocol", &router.RoutingRule{Protocol: []string{""}}},
		{"user", &router.RoutingRule{UserEmail: []string{"a@example.com"}}},
		{"user-pattern", &router.RoutingRule{UserEmail: []string{"regexp:^a@"}}},
		{"user-bare-prefix", &router.RoutingRule{UserEmail: []string{"regexp:"}}},
		{"user-invalid", &router.RoutingRule{UserEmail: []string{"regexp:["}}},
		{"empty-user", &router.RoutingRule{UserEmail: []string{""}}},
		{"port", &router.RoutingRule{PortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 80, To: 81}}}}},
		{"source-port", &router.RoutingRule{SourcePortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 80, To: 81}}}}},
		{"empty-port", &router.RoutingRule{PortList: &xnet.PortList{}}},
		{"wrapped-port", &router.RoutingRule{PortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 65536, To: 65536}}}}},
		{"reversed-port", &router.RoutingRule{PortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 81, To: 80}}}}},
		{"and", &router.RoutingRule{InboundTag: []string{"socks"}, Protocol: []string{"http"}, UserEmail: []string{"a@example.com"}, Networks: []xnet.Network{xnet.Network_TCP}}},
	}
	for _, kind := range []geodata.Domain_Type{geodata.Domain_Substr, geodata.Domain_Regex, geodata.Domain_Domain, geodata.Domain_Full} {
		for _, value := range []string{"example.com", "EXAMPLE.COM", "example.com.", ""} {
			rules = append(rules, struct {
				name string
				rule *router.RoutingRule
			}{kind.String() + ":" + value, &router.RoutingRule{Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: kind, Value: value}}}}}})
		}
	}
	for _, source := range []bool{false, true} {
		for _, reverse := range []bool{false, true} {
			ip := []*geodata.IPRule{{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: &geodata.CIDR{Ip: []byte{127, 0, 0, 0}, Prefix: 8}, ReverseMatch: reverse}}}}
			r := &router.RoutingRule{Ip: ip}
			name := "target-ip"
			if source {
				r.Ip = nil
				r.SourceIp = ip
				name = "source-ip"
			}
			if reverse {
				name += "-reverse"
			}
			rules = append(rules, struct {
				name string
				rule *router.RoutingRule
			}{name, r})
		}
	}
	for _, reverse := range []bool{false, true} {
		rules = append(rules, struct {
			name string
			rule *router.RoutingRule
		}{"local-ip", &router.RoutingRule{LocalIp: []*geodata.IPRule{{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: &geodata.CIDR{Ip: []byte{127, 0, 0, 0}, Prefix: 8}, ReverseMatch: reverse}}}}}})
	}
	var output []fixture
	for _, entry := range rules {
		raw, err := proto.Marshal(entry.rule)
		if err != nil {
			panic(err)
		}
		cond, err := entry.rule.BuildCondition()
		f := fixture{Name: entry.name, Rule: raw, Error: err != nil}
		if err == nil {
			for _, c := range inputs {
				raw, err := proto.Marshal(c)
				if err != nil {
					panic(err)
				}
				f.Outcomes = append(f.Outcomes, outcome{raw, cond.Apply(command.AsRoutingContext(c))})
			}
		}
		output = append(output, f)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		panic(err)
	}
}
