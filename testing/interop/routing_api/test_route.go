// Run individually from the read-only primary module. Uses its generated client,
// context adapter and field projection as independent expected results.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	router "github.com/xtls/xray-core/app/router"
	command "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func main() {
	conn, err := grpc.NewClient(os.Args[1], grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		panic(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	client := command.NewRoutingServiceClient(conn)
	count := 0
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	add := func(rules ...*router.RoutingRule) {
		_, err := client.AddRule(ctx, &command.AddRuleRequest{Config: serial.ToTypedMessage(&router.Config{Rule: rules})})
		must(err)
	}
	rule := func(tag string) *router.RoutingRule {
		return &router.RoutingRule{InboundTag: []string{"test"}, TargetTag: &router.RoutingRule_Tag{Tag: tag}}
	}
	check := func(input *command.RoutingContext, selectors []string, expected *command.RoutingContext, message string, alias bool) {
		request := &command.TestRouteRequest{RoutingContext: input, FieldSelectors: selectors, PublishResult: true}
		var got *command.RoutingContext
		var err error
		if alias {
			got = new(command.RoutingContext)
			err = conn.Invoke(ctx, "/v2ray.core.app.router.command.RoutingService/TestRoute", request, got)
		} else {
			got, err = client.TestRoute(ctx, request)
		}
		if message != "" {
			if status.Code(err) != 2 || status.Convert(err).Message() != message {
				panic(fmt.Sprintf("error: got %v want %s", err, message))
			}
		} else {
			must(err)
			want := command.AsProtobufMessage(selectors)(command.AsRoutingRoute(expected))
			if !proto.Equal(got, want) {
				panic(fmt.Sprintf("input=%v selectors=%v got=%v want=%v", input, selectors, got, want))
			}
		}
		count++
	}
	add(rule("selected"))
	base := &command.RoutingContext{InboundTag: "test", Network: xnet.Network_TCP, SourceIPs: [][]byte{{127, 0, 0, 2}, {0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}}, TargetIPs: [][]byte{{192, 0, 2, 1}, {1, 2, 3}}, LocalIPs: [][]byte{{127, 0, 0, 1}}, SourcePort: 65536 + 1234, TargetPort: 65536 + 443, LocalPort: 65536 + 1080, VlessRoute: 65536 + 1234, TargetDomain: "test-route.invalid", Protocol: "http1", User: "用户@example.com", Attributes: map[string]string{":method": "GET", "X-Key": "value"}, OutboundTag: "ignored-input", OutboundGroupTags: []string{"ignored-group"}}
	selectors := [][]string{nil, {""}, {"inbound"}, {"network"}, {"ip"}, {"ip_source"}, {"ip_target"}, {"ip_local"}, {"port"}, {"port_target"}, {"port_local"}, {"domain"}, {"protocol"}, {"user"}, {"attributes"}, {"outbound"}, {"outbound_group"}, {"vless"}, {"IP"}, {"unknown"}, {"p"}, {"i"}, {"out"}, {"ip_", "port_", "outbound"}}
	if os.Args[2] == "dns" {
		// IP-on-demand projects the DNS wrapper even if the first rule did not
		// need IP matching. IP-if-nonmatch retains input IPs on its first pass.
		expected := proto.Clone(base).(*command.RoutingContext)
		expected.OutboundTag = "selected"
		expected.OutboundGroupTags = nil
		if os.Args[3] == "IPOnDemand" {
			expected.TargetIPs = [][]byte{{203, 0, 113, 42}}
		}
		check(base, nil, expected, "", false)

		ipRule := &router.RoutingRule{Ip: []*geodata.IPRule{{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: &geodata.CIDR{Ip: []byte{203, 0, 113, 42}, Prefix: 32}}}}}, TargetTag: &router.RoutingRule_Tag{Tag: "resolved"}}
		add(ipRule)
		expected.OutboundTag = "resolved"
		expected.TargetIPs = [][]byte{{203, 0, 113, 42}}
		check(base, nil, expected, "", true)
		add(rule(""))
		expected.OutboundTag = ""
		check(base, []string{"outbound"}, expected, "", true)
		fmt.Printf("TestRoute DNS %s: %d checks passed\n", os.Args[3], count)
		return
	}
	for _, network := range []xnet.Network{0, 1, 2, 3, 4, 7} {
		input := proto.Clone(base).(*command.RoutingContext)
		input.Network = network
		expected := proto.Clone(input).(*command.RoutingContext)
		expected.OutboundTag = "selected"
		expected.OutboundGroupTags = nil
		for index, fields := range selectors {
			check(input, fields, expected, "", index%2 == 0)
		}
	}
	check(nil, nil, nil, "app/router/command: Invalid routing request.", false)
	add()
	check(base, nil, nil, "common: not enough information for making a decision", true)
	// Canonical network conditions must distinguish unknown/UNIX from UDP.
	for _, network := range []xnet.Network{0, 1, 2, 3, 4, 7} {
		match := rule("network-selected")
		match.Networks = []xnet.Network{network}
		add(match)
		for _, inputNetwork := range []xnet.Network{0, 1, 2, 3, 4, 7} {
			input := proto.Clone(base).(*command.RoutingContext)
			input.Network = inputNetwork
			expected := proto.Clone(input).(*command.RoutingContext)
			expected.OutboundTag = "network-selected"
			expected.OutboundGroupTags = nil
			message := ""
			if network != inputNetwork {
				message = "common: not enough information for making a decision"
			}
			check(input, nil, expected, message, false)
		}
	}
	// API-local metadata uses wrapped ports and every source/local IP.
	for _, condition := range []*router.RoutingRule{
		{LocalPortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 1080, To: 1080}}}},
		{VlessRouteList: &xnet.PortList{Range: []*xnet.PortRange{{From: 1234, To: 1234}}}},
		{Attributes: map[string]string{"x-key": "^value$", ":method": "^GET$"}},
	} {
		condition.TargetTag = &router.RoutingRule_Tag{Tag: "metadata"}
		add(condition)
		expected := proto.Clone(base).(*command.RoutingContext)
		expected.OutboundTag = "metadata"
		expected.OutboundGroupTags = nil
		check(base, nil, expected, "", false)
	}

	// Match multiple IPs, including mapped IPv4, rather than only the first.
	ipRules := []*router.RoutingRule{
		{SourceIp: []*geodata.IPRule{{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: &geodata.CIDR{Ip: []byte{127, 0, 0, 2}, Prefix: 32}}}}}},
		{LocalIp: []*geodata.IPRule{{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: &geodata.CIDR{Ip: []byte{127, 0, 0, 1}, Prefix: 32}}}}}},
		{Ip: []*geodata.IPRule{{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: &geodata.CIDR{Ip: []byte{192, 0, 2, 1}, Prefix: 32}}}}}},
		{PortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 443, To: 443}}}},
		{SourcePortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 1234, To: 1234}}}},
		{Protocol: []string{"http"}},
		{UserEmail: []string{"用户@example.com"}},
	}
	for _, condition := range ipRules {
		condition.TargetTag = &router.RoutingRule_Tag{Tag: "context-condition"}
		add(condition)
		input := proto.Clone(base).(*command.RoutingContext)
		input.SourceIPs = append([][]byte{{1, 2, 3}}, input.SourceIPs...)
		input.LocalIPs = append([][]byte{{192, 0, 2, 50}}, input.LocalIPs...)
		input.TargetIPs = [][]byte{{1, 2, 3}, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 1}}
		expected := proto.Clone(input).(*command.RoutingContext)
		expected.OutboundTag = "context-condition"
		expected.OutboundGroupTags = nil
		check(input, nil, expected, "", false)
	}
	pool := &router.BalancingRule{Tag: "pool", Strategy: "roundrobin", OutboundSelector: []string{"direct"}}
	balanced := rule("")
	balanced.TargetTag = &router.RoutingRule_BalancingTag{BalancingTag: "pool"}
	_, err = client.AddRule(ctx, &command.AddRuleRequest{Config: serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{pool}, Rule: []*router.RoutingRule{balanced}})})
	must(err)
	expectedPool := proto.Clone(base).(*command.RoutingContext)
	expectedPool.OutboundTag = "direct"
	expectedPool.OutboundGroupTags = nil
	check(base, nil, expectedPool, "", true)
	_, err = client.OverrideBalancerTarget(ctx, &command.OverrideBalancerTargetRequest{BalancerTag: "pool", Target: "unregistered"})
	must(err)
	expectedPool.OutboundTag = "unregistered"
	check(base, []string{"outbound"}, expectedPool, "", false)
	pool.OutboundSelector = []string{"missing"}
	_, err = client.AddRule(ctx, &command.AddRuleRequest{Config: serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{pool}, Rule: []*router.RoutingRule{balanced, rule("later")}})})
	must(err)
	check(base, nil, nil, "app/router: balancing strategy returns empty tag", true)
	add(rule(""))
	expected := proto.Clone(base).(*command.RoutingContext)
	expected.OutboundTag = ""
	expected.OutboundGroupTags = nil
	check(base, nil, expected, "", false)
	stream, err := client.SubscribeRoutingStats(ctx, &command.SubscribeRoutingStatsRequest{})
	must(err)
	_, err = stream.Recv()
	if status.Code(err) != 2 || status.Convert(err).Message() != "app/router/command: Routing statistics not enabled." {
		panic(fmt.Sprintf("stats disabled: %v", err))
	}
	count++
	data, _ := json.Marshal(map[string]any{"checks": count, "result": "canonical context projection, selectors, aliases, port wrapping, network matching, metadata and disabled stats passed"})
	fmt.Println(string(data))
}
