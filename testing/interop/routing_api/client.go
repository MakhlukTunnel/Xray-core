package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	handler "github.com/xtls/xray-core/app/proxyman/command"
	router "github.com/xtls/xray-core/app/router"
	command "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	conn, err := grpc.NewClient(os.Args[1], grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(err)
	defer conn.Close()
	client := command.NewRoutingServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	relayPayload := func(address, kind, payload string) bool {
		c, err := net.DialTimeout("tcp", address, time.Second)
		must(err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if kind == "vless" {
			id, err := hex.DecodeString("90c18f0074624b719fe066ca52f79cc4")
			must(err)
			header := append([]byte{0}, id...)
			header = append(header, 0, 1)
			port := echo.Addr().(*net.TCPAddr).Port
			header = append(header, byte(port>>8), byte(port), 1, 127, 0, 0, 1)
			_, err = c.Write(header)
			must(err)
			_, err = c.Write([]byte(payload))
			must(err)
			response := make([]byte, 2)
			_, err = io.ReadFull(c, response)
			if err != nil {
				return false
			}
		} else {
			_, err = c.Write([]byte{5, 1, 0})
			must(err)
			reply := make([]byte, 2)
			_, err = io.ReadFull(c, reply)
			must(err)
			if reply[0] != 5 || reply[1] != 0 {
				panic("SOCKS auth")
			}
			port := echo.Addr().(*net.TCPAddr).Port
			request := []byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 0}
			binary.BigEndian.PutUint16(request[8:], uint16(port))
			_, err = c.Write(request)
			must(err)
			head := make([]byte, 4)
			_, err = io.ReadFull(c, head)
			must(err)
			if head[1] != 0 {
				return false
			}
			size := 4
			if head[3] == 4 {
				size = 16
			}
			if head[3] == 3 {
				b := []byte{0}
				_, err = io.ReadFull(c, b)
				must(err)
				size = int(b[0])
			}
			_, err = io.ReadFull(c, make([]byte, size+2))
			must(err)
		}
		if kind != "vless" {
			_, err = c.Write([]byte(payload))
			if err != nil {
				return false
			}
		}
		reply := make([]byte, len(payload))
		_, err = io.ReadFull(c, reply)
		return err == nil && string(reply) == payload
	}
	relay := func() bool { return relayPayload(os.Args[2], "socks", "routing-api-echo") }
	rule := func(label, target string) *router.RoutingRule {
		return &router.RoutingRule{RuleTag: label, TargetTag: &router.RoutingRule_Tag{Tag: target}, InboundTag: []string{"socks"}, Networks: []xnet.Network{xnet.Network_TCP, xnet.Network_UDP}}
	}
	add := func(append bool, rules ...*router.RoutingRule) error {
		_, err := client.AddRule(ctx, &command.AddRuleRequest{Config: serial.ToTypedMessage(&router.Config{Rule: rules}), ShouldAppend: append})
		return err
	}
	list := func() *command.ListRuleResponse {
		v, err := client.ListRule(ctx, &command.ListRuleRequest{})
		must(err)
		return v
	}
	check := func(ok bool, reason string) {
		if !ok {
			panic(reason)
		}
	}
	check(relay(), "initial echo")
	must(add(true, rule("block", "backup")))
	check(!relay(), "append must route to blackhole")
	before := list()
	check(add(true, rule("new", "direct"), rule("block", "direct")) != nil, "duplicate must fail")
	check(proto.Equal(before, list()), "failed append changed state")
	invalid := rule("bad", "direct")
	invalid.InboundTag = nil
	invalid.Networks = nil
	check(add(false, rule("partial", "direct"), invalid) != nil, "empty condition accepted")
	check(proto.Equal(before, list()), "failed replace changed state")
	missing := rule("pool-rule", "")
	missing.TargetTag = &router.RoutingRule_BalancingTag{BalancingTag: "absent"}
	check(add(true, missing) != nil, "missing balancer accepted")
	check(proto.Equal(before, list()), "missing balancer changed state")
	must(add(false, rule("你好", "direct")))
	check(relay(), "replace must restore echo")
	check(len(list().Rules) == 1 && list().Rules[0].RuleTag == "你好", "replace list")
	must(add(true, rule("", "backup"), rule("", "direct")))
	check(len(list().Rules) == 3, "empty labels allowed")
	check(relay(), "append changed first-match order")
	must(add(false, rule("empty-target", ""), rule("later", "direct")))
	check(!relay(), "empty target must not fall through to later/default outbound")
	must(add(false))
	check(len(list().Rules) == 0, "empty replace did not clear")
	check(relay(), "clear must use default outbound")
	_, err = client.AddRule(ctx, &command.AddRuleRequest{Config: &serial.TypedMessage{Type: "xray.proxy.freedom.Config"}})
	check(err != nil, "wrong type accepted")
	_, err = client.AddRule(ctx, &command.AddRuleRequest{Config: &serial.TypedMessage{Type: "xray.app.router.Config", Value: []byte{0xff}}})
	check(err != nil, "bad protobuf accepted")
	_, rawPort, err := net.SplitHostPort(os.Args[2])
	must(err)
	localPort, err := strconv.Atoi(rawPort)
	must(err)
	localIP := []*geodata.IPRule{{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: &geodata.CIDR{Ip: []byte{127, 0, 0, 1}, Prefix: 32}}}}}
	blocked := rule("local-metadata", "backup")
	blocked.LocalIp = localIP
	blocked.LocalPortList = &xnet.PortList{Range: []*xnet.PortRange{{From: uint32(localPort), To: uint32(localPort)}}}
	must(add(false, blocked))
	check(!relay(), "local IP/port must block actual SOCKS connection")
	blocked.LocalPortList.Range[0].From++
	blocked.LocalPortList.Range[0].To++
	must(add(false, blocked))
	check(relay(), "mismatched local port must not block")
	blocked = rule("http-attributes", "backup")
	blocked.Attributes = map[string]string{"X-Route": "^blocked$", ":method": "^GET$", ":path": "^/route$"}
	must(add(false, blocked))
	check(!relayPayload(os.Args[2], "socks", "GET /route HTTP/1.1\r\nHost: example.com\r\nX-Route: blocked\r\n\r\n"), "sniffed HTTP attributes must block")
	check(relayPayload(os.Args[2], "socks", "GET /route HTTP/1.1\r\nHost: example.com\r\nX-Route: allowed\r\n\r\n"), "attribute mismatch must permit echo")
	blocked = rule("vless-route", "backup")
	blocked.InboundTag = []string{"vless"}
	blocked.VlessRouteList = &xnet.PortList{Range: []*xnet.PortRange{{From: 0x4b71, To: 0x4b71}}}
	must(add(false, blocked))
	check(!relayPayload(os.Args[3], "vless", "route-id"), "VLESS UUID route field must block")
	blocked.VlessRouteList.Range[0].From++
	blocked.VlessRouteList.Range[0].To++
	must(add(false, blocked))
	check(relayPayload(os.Args[3], "vless", "route-id"), "VLESS route mismatch must permit echo")
	must(add(false))
	httpEcho, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer httpEcho.Close()
	go func() {
		for {
			c, err := httpEcho.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, err := http.ReadRequest(bufio.NewReader(c))
				if err == nil {
					io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhttp-routed")
				}
			}()
		}
	}()
	httpRelay := func(value string) bool {
		c, err := net.DialTimeout("tcp", os.Args[4], time.Second)
		must(err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = fmt.Fprintf(c, "GET http://%s/route?query=1 HTTP/1.1\r\nHost: ignored.example\r\nX-Route: %s\r\nConnection: close\r\n\r\n", httpEcho.Addr(), value)
		must(err)
		response, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return err == nil && response.StatusCode == 200 && string(body) == "http-routed"
	}
	blocked = rule("plain-http-attributes", "backup")
	blocked.InboundTag = []string{"http"}
	blocked.Attributes = map[string]string{"X-Route": "^blocked$", ":method": "^GET$", ":path": "^/route$"}
	blocked.Protocol = []string{"http/1.1"}
	must(add(false, blocked))
	check(!httpRelay("blocked"), "PlainHTTP attributes must block")
	check(httpRelay("allowed"), "PlainHTTP attribute mismatch must forward")
	must(add(false))
	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	must(err)
	defer udpEcho.Close()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, peer, err := udpEcho.ReadFrom(buffer)
			if err != nil {
				return
			}
			udpEcho.WriteTo(buffer[:n], peer)
		}
	}()
	udpRelay := func(match bool) bool {
		control, err := net.DialTimeout("tcp", os.Args[2], time.Second)
		must(err)
		defer control.Close()
		control.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = control.Write([]byte{5, 1, 0})
		must(err)
		auth := make([]byte, 2)
		_, err = io.ReadFull(control, auth)
		must(err)
		check(auth[0] == 5 && auth[1] == 0, "UDP SOCKS auth")
		_, err = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		must(err)
		reply := make([]byte, 10)
		_, err = io.ReadFull(control, reply)
		must(err)
		check(reply[0] == 5 && reply[1] == 0 && reply[3] == 1, "UDP ASSOCIATE reply")
		relayPort := binary.BigEndian.Uint16(reply[8:])
		blocked := rule("udp-local-metadata", "backup")
		blocked.Networks = []xnet.Network{xnet.Network_UDP}
		blocked.LocalIp = localIP
		port := relayPort
		if !match {
			port++
		}
		blocked.LocalPortList = &xnet.PortList{Range: []*xnet.PortRange{{From: uint32(port), To: uint32(port)}}}
		must(add(false, blocked))
		c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(relayPort)})
		must(err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		echoPort := udpEcho.LocalAddr().(*net.UDPAddr).Port
		payload := "udp-local-route"
		packet := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(echoPort >> 8), byte(echoPort)}
		packet = append(packet, []byte(payload)...)
		_, err = c.Write(packet)
		must(err)
		response := make([]byte, 65535)
		n, err := c.Read(response)
		return err == nil && n == len(packet) && string(response[10:n]) == payload
	}
	check(!udpRelay(true), "SOCKS UDP local IP/port must use the association socket")
	check(udpRelay(false), "SOCKS UDP local port mismatch must permit echo")
	must(add(false))
	// Dynamic balancers use the live outbound manager and publish atomically.
	pool := &router.BalancingRule{Tag: "dynamic", OutboundSelector: []string{"backup"}, Strategy: "roundrobin"}
	balanced := rule("balanced", "")
	balanced.TargetTag = &router.RoutingRule_BalancingTag{BalancingTag: "dynamic"}
	_, err = client.AddRule(ctx, &command.AddRuleRequest{Config: serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{pool}, Rule: []*router.RoutingRule{balanced}})})
	must(err)
	check(!relay(), "dynamic roundrobin must route to blackhole")
	info, err := client.GetBalancerInfo(ctx, &command.GetBalancerInfoRequest{Tag: "dynamic"})
	must(err)
	check(info.Balancer.Override != nil && info.Balancer.Override.Target == "" && len(info.Balancer.PrincipleTarget.Tag) == 1 && info.Balancer.PrincipleTarget.Tag[0] == "backup", "canonical balancer info")
	_, err = client.OverrideBalancerTarget(ctx, &command.OverrideBalancerTargetRequest{BalancerTag: "dynamic", Target: "direct"})
	must(err)
	check(relay(), "override must affect dispatcher")
	pool2 := &router.BalancingRule{Tag: "unpublished", OutboundSelector: []string{"direct"}, Strategy: "random"}
	_, err = client.AddRule(ctx, &command.AddRuleRequest{ShouldAppend: true, Config: serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{pool2}, Rule: []*router.RoutingRule{{}}})})
	check(err != nil, "invalid dynamic batch accepted")
	_, err = client.GetBalancerInfo(ctx, &command.GetBalancerInfoRequest{Tag: "unpublished"})
	check(err != nil, "failed batch published balancer")
	check(relay(), "failed batch changed previous override")
	must(add(true))
	check(relay(), "append lost existing override")
	_, err = client.AddRule(ctx, &command.AddRuleRequest{ShouldAppend: true, Config: serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{pool}})})
	check(err != nil, "duplicate balancer tag accepted")
	_, err = client.OverrideBalancerTarget(ctx, &command.OverrideBalancerTargetRequest{BalancerTag: "dynamic", Target: "not-registered"})
	must(err)
	check(!relay(), "unknown override must not fall through to default")
	_, err = client.OverrideBalancerTarget(ctx, &command.OverrideBalancerTargetRequest{BalancerTag: "dynamic"})
	must(err)
	check(!relay(), "clear override must restore strategy")
	must(add(false))
	_, err = client.GetBalancerInfo(ctx, &command.GetBalancerInfoRequest{Tag: "dynamic"})
	check(err != nil, "replacement retained dynamic balancer")
	check(relay(), "empty replacement did not restore default")
	// Round robin stores a normalized cursor even as the live candidate set changes.
	pool.OutboundSelector = []string{""}
	_, err = client.AddRule(ctx, &command.AddRuleRequest{Config: serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{pool}, Rule: []*router.RoutingRule{balanced}})})
	must(err)
	check(!relay() && relay() && !relay(), "roundrobin sorted candidate order")
	handlers := handler.NewHandlerServiceClient(conn)
	_, err = handlers.RemoveOutbound(ctx, &handler.RemoveOutboundRequest{Tag: "backup"})
	must(err)
	check(relay(), "roundrobin must immediately see removal")
	blockedConfig, err := (&conf.BlackholeConfig{}).Build()
	must(err)
	_, err = handlers.AddOutbound(ctx, &handler.AddOutboundRequest{Outbound: &core.OutboundHandlerConfig{Tag: "backup", ProxySettings: serial.ToTypedMessage(blockedConfig)}})
	must(err)
	check(!relay(), "roundrobin cursor after candidate shrink and expansion")
	info, err = client.GetBalancerInfo(ctx, &command.GetBalancerInfoRequest{Tag: "dynamic"})
	must(err)
	check(len(info.Balancer.PrincipleTarget.Tag) == 2 && info.Balancer.PrincipleTarget.Tag[0] == "backup" && info.Balancer.PrincipleTarget.Tag[1] == "direct", "sorted live candidates after add/remove")
	// A failed balancer terminates rule selection, then dispatcher uses default.
	for _, selector := range []string{"missing-prefix", "*"} {
		pool.OutboundSelector = []string{selector}
		_, err = client.AddRule(ctx, &command.AddRuleRequest{Config: serial.ToTypedMessage(&router.Config{BalancingRule: []*router.BalancingRule{pool}, Rule: []*router.RoutingRule{balanced, rule("later-blackhole", "backup")}})})
		must(err)
		info, err = client.GetBalancerInfo(ctx, &command.GetBalancerInfoRequest{Tag: "dynamic"})
		must(err)
		check(info.Balancer.PrincipleTarget != nil && len(info.Balancer.PrincipleTarget.Tag) == 0, "selector must use literal prefixes without synthesized candidates")
		check(relay(), "empty balancer must select default instead of later matching rule")
	}
	must(add(false))
	fmt.Println("AddRule Go client: atomic mutation, ordering, local IP/port, sniffed and PlainHTTP attributes, VLESS route, dynamic balancer transactions/overrides and TCP/UDP forwarding passed")
}
