// Official Xray HandlerService client with locally described extension payloads.
// The primary Go core has no SSH/SlowDNS runtime; this checks its API envelope.
package main

import (
	"bufio"
	"context"
	"fmt"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/trojan"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"os"
	"strconv"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	data, err := os.ReadFile(os.Args[2])
	must(err)
	desc := new(descriptorpb.FileDescriptorSet)
	must(proto.Unmarshal(data, desc))
	files, err := protodesc.NewFiles(desc)
	must(err)
	message := func(name string, fields map[string]interface{}) *serial.TypedMessage {
		d, err := files.FindDescriptorByName(protoreflect.FullName(name))
		must(err)
		m := dynamicpb.NewMessage(d.(protoreflect.MessageDescriptor))
		for name, value := range fields {
			f := m.Descriptor().Fields().ByName(protoreflect.Name(name))
			switch v := value.(type) {
			case string:
				m.Set(f, protoreflect.ValueOfString(v))
			case uint32:
				m.Set(f, protoreflect.ValueOfUint32(v))
			case *dynamicpb.Message:
				m.Mutable(f).List().Append(protoreflect.ValueOfMessage(v))
			default:
				panic("unsupported extension field")
			}
		}
		data, err := proto.Marshal(m)
		must(err)
		return &serial.TypedMessage{Type: name, Value: data}
	}
	conn, err := grpc.NewClient(os.Args[1], grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(err)
	defer conn.Close()
	client := command.NewHandlerServiceClient(conn)
	port, err := strconv.ParseUint(os.Args[3], 10, 16)
	must(err)
	mode := os.Args[6]
	var inboundProxy, outboundProxy *serial.TypedMessage
	if mode == "ssh" {
		key, err := os.ReadFile(os.Args[7])
		must(err)
		d, err := files.FindDescriptorByName("xray.proxy.ssh.Client")
		must(err)
		user := dynamicpb.NewMessage(d.(protoreflect.MessageDescriptor))
		user.Set(user.Descriptor().Fields().ByName("username"), protoreflect.ValueOfString("tester"))
		user.Set(user.Descriptor().Fields().ByName("password"), protoreflect.ValueOfString("secret"))
		inboundProxy = message("xray.proxy.ssh.InboundConfig", map[string]interface{}{"host_key": string(key), "clients": user})
		outboundProxy = message("xray.proxy.ssh.OutboundConfig", map[string]interface{}{"address": "127.0.0.1", "port": uint32(port), "username": "tester", "password": "secret"})
	} else if mode == "socks" {
		user := &protocol.User{Email: "api@test", Level: 7, Account: serial.ToTypedMessage(&socks.Account{Username: "tester", Password: "secret"})}
		inboundProxy = serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_PASSWORD, Accounts: map[string]string{"tester": "secret"}})
		outboundProxy = serial.ToTypedMessage(&socks.ClientConfig{Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: uint32(port), User: user}})
	} else if mode == "trojan" {
		user := &protocol.User{Email: "api@test", Level: 7, Account: serial.ToTypedMessage(&trojan.Account{Password: "secret"})}
		inboundProxy = serial.ToTypedMessage(&trojan.ServerConfig{
			Users:     []*protocol.User{user},
			Fallbacks: []*trojan.Fallback{{Type: "tcp", Dest: "127.0.0.1:9"}},
		})
		outboundProxy = serial.ToTypedMessage(&trojan.ClientConfig{Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: uint32(port), User: user}})
	} else {
		user := &protocol.User{Email: "api@test", Account: serial.ToTypedMessage(&shadowsocks.Account{Password: "secret", CipherType: shadowsocks.CipherType_AES_128_GCM})}
		inboundProxy = serial.ToTypedMessage(&shadowsocks.ServerConfig{Users: []*protocol.User{user}, Network: []net.Network{net.Network_TCP}})
		outboundProxy = serial.ToTypedMessage(&shadowsocks.ClientConfig{Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: uint32(port), User: user}})
	}
	stream := func(fields map[string]interface{}) *internet.StreamConfig {
		return &internet.StreamConfig{ProtocolName: "slowdns", TransportSettings: []*internet.TransportConfig{{ProtocolName: "slowdns", Settings: message("xray.transport.internet.slowdns.Config", fields)}}}
	}
	in := &core.InboundHandlerConfig{Tag: "extension-in", ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{Listen: net.NewIPOrDomain(net.LocalHostIP), PortList: &net.PortList{Range: []*net.PortRange{{From: uint32(port), To: uint32(port)}}}, StreamSettings: stream(map[string]interface{}{"domain": "t.example", "privkey": os.Args[4]})}), ProxySettings: inboundProxy}
	out := &core.OutboundHandlerConfig{Tag: "extension-out", SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: stream(map[string]interface{}{"domain": "t.example", "pubkey": os.Args[5], "server": "127.0.0.1:" + os.Args[3], "qtype": "TXT"})}), ProxySettings: outboundProxy}
	// Wrong extension type must fail before registration/listening. Standard
	// HandlerService errors use Unknown, matching the existing Xray contract.
	bad := proto.Clone(in).(*core.InboundHandlerConfig)
	receiver := new(proxyman.ReceiverConfig)
	must(proto.Unmarshal(bad.ReceiverSettings.Value, receiver))
	receiver.StreamSettings.TransportSettings[0].Settings.Type = "wrong.Config"
	bad.ReceiverSettings = serial.ToTypedMessage(receiver)
	_, err = client.AddInbound(ctx, &command.AddInboundRequest{Inbound: bad})
	if status.Code(err) != codes.Unknown {
		panic(fmt.Sprintf("expected Unknown for wrong extension type, got %v", err))
	}
	absent, err := client.ListInbounds(ctx, &command.ListInboundsRequest{})
	must(err)
	if len(absent.Inbounds) != 0 {
		panic("failed extension registered a handler")
	}
	_, err = client.AddInbound(ctx, &command.AddInboundRequest{Inbound: in})
	must(err)
	_, err = client.AddOutbound(ctx, &command.AddOutboundRequest{Outbound: out})
	must(err)
	ins, err := client.ListInbounds(ctx, &command.ListInboundsRequest{})
	must(err)
	if len(ins.Inbounds) != 1 || !proto.Equal(ins.Inbounds[0], in) {
		panic("ListInbounds lost extension settings")
	}
	outs, err := client.ListOutbounds(ctx, &command.ListOutboundsRequest{})
	must(err)
	found := false
	for _, candidate := range outs.Outbounds {
		if candidate.Tag == out.Tag {
			if !proto.Equal(candidate, out) {
				panic("ListOutbounds lost extension settings")
			}
			found = true
		}
	}
	if !found {
		panic("added outbound absent")
	}
	fmt.Println("ready")
	_, err = bufio.NewReader(os.Stdin).ReadString('\n')
	must(err)
	_, err = client.RemoveOutbound(ctx, &command.RemoveOutboundRequest{Tag: out.Tag})
	must(err)
	_, err = client.RemoveInbound(ctx, &command.RemoveInboundRequest{Tag: in.Tag})
	must(err)
	fmt.Println("official Go HandlerService: " + mode + "/SlowDNS Add/List/Remove passed")
}
