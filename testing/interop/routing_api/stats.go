// Build/run individually from the primary Go module.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	command "github.com/xtls/xray-core/app/router/command"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	_ "github.com/xtls/xray-core/main/distro/all"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	mode := flag.String("mode", "client", "server or client")
	api := flag.String("api", "127.0.0.1:0", "RPC listener")
	control := flag.String("control", "127.0.0.1:0", "fixture control listener")
	limit := flag.Bool("limit", true, "test the injected channel's single subscriber limit")
	flag.Parse()
	if *mode == "server" {
		server(*api, *control, *limit)
		return
	}
	client(*api, *control, *limit)
}
func server(api, control string, limit bool) {
	config, err := core.LoadConfig("json", bytes.NewReader([]byte(`{"log":{"loglevel":"none"},"routing":{"rules":[{"inboundTag":["test"],"outboundTag":"selected"}]},"outbounds":[{"protocol":"freedom","tag":"direct"}]}`)))
	must(err)
	instance, err := core.New(config)
	must(err)
	defer instance.Close()
	channel := appstats.NewChannel(&appstats.ChannelConfig{SubscriberLimit: 1, BufferSize: 16, Blocking: true})
	if !limit {
		manager, err := appstats.NewManager(context.Background(), &appstats.Config{})
		must(err)
		registered, err := manager.RegisterChannel("routing")
		must(err)
		channel = registered.(*appstats.Channel)
		defer manager.Close()
	}
	router := instance.GetFeature(routing.RouterType()).(routing.Router)
	service := command.NewRoutingServer(router, channel)
	rpc := grpc.NewServer()
	command.RegisterRoutingServiceServer(rpc, service)
	desc := command.RoutingService_ServiceDesc
	desc.ServiceName = "v2ray.core.app.router.command.RoutingService"
	rpc.RegisterService(&desc, service)
	listener, err := net.Listen("tcp", api)
	must(err)
	admin, err := net.Listen("tcp", control)
	must(err)
	go rpc.Serve(listener)
	go func() {
		for {
			conn, err := admin.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				switch strings.TrimSpace(line) {
				case "close":
					channel.Close()
				case "bad":
					channel.Publish(context.Background(), "malformed")
				case "external":
					channel.Publish(context.Background(), command.AsRoutingRoute(&command.RoutingContext{InboundTag: "external", OutboundTag: "out", OutboundGroupTags: []string{"outer", "inner"}}))
				}
				json.NewEncoder(conn).Encode(map[string]any{"subscribers": len(channel.Subscribers()), "running": channel.Running()})
			}()
		}
	}()
	json.NewEncoder(os.Stdout).Encode(map[string]string{"api": listener.Addr().String(), "control": admin.Addr().String()})
	select {}
}
func client(api, control string, limit bool) {
	conn, err := grpc.NewClient(api, grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(err)
	defer conn.Close()
	service := command.NewRoutingServiceClient(conn)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	admin := func(action string) (int, bool) {
		c, err := net.DialTimeout("tcp", control, time.Second)
		must(err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(time.Second))
		fmt.Fprintln(c, action)
		var state struct {
			Subscribers int
			Running     bool
		}
		must(json.NewDecoder(c).Decode(&state))
		return state.Subscribers, state.Running
	}
	wait := func(count int, running bool) {
		deadline := time.Now().Add(time.Second)
		for {
			n, r := admin("state")
			if n == count && r == running {
				return
			}
			if time.Now().After(deadline) {
				panic(fmt.Sprintf("state %d/%v want %d/%v", n, r, count, running))
			}
			time.Sleep(time.Millisecond)
		}
	}
	count := 0
	for index, fields := range [][]string{nil, {"ip", "port", "domain", "outbound"}, {""}, {"outbound_group"}, {"unknown"}} {
		streamCtx, stop := context.WithCancel(ctx)
		var recv func() (*command.RoutingContext, error)
		if index%2 == 0 {
			stream, err := service.SubscribeRoutingStats(streamCtx, &command.SubscribeRoutingStatsRequest{FieldSelectors: fields})
			must(err)
			recv = stream.Recv
		} else {
			desc := &grpc.StreamDesc{ServerStreams: true}
			stream, err := conn.NewStream(streamCtx, desc, "/v2ray.core.app.router.command.RoutingService/SubscribeRoutingStats")
			must(err)
			must(stream.SendMsg(&command.SubscribeRoutingStatsRequest{FieldSelectors: fields}))
			must(stream.CloseSend())
			recv = func() (*command.RoutingContext, error) {
				m := new(command.RoutingContext)
				err := stream.RecvMsg(m)
				return m, err
			}
		}
		wait(1, true)
		if index == 0 && limit {
			second, err := service.SubscribeRoutingStats(ctx, &command.SubscribeRoutingStatsRequest{})
			must(err)
			_, err = second.Recv()
			if status.Code(err) != 2 || status.Convert(err).Message() != "app/stats: Number of subscribers has reached limit" {
				panic(fmt.Sprintf("limit %v", err))
			}
			count++
		}
		for _, publish := range []bool{false, true, true} {
			input := &command.RoutingContext{InboundTag: "test", SourceIPs: [][]byte{{127, 0, 0, 1}}, TargetIPs: [][]byte{{192, 0, 2, 1}}, LocalIPs: [][]byte{{127, 0, 0, 2}}, SourcePort: 65536 + 9, TargetPort: 443, LocalPort: 1080, Protocol: "bittorrent", User: "example@example.com", Attributes: map[string]string{"key": strings.Repeat("x", 100000)}}
			result, err := service.TestRoute(ctx, &command.TestRouteRequest{RoutingContext: input, FieldSelectors: []string{"outbound"}, PublishResult: publish})
			must(err)
			if !proto.Equal(result, &command.RoutingContext{OutboundTag: "selected"}) {
				panic(fmt.Sprintf("unary %v", result))
			}
			count++
			if publish {
				input.OutboundTag = "selected"
				want := command.AsProtobufMessage(fields)(command.AsRoutingRoute(input))
				got, err := recv()
				must(err)
				if !proto.Equal(want, got) {
					panic(fmt.Sprintf("projection %v", fields))
				}
				count++
			}
		}
		stop()
		wait(0, false)
	}
	streamCtx, stop := context.WithCancel(ctx)
	stream, err := service.SubscribeRoutingStats(streamCtx, &command.SubscribeRoutingStatsRequest{FieldSelectors: []string{"outbound"}})
	must(err)
	wait(1, true)
	admin("external")
	got, err := stream.Recv()
	must(err)
	if !proto.Equal(got, &command.RoutingContext{OutboundTag: "out", OutboundGroupTags: []string{"outer", "inner"}}) {
		panic(fmt.Sprintf("groups %v", got))
	}
	count++
	admin("bad")
	_, err = stream.Recv()
	if status.Code(err) != 2 || status.Convert(err).Message() != "app/router/command: Upstream sent malformed statistics." {
		panic(fmt.Sprintf("malformed %v", err))
	}
	count++
	stop()
	wait(0, false)
	streamCtx, stop = context.WithCancel(ctx)
	stream, err = service.SubscribeRoutingStats(streamCtx, &command.SubscribeRoutingStatsRequest{})
	must(err)
	wait(1, true)
	admin("close")
	_, err = stream.Recv()
	if status.Code(err) != 2 || status.Convert(err).Message() != "app/router/command: Upstream closed the subscriber channel." {
		panic(fmt.Sprintf("close %v", err))
	}
	count++
	stop()
	wait(0, false)
	streamCtx, stop = context.WithCancel(ctx)
	stream, err = service.SubscribeRoutingStats(streamCtx, &command.SubscribeRoutingStatsRequest{})
	must(err)
	wait(1, true)
	stop()
	wait(0, false)
	count++
	fmt.Printf("Routing stats: %d publish/projection/limit/cancel/restart/close/malformed/large-flow checks passed\n", count)
}
