// Run from an independent Xray-core checkout:
// go run /path/to/api_client.go 127.0.0.1:PORT
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	logcommand "github.com/xtls/xray-core/app/log/command"
	observatorycommand "github.com/xtls/xray-core/app/observatory/command"
	proxymancommand "github.com/xtls/xray-core/app/proxyman/command"
	routercommand "github.com/xtls/xray-core/app/router/command"
	statscommand "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common/serial"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/reflection/grpc_reflection_v1"
	"google.golang.org/grpc/status"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	connection, err := grpc.NewClient(os.Args[1], grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(err)
	defer connection.Close()

	handler := proxymancommand.NewHandlerServiceClient(connection)
	inbounds, err := handler.ListInbounds(ctx, &proxymancommand.ListInboundsRequest{IsOnlyTags: true})
	must(err)
	fmt.Println("inbounds:", len(inbounds.Inbounds))
	// AlterOutbound: Go registers no outbound operations.
	_, err = handler.AlterOutbound(ctx, &proxymancommand.AlterOutboundRequest{
		Tag:       "direct",
		Operation: serial.ToTypedMessage(&proxymancommand.AddUserOperation{}),
	})
	if err == nil || !strings.Contains(err.Error(), "not an outbound operation") {
		panic(fmt.Sprintf("AlterOutbound AddUserOperation: %v", err))
	}
	fmt.Println("alterOutbound not-an-outbound-operation ok")

	stats := statscommand.NewStatsServiceClient(connection)
	sys, err := stats.GetSysStats(ctx, &statscommand.SysStatsRequest{})
	must(err)
	fmt.Printf("sysStats uptime=%d goroutine=%d alloc=%d sys=%d numGC=%d\n",
		sys.Uptime, sys.NumGoroutine, sys.Alloc, sys.Sys, sys.NumGC)
	if sys.Alloc == 0 || sys.Sys == 0 {
		panic("GetSysStats alloc/sys must be non-zero")
	}
	queried, err := stats.QueryStats(ctx, &statscommand.QueryStatsRequest{Pattern: ""})
	must(err)
	fmt.Println("queryStats:", len(queried.Stat))

	routing := routercommand.NewRoutingServiceClient(connection)
	rules, err := routing.ListRule(ctx, &routercommand.ListRuleRequest{})
	must(err)
	fmt.Println("rules:", len(rules.Rules))

	observatory := observatorycommand.NewObservatoryServiceClient(connection)
	statusResp, err := observatory.GetOutboundStatus(ctx, &observatorycommand.GetOutboundStatusRequest{})
	must(err)
	fmt.Println("observatory status entries:", len(statusResp.Status.Status))

	logger := logcommand.NewLoggerServiceClient(connection)
	_, err = logger.RestartLogger(ctx, &logcommand.RestartLoggerRequest{})
	must(err)
	fmt.Println("restartLogger ok")

	// Unknown method / service status shape (grpc-go).
	err = connection.Invoke(ctx, "/xray.app.stats.command.StatsService/Nope",
		&statscommand.SysStatsRequest{}, new(statscommand.SysStatsResponse))
	if status.Code(err) != codes.Unimplemented || !strings.Contains(err.Error(), "unknown method Nope") {
		panic(fmt.Sprintf("unknown method: %v", err))
	}
	err = connection.Invoke(ctx, "/xray.unknown.Service/Method",
		&statscommand.SysStatsRequest{}, new(statscommand.SysStatsResponse))
	if status.Code(err) != codes.Unimplemented || !strings.Contains(err.Error(), "unknown service") {
		panic(fmt.Sprintf("unknown service: %v", err))
	}
	fmt.Println("unknown method/service ok")

	// Reflection: list services + file containing symbol.
	reflection := grpc_reflection_v1.NewServerReflectionClient(connection)
	stream, err := reflection.ServerReflectionInfo(ctx)
	must(err)
	must(stream.Send(&grpc_reflection_v1.ServerReflectionRequest{
		MessageRequest: &grpc_reflection_v1.ServerReflectionRequest_ListServices{ListServices: ""},
	}))
	resp, err := stream.Recv()
	must(err)
	services := resp.GetListServicesResponse().Service
	names := make([]string, 0, len(services))
	for _, service := range services {
		names = append(names, service.Name)
	}
	fmt.Println("reflection services:", strings.Join(names, ","))
	for _, want := range []string{
		"xray.app.proxyman.command.HandlerService",
		"xray.app.stats.command.StatsService",
		"xray.app.router.command.RoutingService",
		"xray.app.log.command.LoggerService",
		"grpc.reflection.v1.ServerReflection",
	} {
		found := false
		for _, name := range names {
			if name == want {
				found = true
			}
		}
		if !found {
			panic("reflection missing " + want)
		}
	}
	must(stream.Send(&grpc_reflection_v1.ServerReflectionRequest{
		MessageRequest: &grpc_reflection_v1.ServerReflectionRequest_FileContainingSymbol{
			FileContainingSymbol: "xray.app.stats.command.StatsService",
		},
	}))
	resp, err = stream.Recv()
	must(err)
	files := resp.GetFileDescriptorResponse().FileDescriptorProto
	if len(files) == 0 || len(files[0]) == 0 {
		panic("reflection file descriptor empty")
	}
	fmt.Println("reflection descriptor bytes:", len(files[0]))
	must(stream.CloseSend())
	fmt.Println("API gRPC interop client: all services + reflection passed")
}
