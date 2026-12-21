package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"

	logger "github.com/xtls/xray-core/app/log/command"
	handler "github.com/xtls/xray-core/app/proxyman/command"
	routerconfig "github.com/xtls/xray-core/app/router"
	router "github.com/xtls/xray-core/app/router/command"
	stats "github.com/xtls/xray-core/app/stats/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type handlerServer struct {
	handler.UnimplementedHandlerServiceServer
}

func (handlerServer) ListInbounds(ctx context.Context, request *handler.ListInboundsRequest) (*handler.ListInboundsResponse, error) {
	if request.IsOnlyTags {
		return &handler.ListInboundsResponse{Inbounds: []*core.InboundHandlerConfig{{Tag: "one"}, {}, {Tag: "你好<&>"}}}, nil
	}
	var config conf.Config
	if err := json.Unmarshal([]byte(`{"inbounds":[{"tag":"ss","listen":"127.0.0.1","port":1234,"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"secret","network":"tcp,udp"}}]}`), &config); err != nil {
		return nil, err
	}
	built, err := config.InboundConfigs[0].Build()
	if err != nil {
		return nil, err
	}
	return &handler.ListInboundsResponse{Inbounds: []*core.InboundHandlerConfig{built}}, nil
}
func (handlerServer) ListOutbounds(context.Context, *handler.ListOutboundsRequest) (*handler.ListOutboundsResponse, error) {
	var config conf.Config
	if err := json.Unmarshal([]byte(`{"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}]}`), &config); err != nil {
		return nil, err
	}
	built, err := config.OutboundConfigs[0].Build()
	if err != nil {
		return nil, err
	}
	built.Expire = -17
	built.Comment = "<&>\u2028\u2029"
	return &handler.ListOutboundsResponse{Outbounds: []*core.OutboundHandlerConfig{built}}, nil
}
func (handlerServer) GetInboundUsers(ctx context.Context, request *handler.GetInboundUserRequest) (*handler.GetInboundUserResponse, error) {
	if request.Tag == "slow" {
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if request.Tag == "fail" {
		return nil, status.Error(codes.NotFound, "missing % <&> 你好\nline")
	}
	if request.Tag == "large" {
		users := make([]*protocol.User, 2000)
		for i := range users {
			users[i] = &protocol.User{Email: fmt.Sprintf("%04d-%s", i, strings.Repeat("x", 40))}
		}
		return &handler.GetInboundUserResponse{Users: users}, nil
	}
	if request.Tag == "empty" {
		return &handler.GetInboundUserResponse{}, nil
	}
	return &handler.GetInboundUserResponse{Users: []*protocol.User{{Level: 7, Email: request.Email, Account: serial.ToTypedMessage(&shadowsocks.Account{Password: "secret", CipherType: shadowsocks.CipherType_AES_128_GCM})}, {}}}, nil
}
func (handlerServer) GetInboundUsersCount(ctx context.Context, request *handler.GetInboundUserRequest) (*handler.GetInboundUsersCountResponse, error) {
	if request.Tag == "empty" {
		return &handler.GetInboundUsersCountResponse{}, nil
	}
	return &handler.GetInboundUsersCountResponse{Count: 42}, nil
}
func (handlerServer) AlterInbound(ctx context.Context, request *handler.AlterInboundRequest) (*handler.AlterInboundResponse, error) {
	if request.Tag == "fail" {
		return nil, status.Error(codes.NotFound, "missing")
	}
	if request.Tag == "slow" {
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	return &handler.AlterInboundResponse{}, nil
}

func (handlerServer) RemoveInbound(ctx context.Context, request *handler.RemoveInboundRequest) (*handler.RemoveInboundResponse, error) {
	if request.Tag == "fail" {
		return nil, status.Error(codes.NotFound, "missing % <&> 你好\nline")
	}
	if request.Tag == "slow" {
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	return &handler.RemoveInboundResponse{}, nil
}

func (handlerServer) RemoveOutbound(ctx context.Context, request *handler.RemoveOutboundRequest) (*handler.RemoveOutboundResponse, error) {
	if request.Tag == "fail" {
		return nil, status.Error(codes.NotFound, "missing")
	}
	return &handler.RemoveOutboundResponse{}, nil
}

type statsServer struct {
	stats.UnimplementedStatsServiceServer
}

func (statsServer) GetStats(ctx context.Context, request *stats.GetStatsRequest) (*stats.GetStatsResponse, error) {
	return &stats.GetStatsResponse{Stat: &stats.Stat{Name: request.Name, Value: -9223372036854775808}}, nil
}
func (statsServer) QueryStats(ctx context.Context, request *stats.QueryStatsRequest) (*stats.QueryStatsResponse, error) {
	return &stats.QueryStatsResponse{Stat: []*stats.Stat{{Name: request.Pattern, Value: 9223372036854775807}, {}}}, nil
}
func (statsServer) GetStatsOnline(ctx context.Context, request *stats.GetStatsRequest) (*stats.GetStatsResponse, error) {
	return &stats.GetStatsResponse{Stat: &stats.Stat{Name: request.Name, Value: 3}}, nil
}
func (statsServer) GetSysStats(context.Context, *stats.SysStatsRequest) (*stats.SysStatsResponse, error) {
	return &stats.SysStatsResponse{NumGoroutine: 5, Alloc: 18446744073709551615, Uptime: 7}, nil
}
func (statsServer) GetStatsOnlineIpList(ctx context.Context, request *stats.GetStatsRequest) (*stats.GetStatsOnlineIpListResponse, error) {
	return &stats.GetStatsOnlineIpListResponse{Name: request.Name, Ips: map[string]int64{"::1": 0, "127.0.0.1": 1234}}, nil
}
func (statsServer) GetAllOnlineUsers(context.Context, *stats.GetAllOnlineUsersRequest) (*stats.GetAllOnlineUsersResponse, error) {
	return &stats.GetAllOnlineUsersResponse{Users: []string{"one", "你好"}}, nil
}
func (statsServer) GetUsersStats(ctx context.Context, request *stats.GetUsersStatsRequest) (*stats.GetUsersStatsResponse, error) {
	return &stats.GetUsersStatsResponse{Users: []*stats.UserStat{{Email: "one", Ips: []*stats.OnlineIPEntry{{Ip: "::1"}}, Traffic: &stats.TrafficUserStat{Uplink: 1234}}}}, nil
}

type routerServer struct {
	router.UnimplementedRoutingServiceServer
	mu        sync.Mutex
	overrides map[string]string
}

func (s *routerServer) GetBalancerInfo(ctx context.Context, request *router.GetBalancerInfoRequest) (*router.GetBalancerInfoResponse, error) {
	if request.Tag == "fail" {
		return nil, status.Error(codes.NotFound, "missing % <&> 你好\nline")
	}
	if request.Tag == "slow" {
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	b := &router.BalancerMsg{}
	if request.Tag != "empty" {
		s.mu.Lock()
		target := s.overrides[request.Tag]
		s.mu.Unlock()
		b.Override = &router.OverrideInfo{Target: target}
		b.PrincipleTarget = &router.PrincipleTargetInfo{Tag: []string{"direct", "你好<&>", "long-outbound-tag-123456789", "", "e\u0301🙂"}}
	}
	return &router.GetBalancerInfoResponse{Balancer: b}, nil
}

func (s *routerServer) OverrideBalancerTarget(ctx context.Context, request *router.OverrideBalancerTargetRequest) (*router.OverrideBalancerTargetResponse, error) {
	if request.BalancerTag == "fail" {
		return nil, status.Error(codes.NotFound, "missing")
	}
	if request.BalancerTag == "slow" {
		<-ctx.Done()
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	s.mu.Lock()
	s.overrides[request.BalancerTag] = request.Target
	s.mu.Unlock()
	return &router.OverrideBalancerTargetResponse{}, nil
}

func (*routerServer) ListRule(context.Context, *router.ListRuleRequest) (*router.ListRuleResponse, error) {
	return &router.ListRuleResponse{Rules: []*router.ListRuleItem{{Tag: "direct", RuleTag: "rule-1"}, {}}}, nil
}

func (*routerServer) AddRule(ctx context.Context, request *router.AddRuleRequest) (*router.AddRuleResponse, error) {
	config := new(routerconfig.Config)
	if request.Config == nil || request.Config.Type != "xray.app.router.Config" {
		return nil, status.Error(codes.InvalidArgument, "wrong routing config")
	}
	if err := proto.Unmarshal(request.Config.Value, config); err != nil {
		return nil, err
	}
	for _, rule := range config.Rule {
		if rule.RuleTag == "fail" {
			return nil, status.Error(codes.NotFound, "missing")
		}
		if rule.RuleTag == "slow" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	return &router.AddRuleResponse{}, nil
}

func (*routerServer) RemoveRule(ctx context.Context, request *router.RemoveRuleRequest) (*router.RemoveRuleResponse, error) {
	if request.RuleTag == "slow" {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if request.RuleTag == "fail" {
		return nil, status.Error(codes.NotFound, "missing")
	}
	return &router.RemoveRuleResponse{}, nil
}

type loggerServer struct {
	logger.UnimplementedLoggerServiceServer
}

func (loggerServer) RestartLogger(context.Context, *logger.RestartLoggerRequest) (*logger.RestartLoggerResponse, error) {
	return &logger.RestartLoggerResponse{}, nil
}

func main() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	log, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer log.Close()
	server := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, request interface{}, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (interface{}, error) {
		captured := request.(proto.Message)
		if value, ok := request.(*router.AddRuleRequest); ok && value.Config != nil {
			// TypedMessage.Value contains an opaque protobuf. Canonicalize its
			// decoded config only for logging: Go emits oneofs last, Prost
			// emits them in tag order. Every decoded field is still compared.
			value = proto.Clone(value).(*router.AddRuleRequest)
			config := new(routerconfig.Config)
			if proto.Unmarshal(value.Config.Value, config) == nil {
				value.Config.Value, _ = proto.MarshalOptions{Deterministic: true}.Marshal(config)
			}
			captured = value
		}
		data, _ := proto.MarshalOptions{Deterministic: true}.Marshal(captured)
		fmt.Fprintf(log, "%s %x\n", info.FullMethod, data)
		return handler(ctx, request)
	}))
	handler.RegisterHandlerServiceServer(server, handlerServer{})
	stats.RegisterStatsServiceServer(server, statsServer{})
	router.RegisterRoutingServiceServer(server, &routerServer{overrides: make(map[string]string)})
	logger.RegisterLoggerServiceServer(server, loggerServer{})
	fmt.Println(listener.Addr().String())
	os.Stdout.Sync()
	if err := server.Serve(listener); err != nil {
		panic(err)
	}
}
