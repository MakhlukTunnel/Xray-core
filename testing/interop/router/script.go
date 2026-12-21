// Compare the complete official core's routing feature with the same JSON
// config and Lua file in Rust. Reads {"config":..., "requests":[...]} from
// stdin and writes one JSON value per request: ["outboundTag","ruleTag"],
// "no-clue", or an error category string.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"os"
	"strings"
)

type request struct {
	InboundTag     string
	SourceIPs      []string
	SourcePort     int
	TargetIPs      []string
	TargetPort     int
	LocalIPs       []string
	LocalPort      int
	TargetDomain   string
	Network        int
	Protocol       string
	User           string
	VlessRoute     int
	SkipDNSResolve bool
	Attributes     map[string]string
}

type routeContext struct{ request }

func ips(values []string) []net.IP {
	if values == nil {
		return nil
	}
	out := make([]net.IP, len(values))
	for i, value := range values {
		out[i] = net.ParseIP(value)
	}
	return out
}

func (c routeContext) GetInboundTag() string            { return c.InboundTag }
func (c routeContext) GetSourceIPs() []net.IP           { return ips(c.SourceIPs) }
func (c routeContext) GetSourcePort() net.Port          { return net.Port(c.SourcePort) }
func (c routeContext) GetTargetIPs() []net.IP           { return ips(c.TargetIPs) }
func (c routeContext) GetTargetPort() net.Port          { return net.Port(c.TargetPort) }
func (c routeContext) GetLocalIPs() []net.IP            { return ips(c.LocalIPs) }
func (c routeContext) GetLocalPort() net.Port           { return net.Port(c.LocalPort) }
func (c routeContext) GetTargetDomain() string          { return c.TargetDomain }
func (c routeContext) GetNetwork() net.Network          { return net.Network(c.Network) }
func (c routeContext) GetProtocol() string              { return c.Protocol }
func (c routeContext) GetUser() string                  { return c.User }
func (c routeContext) GetVlessRoute() net.Port          { return net.Port(c.VlessRoute) }
func (c routeContext) GetAttributes() map[string]string { return c.Attributes }
func (c routeContext) GetSkipDNSResolve() bool          { return c.SkipDNSResolve }

func main() {
	var input struct {
		Config   json.RawMessage
		Requests []request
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
		if !strings.Contains(err.Error(), "failed to prepare routing script") {
			panic(err)
		}
		out.Encode("prepare")
		return
	}
	defer server.Close()
	if err := server.Start(); err != nil {
		if !strings.Contains(err.Error(), "failed to initialize routing script") {
			panic(err)
		}
		out.Encode("initialize")
		return
	}
	router := server.GetFeature(routing.RouterType()).(routing.Router)
	for _, q := range input.Requests {
		route, err := router.PickRoute(routeContext{q})
		if err != nil {
			if errors.Is(err, common.ErrNoClue) {
				out.Encode("no-clue")
				continue
			}
			matched := false
			for _, key := range []string{"route blocked", "execution failed", "outboundTag", "ruleTag", "error or string", "balancer pool not found", "deadline exceeded"} {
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
		out.Encode([]string{route.GetOutboundTag(), route.GetRuleTag()})
	}
}
