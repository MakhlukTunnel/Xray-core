// Compare the official core's observatory probing and balancer picks with
// the same JSON config in Rust. Reads {"config":..., "ports":[...]} from
// stdin, waits for two observation statuses, and writes one JSON object:
// {"statuses":[[tag,alive,deadDelay],...],"picks":[tagPerPort...]}.
// Delay values are not compared (timing), only alive/dead and whether a
// dead status carries the 99999999 sentinel delay.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/xtls/xray-core/app/observatory"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/extension"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"os"
	"sort"
	"time"
)

type routeContext struct{ port int }

func (c routeContext) GetInboundTag() string            { return "in" }
func (c routeContext) GetSourceIPs() []net.IP           { return nil }
func (c routeContext) GetSourcePort() net.Port          { return 12345 }
func (c routeContext) GetTargetIPs() []net.IP           { return nil }
func (c routeContext) GetTargetPort() net.Port          { return net.Port(c.port) }
func (c routeContext) GetLocalIPs() []net.IP            { return nil }
func (c routeContext) GetLocalPort() net.Port           { return 0 }
func (c routeContext) GetTargetDomain() string          { return "example.com" }
func (c routeContext) GetNetwork() net.Network          { return net.Network_TCP }
func (c routeContext) GetProtocol() string              { return "" }
func (c routeContext) GetUser() string                  { return "" }
func (c routeContext) GetVlessRoute() net.Port          { return 0 }
func (c routeContext) GetAttributes() map[string]string { return nil }
func (c routeContext) GetSkipDNSResolve() bool          { return false }

func main() {
	var input struct {
		Config json.RawMessage
		Ports  []int
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		panic(err)
	}
	cfg, err := serial.LoadJSONConfig(bytes.NewReader(input.Config))
	if err != nil {
		panic(err)
	}
	server, err := core.New(cfg)
	if err != nil {
		panic(err)
	}
	defer server.Close()
	if err := server.Start(); err != nil {
		panic(err)
	}
	feature := server.GetFeature(extension.ObservatoryType()).(extension.Observatory)
	var result *observatory.ObservationResult
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		msg, err := feature.GetObservation(context.Background())
		if err != nil {
			panic(err)
		}
		result = msg.(*observatory.ObservationResult)
		ready := len(result.Status) == 2
		for _, status := range result.Status {
			if status.OutboundTag == "out-good" && !status.Alive {
				ready = false
			}
			if status.OutboundTag == "out-bad" && status.Alive {
				ready = false
			}
		}
		if ready {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	statuses := make([][]interface{}, 0, len(result.Status))
	for _, status := range result.Status {
		statuses = append(statuses, []interface{}{
			status.OutboundTag, status.Alive, status.Delay == 99999999,
		})
	}
	sort.Slice(statuses, func(i, j int) bool {
		return statuses[i][0].(string) < statuses[j][0].(string)
	})
	router := server.GetFeature(routing.RouterType()).(routing.Router)
	picks := make([]string, 0, len(input.Ports))
	for _, port := range input.Ports {
		route, err := router.PickRoute(routeContext{port})
		if err != nil {
			picks = append(picks, "error: "+err.Error())
			continue
		}
		picks = append(picks, route.GetOutboundTag())
	}
	json.NewEncoder(os.Stdout).Encode(map[string]interface{}{
		"statuses": statuses,
		"picks":    picks,
	})
}
