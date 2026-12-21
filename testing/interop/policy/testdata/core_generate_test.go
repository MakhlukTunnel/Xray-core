package core_test

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/infra/conf"
)

func TestRustCorePolicyFixture(t *testing.T) {
	t.Setenv(platform.BufferSize, "2")
	rows := []any{}
	for _, input := range []string{
		`{"outbounds":[{"protocol":"freedom"}]}`,
		`{"outbounds":[{"protocol":"freedom"}],"policy":null}`,
		`{"outbounds":[{"protocol":"freedom"}],"policy":{}}`,
		`{"outbounds":[{"protocol":"freedom"}],"policy":{"levels":{"1":{"connIdle":13,"bufferSize":17}},"system":{"statsOutboundUplink":true}}}`,
	} {
		var config conf.Config
		if err := json.Unmarshal([]byte(input), &config); err != nil {
			t.Fatal(err)
		}
		built, err := config.Build()
		if err != nil {
			t.Fatal(err)
		}
		instance, err := core.New(built)
		if err != nil {
			t.Fatal(err)
		}
		manager := instance.GetFeature(policy.ManagerType()).(policy.Manager)
		levels := map[string]any{}
		for _, level := range []uint32{0, 1, 7} {
			p := manager.ForLevel(level)
			levels[strconv.FormatUint(uint64(level), 10)] = map[string]any{
				"timeouts": []uint64{uint64(p.Timeouts.Handshake / time.Second), uint64(p.Timeouts.ConnectionIdle / time.Second), uint64(p.Timeouts.UplinkOnly / time.Second), uint64(p.Timeouts.DownlinkOnly / time.Second)},
				"buffer":   p.Buffer.PerConnection,
			}
		}
		system := manager.ForSystem()
		rows = append(rows, map[string]any{"config": json.RawMessage(input), "levels": levels, "system_buffer": system.Buffer.PerConnection, "system_outbound_uplink": system.Stats.OutboundUplink})
		if err := instance.Close(); err != nil {
			t.Fatal(err)
		}
	}
	encoded, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_POLICY_CORE_FIXTURE"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
