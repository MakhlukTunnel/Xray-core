package policy

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/platform"
	corepolicy "github.com/xtls/xray-core/features/policy"
)

type rustManagerCase struct {
	Name        string        `json:"name"`
	Kind        string        `json:"kind"`
	Policy      *Policy       `json:"policy,omitempty"`
	Base        *Policy       `json:"base,omitempty"`
	DefaultBase bool          `json:"default_base,omitempty"`
	Overrides   []*Policy     `json:"overrides,omitempty"`
	System      *SystemPolicy `json:"system,omitempty"`
	Config      *Config       `json:"config,omitempty"`
}

func rustSession(p corepolicy.Session) any {
	return map[string]any{
		"timeouts": []uint64{uint64(p.Timeouts.Handshake / time.Second), uint64(p.Timeouts.ConnectionIdle / time.Second), uint64(p.Timeouts.UplinkOnly / time.Second), uint64(p.Timeouts.DownlinkOnly / time.Second)},
		"stats":    []bool{p.Stats.UserUplink, p.Stats.UserDownlink, p.Stats.UserOnline},
		"buffer":   p.Buffer.PerConnection,
	}
}

func rustSystem(p corepolicy.System) any {
	return map[string]any{"stats": []bool{p.Stats.InboundUplink, p.Stats.InboundDownlink, p.Stats.OutboundUplink, p.Stats.OutboundDownlink}, "buffer": p.Buffer.PerConnection}
}

func rustManager(m corepolicy.Manager) any {
	levels := map[string]any{}
	for _, level := range []uint32{0, 1, 7, 99, 4294967295} {
		levels[strconv.FormatUint(uint64(level), 10)] = rustSession(m.ForLevel(level))
	}
	return map[string]any{"levels": levels, "system": rustSystem(m.ForSystem()), "start_ok": m.Start() == nil, "close_ok": m.Close() == nil, "is_manager": m.Type() == corepolicy.ManagerType()}
}

func rustObserve(t *testing.T, c rustManagerCase) (result map[string]any) {
	defer func() {
		if recover() != nil {
			result = map[string]any{"panic": true}
		}
	}()
	var value any
	switch c.Kind {
	case "direct":
		value = rustSession(c.Policy.ToCorePolicy())
	case "override":
		p := c.Base
		if c.DefaultBase {
			p = defaultPolicy()
		}
		for _, next := range c.Overrides {
			p.overrideWith(next)
		}
		value = rustSession(p.ToCorePolicy())
	case "system":
		value = rustSystem(c.System.ToCorePolicy())
	case "manager", "default-manager":
		var m corepolicy.Manager = corepolicy.DefaultManager{}
		if c.Kind == "manager" {
			instance, err := New(context.Background(), c.Config)
			if err != nil {
				t.Fatal(err)
			}
			m = instance
		}
		before := rustManager(m)
		t.Setenv(platform.BufferSize, "7")
		if err := platform.ReloadEnvSettings(); err != nil {
			t.Fatal(err)
		}
		value = map[string]any{"before": before, "after": rustManager(m)}
	default:
		t.Fatalf("unknown case kind %q", c.Kind)
	}
	return map[string]any{"panic": false, "value": value}
}

func TestRustManagerFixture(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("XRAY_POLICY_MANAGER_CASES"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []rustManagerCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	rows := []any{}
	for _, c := range cases {
		t.Setenv(platform.BufferSize, "2")
		if err := platform.ReloadEnvSettings(); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, map[string]any{"case": c, "observed": rustObserve(t, c)})
	}
	encoded, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_POLICY_MANAGER_FIXTURE"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
