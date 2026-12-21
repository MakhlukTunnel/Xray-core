package freedom

import (
	"encoding/hex"
	"encoding/json"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"google.golang.org/protobuf/proto"
	"os"
	"testing"
)

type rustFirewallQuery struct {
	Name    string `json:"name"`
	Network int32  `json:"network"`
	Address string `json:"address"`
	Port    uint16 `json:"port"`
}
type rustFirewallRow struct {
	Input     json.RawMessage `json:"input"`
	Error     bool            `json:"error"`
	Wire      string          `json:"wire"`
	Decisions []int           `json:"decisions"`
	Replies   []string        `json:"replies"`
	Delays    [][2]uint64     `json:"delays"`
}

func TestRustFirewallRuntimeFixture(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("XRAY_FIREWALL_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []rustFirewallRow
	if err = json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(os.Getenv("XRAY_FIREWALL_QUERIES"))
	if err != nil {
		t.Fatal(err)
	}
	var queries []rustFirewallQuery
	if err = json.Unmarshal(data, &queries); err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		row := &rows[i]
		if row.Error {
			continue
		}
		wire, err := hex.DecodeString(row.Wire)
		if err != nil {
			t.Fatal(err)
		}
		var config Config
		if err = proto.Unmarshal(wire, &config); err != nil {
			t.Fatal(err)
		}
		h := new(Handler)
		for _, rc := range config.Firewall {
			r, err := buildRule(rc)
			if err != nil {
				t.Fatal(err)
			}
			h.firewall = append(h.firewall, r)
			row.Replies = append(row.Replies, hex.EncodeToString(r.reply))
			min, max := uint64(30), uint64(90)
			if r.delay != nil {
				min, max = r.delay.Min, r.delay.Max
			}
			span := max - min
			if max < min {
				span = min - max
			}
			row.Delays = append(row.Delays, [2]uint64{min, min + span})
		}
		for _, q := range queries {
			var inbound *session.Inbound
			if q.Name != "<nil>" {
				inbound = &session.Inbound{Name: q.Name}
			}
			r := h.matchRule(net.Network(q.Network), net.ParseAddress(q.Address), net.Port(q.Port), getDefaultRule(inbound))
			decision := -1
			if r != nil {
				decision = -2
				for j, explicit := range h.firewall {
					if r == explicit {
						decision = j
						break
					}
				}
			}
			row.Decisions = append(row.Decisions, decision)
		}
	}
	output, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("XRAY_FIREWALL_OUTPUT"), append(output, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
