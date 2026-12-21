package conf

import (
	"encoding/hex"
	"encoding/json"
	"github.com/xtls/xray-core/proxy/freedom"
	"google.golang.org/protobuf/proto"
	"os"
	"testing"
)

type rustFirewallRow struct {
	Input json.RawMessage `json:"input"`
	Error bool            `json:"error"`
	Wire  string          `json:"wire"`
}

func TestRustFirewallConfigFixture(t *testing.T) {
	data, err := os.ReadFile(os.Getenv("XRAY_FIREWALL_CASES"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []json.RawMessage
	if err = json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	rows := []rustFirewallRow{}
	for _, raw := range cases {
		row := rustFirewallRow{Input: raw}
		var config FreedomConfig
		err = json.Unmarshal(raw, &config)
		var out proto.Message
		if err == nil {
			out, err = config.Build()
		}
		row.Error = err != nil
		if err == nil {
			c := out.(*freedom.Config)
			b, err := proto.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			row.Wire = hex.EncodeToString(b)
		}
		rows = append(rows, row)
	}
	result, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("XRAY_FIREWALL_CONFIG"), result, 0600); err != nil {
		t.Fatal(err)
	}
}
