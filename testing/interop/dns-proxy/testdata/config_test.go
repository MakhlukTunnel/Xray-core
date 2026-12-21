package conf_test

import (
	"encoding/hex"
	"encoding/json"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
	"os"
	"strings"
	"testing"
)

func TestXrayRustDNSConfig(t *testing.T) {
	inputs := []string{`{}`, `{"address":"8.8.8.8","port":53,"network":"TCP","userLevel":7}`, `{"rewriteAddress":"[2001:db8::1]","rewritePort":5353,"rewriteNetwork":"udp"}`, `{"address":"::ffff:192.0.2.1","rewriteAddress":"ignored","port":0,"rewritePort":55,"network":"invalid","rewriteNetwork":"tcp"}`, `{"rewriteNetwork":"unix","address":" dns.test "}`, `{"rules":[]}`, `{"rules":[{"action":"unknown"}]}`, `{"rules":[{"action":"return","rCode":65536}]}`}
	for _, mode := range []string{"reject", "drop", "skip", "", "REJECT", "bogus"} {
		for _, types := range []string{"null", "[]", "[1,28,65]", "[-1]", "[65536]", "[0,65535]"} {
			inputs = append(inputs, `{"nonIPQuery":"`+mode+`","blockTypes":`+types+`}`)
		}
	}
	for _, value := range []string{`null`, `0`, `1`, `65535`, `65536`, `2147483648`, `-1`, `1.5`, `true`, `[]`, `{}`, `""`, `"0"`, `"1,28,65"`, `"1-3, 28"`, `"3-1"`, `"1-2-3"`, `"65536"`, `"01"`, `"+1"`, `"1, ,28"`, `" 1 - 3 "`} {
		inputs = append(inputs, `{"rules":[{"action":"DiReCt","qType":`+value+`}]}`)
	}
	for _, value := range []string{`null`, `[]`, `"Example,full:Example.COM"`, `["domain:Example.com","regexp:^a.*$","keyword:Ab","dotless:","dotless:ab"]`, `["dotless:a.b"]`, `123`, `[123]`, `[null]`, `["geosite:missing"]`, `["ext:missing.dat:FOO"]`, `["ext::FOO"]`, `["ext:file:"]`, `["ext:file:X@"]`} {
		inputs = append(inputs, `{"rules":[{"action":"hijack","domain":`+value+`,"rCode":65535}]}`)
	}
	inputs = append(inputs, `{"nonIPQuery":"skip","rules":[]}`, `{"blockTypes":[],"rules":[]}`, `{"nonIPQuery":null,"rules":[]}`, `{"address":null,"port":null,"network":null,"rewriteNetwork":null,"rewritePort":null,"userLevel":null}`, `{"rules":[{"action":"drop","qType":"65536","rCode":65536}]}`)
	type row struct {
		Input json.RawMessage `json:"input"`
		Wire  string          `json:"wire"`
		Error string          `json:"error"`
	}
	rows := []row{}
	for _, input := range inputs {
		r := row{Input: json.RawMessage(input)}
		var c conf.DNSOutboundConfig
		err := json.Unmarshal([]byte(input), &c)
		if err == nil {
			var p proto.Message
			p, err = c.Build()
			if err == nil {
				b, e := proto.MarshalOptions{Deterministic: true}.Marshal(p)
				err = e
				r.Wire = hex.EncodeToString(b)
			}
		}
		if err != nil {
			r.Error = err.Error()
			if i := strings.Index(r.Error, " > stat "); i >= 0 {
				r.Error = r.Error[:i] + " > stat <asset>: no such file or directory"
			}
		}
		rows = append(rows, r)
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("XRAY_DNS_CONFIG_FIXTURE"), append(b, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
