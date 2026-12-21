package dns

import (
	"encoding/hex"
	"encoding/json"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/features/policy"
	"golang.org/x/net/dns/dnsmessage"
	"google.golang.org/protobuf/proto"
	"os"
	"testing"
)

type rulePolicy struct{}

func (rulePolicy) Type() interface{}              { return policy.ManagerType() }
func (rulePolicy) Start() error                   { return nil }
func (rulePolicy) Close() error                   { return nil }
func (rulePolicy) ForLevel(uint32) policy.Session { return policy.SessionDefault() }
func (rulePolicy) ForSystem() policy.System       { return policy.System{} }
func TestXrayRustDNSRules(t *testing.T) {
	configs := []*Config{{}}
	for _, kind := range []geodata.Domain_Type{geodata.Domain_Substr, geodata.Domain_Full, geodata.Domain_Domain, geodata.Domain_Regex} {
		for _, pattern := range []string{"example.com", "EXAMPLE.COM", "", "^a.*\\.com$", "(?i)EXAMPLE", "[", "日本", "a_b", "Σ", "İ", ".example.com"} {
			configs = append(configs, &Config{Rule: []*DNSRuleConfig{{Action: RuleAction_Return, QType: []int32{1, 65, 65537}, RCode: 5, Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: kind, Value: pattern}}}}}}})
		}
	}
	configs = append(configs, &Config{Rule: []*DNSRuleConfig{{Action: RuleAction_Drop, QType: []int32{28}}, {Action: RuleAction_Direct, QType: []int32{65}}, {Action: RuleAction_Hijack, RCode: 15}}})
	type match struct {
		Domain string     `json:"domain"`
		QType  uint16     `json:"qtype"`
		Action RuleAction `json:"action"`
		RCode  uint16     `json:"rcode"`
	}
	type row struct {
		Wire    string  `json:"wire"`
		Error   string  `json:"error"`
		Matches []match `json:"matches"`
	}
	rows := []row{}
	for _, config := range configs {
		wire, _ := proto.Marshal(config)
		r := row{Wire: hex.EncodeToString(wire), Matches: []match{}}
		h := new(Handler)
		err := h.Init(config, &fixtureClient{}, rulePolicy{})
		if err != nil {
			r.Error = err.Error()
		} else {
			for _, domain := range []string{"example.com.", "ExAmPlE.cOm.", "a.example.com.", "badexample.com.", "example.com..", ".", "", "A.com.", "abc.com.", "日本.", "a_b.", "ΟΣ.", "İ.", "i.", "a.Σ."} {
				for _, qtype := range []uint16{0, 1, 28, 65, 65535} {
					action, rcode := h.applyRules(dnsmessage.Type(qtype), domain)
					r.Matches = append(r.Matches, match{domain, qtype, action, uint16(rcode)})
				}
			}
		}
		rows = append(rows, r)
	}
	b, e := json.MarshalIndent(rows, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("XRAY_DNS_RULES_FIXTURE"), append(b, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
}
