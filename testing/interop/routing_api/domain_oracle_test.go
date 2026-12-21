// Added by -overlay to the primary geodata package, without changing Go sources.
package geodata

import (
	"encoding/json"
	"github.com/xtls/xray-core/common/geodata/strmatcher"
	"github.com/xtls/xray-core/common/utils"
	"google.golang.org/protobuf/proto"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDomainOracle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("xray.location.asset", dir)
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(os.Getenv("XRAY_RS_SITE"))
	must(err)
	const file = "routing-geosite.dat"
	save := func(contents []byte) { must(os.WriteFile(filepath.Join(dir, file), contents, 0600)) }
	save(data)
	rules, err := ParseDomainRules([]string{"ext:" + file + ":TEST@ads", "full:Allowed.Example", "domain:.sub.example", "ext:" + file + ":TEST", "keyword:all", "regexp:^allowed", "ext:" + file + ":TEST@ads", "ext:" + file + ":TEST@none", "keyword:aa"}, Domain_Substr)
	must(err)
	compact, err := (&CompactMphDomainMatcherFactory{shared: utils.NewWeakCacheMap[string, strmatcher.MphValueMatcher]()}).BuildMatcher(rules)
	must(err)
	reg := newDomainRegistry()
	desktop, err := reg.BuildDomainMatcher(rules)
	must(err)
	type row struct {
		Input                  string
		Desktop, Compact       []uint32
		DesktopAny, CompactAny bool
	}
	var output struct {
		Rules [][]int
		Rows  []row
	}
	for _, rule := range rules {
		b, err := proto.Marshal(rule)
		must(err)
		var payload []int
		for _, v := range b {
			payload = append(payload, int(v))
		}
		output.Rules = append(output.Rules, payload)
	}
	for _, s := range []string{"allowed.example", "sub.example", "x.sub.example", "unfiltered.example", "allowed.test", "aaaaa", "", "missing", "ALLOWED.EXAMPLE", strings.Repeat("long.", 21) + "sub.example"} {
		output.Rows = append(output.Rows, row{s, desktop.Match(s), compact.Match(s), desktop.MatchAny(s), compact.MatchAny(s)})
	}
	b, err := json.MarshalIndent(output, "", "  ")
	must(err)
	must(os.WriteFile(os.Getenv("XRAY_RS_OUTPUT"), append(b, '\n'), 0600))
	other, err := reg.BuildDomainMatcher(rules[3:4])
	must(err)
	save(nil)
	if reg.Reload() == nil || !desktop.MatchAny("unfiltered.example") || !other.MatchAny("unfiltered.example") {
		t.Fatal("failed reload changed active rules")
	}
	replacement, err := proto.Marshal(&GeoSiteList{Entry: []*GeoSite{{Code: "TEST", Domain: []*Domain{{Type: Domain_Full, Value: "updated.example"}}}}})
	must(err)
	save(replacement)
	must(reg.Reload())
	for _, m := range []DomainMatcher{desktop, other} {
		if m.MatchAny("unfiltered.example") || !m.MatchAny("updated.example") {
			t.Fatal("site reload did not reach both handles")
		}
	}
}
