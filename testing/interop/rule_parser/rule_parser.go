// Independent Go peer for increment 194 common/geodata
// (geodat.pb + rule_parser_test). Build from the read-only baseline
// checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-rule-parser-go \
//	  ~/workspace/projects/xray-rs/testing/interop/rule_parser/rule_parser.go
//
// Writes geoip.dat/geosite.dat assets (codes RU/CN/IR and
// CN/GEOLOCATION-!CN, mirroring the Rust test fixture) into a temp
// asset directory, then parses a fixed rule matrix with the baseline
// geodata.ParseIPRules / ParseDomainRules and prints one canonical
// line per rule for comparison with the Rust rendering.
package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"

	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

var ipRules = []string{
	"geoip:ru",
	"!geoip:!cn",
	"ext-ip:geoip.dat:!ir",
	"192.168.0.0/24",
	"!!!192.168.0.0/24",
	"192.168.0.1",
	"fe80::/64",
	"[fe80::]/64",
	"::ffff:192.168.0.1",
	"192.168.0.0/+24",
	"ext:geoip.dat",
	"ext::cn",
	"geoip:",
	"example.com",
	"192.168.0.0/33",
	"192.168.0.0/abc",
	"192.168.0.0/4294967296",
}

var domainRules = []string{
	"geosite:cn",
	"geosite:geolocation-!cn",
	"geosite:cn@!cn",
	"ext-site:geosite.dat:cn@ADS@CN",
	"domain:google.com",
	"keyword:google",
	"dotless:",
	"dotless:google",
	"plain.example.com",
	"ext:geosite.dat",
	"geosite:cn@",
	"geosite:@cn",
	"dotless:a.b",
}

func writeAssets(dir string) {
	geoip := &geodata.GeoIPList{}
	for _, code := range []string{"RU", "CN", "IR"} {
		geoip.Entry = append(geoip.Entry, &geodata.GeoIP{
			Code: code,
			Cidr: []*geodata.CIDR{{Ip: []byte{192, 168, 0, 0}, Prefix: 24}},
		})
	}
	geosite := &geodata.GeoSiteList{}
	for _, code := range []string{"CN", "GEOLOCATION-!CN"} {
		geosite.Entry = append(geosite.Entry, &geodata.GeoSite{
			Code:   code,
			Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "example.com"}},
		})
	}
	for name, message := range map[string]proto.Message{
		"geoip.dat":   geoip,
		"geosite.dat": geosite,
	} {
		bytes, err := proto.Marshal(message)
		if err != nil {
			panic(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), bytes, 0o600); err != nil {
			panic(err)
		}
	}
}

func main() {
	dir, err := os.MkdirTemp("", "rule-parser194")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	writeAssets(dir)
	if err := os.Setenv("xray.location.asset", dir); err != nil {
		panic(err)
	}

	for _, rule := range ipRules {
		rules, err := geodata.ParseIPRules([]string{rule})
		switch {
		case err != nil:
			fmt.Printf("ip %s => err %v\n", rule, err)
		case rules[0].GetGeoip() != nil:
			geoip := rules[0].GetGeoip()
			fmt.Printf("ip %s => geoip file=%s code=%s reverse=%t\n",
				rule, geoip.GetFile(), geoip.GetCode(), geoip.GetReverseMatch())
		default:
			custom := rules[0].GetCustom()
			fmt.Printf("ip %s => custom ip=%s prefix=%d reverse=%t\n",
				rule, hex.EncodeToString(custom.GetCidr().GetIp()),
				custom.GetCidr().GetPrefix(), custom.GetReverseMatch())
		}
	}
	for _, rule := range domainRules {
		rules, err := geodata.ParseDomainRules([]string{rule}, geodata.Domain_Domain)
		switch {
		case err != nil:
			fmt.Printf("domain %s => err %v\n", rule, err)
		case rules[0].GetGeosite() != nil:
			site := rules[0].GetGeosite()
			fmt.Printf("domain %s => geosite file=%s code=%s attrs=%s\n",
				rule, site.GetFile(), site.GetCode(), site.GetAttrs())
		default:
			custom := rules[0].GetCustom()
			fmt.Printf("domain %s => custom type=%d value=%s\n",
				rule, int32(custom.GetType()), custom.GetValue())
		}
	}
}
