// Generate canonical startup rule builders with the read-only primary Go code.
// Invoke individually with the output fixture asset directory as its argument.
package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

type fixture struct {
	JSON  json.RawMessage
	Rule  []byte
	Error bool
}

func main() {
	dir, err := filepath.Abs(os.Args[1])
	if err != nil {
		panic(err)
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		panic(err)
	}
	os.Setenv("XRAY_LOCATION_ASSET", dir)
	sites := &geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: []*geodata.Domain{
		{Type: geodata.Domain_Full, Value: "allowed.example", Attribute: []*geodata.Domain_Attribute{{Key: "ads", TypedValue: &geodata.Domain_Attribute_BoolValue{BoolValue: false}}}},
		{Type: geodata.Domain_Domain, Value: "sub.example", Attribute: []*geodata.Domain_Attribute{{Key: "ads"}, {Key: "cn"}}},
		{Type: geodata.Domain_Full, Value: "unfiltered.example"},
		{Type: geodata.Domain_Regex, Value: "[", Attribute: []*geodata.Domain_Attribute{{Key: "ads"}}},
	}}}}
	raw, err := proto.Marshal(sites)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "routing-geosite.dat"), raw, 0644); err != nil {
		panic(err)
	}
	inputs := []string{
		"{}",
		"{\"outboundTag\":\"direct\"}",
		"{\"outboundTag\":\"direct\",\"ruleTag\":\"你好\",\"balancerTag\":\"pool\",\"inboundTag\":\"a,b\",\"network\":[\"tcp\",\"UDP\",\"unix\",\"unknown\"],\"attrs\":{\"X-Token\":\"^secret$\"},\"localIP\":[\"127.0.0.1\"],\"localPort\":1080,\"vlessRoute\":\"1234-1235\"}",
	}
	fields := []string{
		"\"domain\":\"full:EXAMPLE.COM.,domain:example.com\"",
		"\"domain\":[\"full:ignored\"],\"domains\":[\"full:selected\"]",
		"\"domain\":[\"full:ignored\"],\"domains\":[]",
		"\"domain\":[\"dotless:\",\"dotless:foo\",\"REGEXP:literal\",\"keyword:bar\"]",
		"\"domain\":[\"dotless:has.dot\"]",
		"\"domain\":[\"regexp:[\"]",
		"\"domain\":[\"ext:routing-geosite.dat:test@ADS@CN\"]",
		"\"domain\":[\"ext-domain:routing-geosite.dat:test\"]",
		"\"domain\":[\"ext-site:routing-geosite.dat:test@ads\"]",
		"\"domain\":[\"ext:routing-geosite.dat:test@\"]",
		"\"domain\":[\"ext:routing-geosite.dat:test@@ads\"]",
		"\"domain\":[\"ext:routing-geosite.dat:missing\"]",
		"\"domain\":[\"ext:missing\"]",
		"\"sourceIP\":[\"127.0.0.1\"],\"source\":[\"192.0.2.1\"]",
		"\"sourceIP\":[],\"source\":[\"192.0.2.1\"]",
		"\"source\":\"!127.0.0.0/8\",\"localIP\":\"::1,127.0.0.1\"",
		"\"ip\":[\"invalid\"]",
		"\"port\":0", "\"port\":65536", "\"port\":4294967295", "\"port\":4294967296",
		"\"port\":\"0\"", "\"port\":\"65536\"", "\"port\":\"80-79\"", "\"port\":\"80, 81-90,,\"",
		"\"port\":\"01\"", "\"port\":\"+1\"", "\"port\":\" 80 - 90 \"",
		"\"port\":\"\"", "\"port\":[]", "\"port\":-1", "\"port\":1.5",
		"\"network\":\"tcp,udp\",\"protocol\":\"http,tls\",\"user\":\"a,b\",\"process\":\"foo,bar\",\"localOS\":\"linux,windows\"",
		"\"network\":[\"tcp\",\"udp\"]", "\"network\":\" tcp\"",
		"\"webhook\":{\"url\":\"\"}", "\"webhook\":{\"url\":\"http://example.test/\",\"deduplication\":3,\"headers\":{\"a\":\"b\"}}",
		"\"type\":\"unknown\",\"sourcePort\":\"123\",\"localPort\":\"1234\",\"vlessRoute\":0",
	}
	for _, fields := range fields {
		inputs = append(inputs, "{\"outboundTag\":\"direct\","+fields+"}")
	}
	inputs = append(inputs, "{\"balancerTag\":\"pool\",\"inboundTag\":\"socks\"}")
	var output []fixture
	for _, input := range inputs {
		f := fixture{JSON: json.RawMessage(input)}
		var config conf.RouterConfig
		wrapper := []byte("{\"rules\":[" + input + "]}")
		err := json.Unmarshal(wrapper, &config)
		if err == nil {
			built, buildErr := config.Build()
			err = buildErr
			if err == nil {
				f.Rule, err = proto.Marshal(built.Rule[0])
			}
		}
		f.Error = err != nil
		output = append(output, f)
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		panic(err)
	}
}
