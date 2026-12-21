// Independent Go peer for increment 175 infra/conf builds.
// Build from the read-only baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-conf175-go \
//	  ~/workspace/projects/xray-rs/testing/interop/conf/conf175.go
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

func show(name string, msg proto.Message, err error) {
	if err != nil {
		fmt.Printf("%s err=%v\n", name, err)
		return
	}
	b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	fmt.Printf("%s proto=%s\n", name, hex.EncodeToString(b))
}

func main() {
	var geo conf.GeodataConfig
	_ = json.Unmarshal([]byte(`{"cron":"0 4 * * *","outbound":"proxy","assets":[{"url":"https://example.com/geoip.dat","file":"geoip.dat"},{"url":"https://github.com/xtls/xray-rules-dat/releases/latest/download/geosite.dat","file":"geosite.dat"}]}`), &geo)
	msg, err := geo.Build()
	show("geodata", msg, err)
	for _, cron := range []string{"*/15 0-23/2 1,15 jan-mar mon-fri", "@daily", "@every 1h30m", "61 * * * *", "@sometimes"} {
		c := conf.GeodataConfig{Cron: &cron}
		_, err := c.Build()
		fmt.Printf("cron %q err=%v\n", cron, err)
	}
	for _, u := range []string{"", "http://example.com/geoip.dat", "https:///geoip.dat"} {
		_, err := (&conf.GeodataAssetConfig{URL: u, File: "geoip.dat"}).Build()
		fmt.Printf("asset %q err=%v\n", u, err)
	}
	for _, tc := range []struct {
		name, typ, settings string
		tcp                 bool
	}{
		{"filter", "filter", `{"blockedSourceIPs":["192.0.2.0/24"],"allowedSourceIPs":["10.0.0.0/8"]}`, true},
		{"filter-bad", "filter", `{"blockedSourceIPs":["192.0.2.0/33"]}`, true},
		{"proxy-protocol", "proxy-protocol", `{}`, true},
		{"proxy-protocol-bad", "proxy-protocol", `{"version":3}`, true},
		{"fragment", "fragment", `{"packets":"tlshello","length":"50-100","delay":"10-20","maxSplit":"3-5"}`, true},
		{"fragment-bad", "fragment", `{"packets":"0-3","length":"50-100"}`, true},
		{"noise-exp", "noise", `{"reset":"30-60","noise":[{"type":"exp","packet":"<b 0d0a><t><r 24><rc 20-40>","delay":"1-3"},{"rand":"10-20"}]}`, false},
		{"noise-bad", "noise", `{"noise":[{"type":"exp","packet":"<x 1>"}]}`, false},
		{"salamander", "salamander", `{"password":"pw"}`, false},
		{"gecko", "salamander", `{"password":"pw","packetSize":"100-500"}`, false},
		{"gecko-bad", "salamander", `{"password":"pw","packetSize":"0-5000"}`, false},
		{"udphop", "udphop", `{"mode":"intervalLocal,perConnRemote","interval":"30-60","remoteIPs":["192.0.2.1","10.0.0.0/8"],"remotePorts":"1000-1002"}`, false},
		{"udphop-bad", "udphop", `{"mode":"bogus"}`, false},
		{"header-custom-tcp", "header-custom", `{"clients":[[{"type":"hex","packet":"0d0a","capture":"a"},{"rand":8,"randRange":"0-255"}]]}`, true},
		{"header-custom-udp", "header-custom", `{"mode":"standalone","client":[{"type":"str","packet":"hi"}]}`, false},
		{"realm", "realm", `{"url":"realm://token123@example.com:8443/room1","stunServers":["stun.example.com:3478"],"ipMode":"V4"}`, false},
		{"realm-bad", "realm", `{"url":"https://example.com/room1","stunServers":["stun.example.com:3478"]}`, false},
		{"unknown", "bogus", `{}`, true},
		{"wrong-network", "noise", `{}`, true},
	} {
		raw := json.RawMessage(tc.settings)
		mask := conf.Mask{Type: tc.typ, Settings: &raw}
		msg, err := mask.Build(tc.tcp)
		show(tc.name, msg, err)
	}
	for _, q := range []conf.QuicParamsConfig{
		{Congestion: "BBR", BrutalUp: "100mbps", MaxIdleTimeout: 30},
		{Congestion: "force-brutal"},
		{BbrProfile: "wild"},
		{MaxIdleTimeout: 3},
	} {
		msg, err := q.Build()
		show(fmt.Sprintf("quic %+v", q), msg, err)
	}
	for _, b := range []conf.Bandwidth{"", "100mbps", "1.5gbps", "512kbps", "10xb"} {
		v, err := b.Bps()
		fmt.Printf("bandwidth %q bps=%d err=%v\n", string(b), v, err)
	}
	kcp := conf.KCPConfig{}
	msg, err = kcp.Build()
	show("kcp-default", msg, err)
	mtu := uint32(20)
	kcp = conf.KCPConfig{Mtu: &mtu}
	_, err = kcp.Build()
	fmt.Printf("kcp-bad-mtu err=%v\n", err)
	hy := conf.HysteriaConfig{Version: 2, Auth: "pw"}
	msg, err = hy.Build()
	show("hysteria", msg, err)
	hy = conf.HysteriaConfig{Version: 1}
	_, err = hy.Build()
	fmt.Printf("hysteria-bad err=%v\n", err)
	ws := conf.WebSocketConfig{Path: "/ws?ed=2048&x=1", Headers: map[string]string{"Host": "example.com"}}
	msg, err = ws.Build()
	show("websocket", msg, err)
	hu := conf.HttpUpgradeConfig{Path: "/hu?ed=1024", Headers: map[string]string{"host": "example.com"}}
	_, err = hu.Build()
	fmt.Printf("httpupgrade-host-header err=%v\n", err)
}
