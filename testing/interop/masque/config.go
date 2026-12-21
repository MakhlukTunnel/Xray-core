// Independent Go peer for increment 168: builds masqueSettings with the
// official infra/conf MasqueConfig.Build and prints deterministic proto
// bytes (or the error) per case, plus CONNECT-IP request validation and
// IPRoute.Prefixes results. The Rust test
// independent_go_masque_config compares its own outputs byte for byte.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
	"google.golang.org/protobuf/proto"
)

func buildCase(name, raw string) {
	var cfg conf.MasqueConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		fmt.Printf("%s ERROR %v\n", name, err)
		return
	}
	msg, err := cfg.Build()
	if err != nil {
		fmt.Printf("%s ERROR %v\n", name, err)
		return
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		fmt.Printf("%s ERROR %v\n", name, err)
		return
	}
	fmt.Printf("%s OK %s\n", name, hex.EncodeToString(data))
}

func main() {
	warp := os.Getenv("WARP_PRIVATE_KEY")
	warpPub := os.Getenv("WARP_PUBLIC_KEY")
	buildCase("defaults", `{}`)
	buildCase("auth", `{"host":"proxy.example:8443","path":"/masque/{target}/{ipproto}/","user":"alice","pass":"secret","headers":{"X-Test":"1"}}`)
	buildCase("template", `{"path":"/masque{?target,ipproto}"}`)
	buildCase("warp", fmt.Sprintf(`{"warp":{"privateKey":%q,"publicKey":%q,"address":["172.16.0.2/32","2606:4700:110::2"]}}`, warp, warpPub))
	buildCase("badpath", `{"path":"/{foo}"}`)
	buildCase("badhost", `{"host":"exa mple.com"}`)
	buildCase("badheader", `{"headers":{"Host":"x"}}`)
	buildCase("badxmux", `{"xmux":{"maxConnections":2,"maxConcurrency":2}}`)

	for _, raw := range []string{
		"https://proxy.example/.well-known/masque/ip/*/*/",
		"https://proxy.example/masque/{target}/",
		"http://proxy.example/masque",
	} {
		_, err := connectip.NewRequest(context.Background(), raw)
		if err != nil {
			fmt.Printf("request %s ERROR %v\n", raw, err)
		} else {
			fmt.Printf("request %s OK\n", raw)
		}
	}

	req, _ := http.NewRequest(http.MethodConnect, "https://proxy.example/masque", nil)
	req.Proto = "connect-ip"
	req.Header.Set("Capsule-Protocol", "?1")
	if _, err := connectip.ParseProxyRequest(req); err != nil {
		fmt.Printf("proxy OK-case ERROR %v\n", err)
	} else {
		fmt.Println("proxy OK-case OK")
	}
	req2, _ := http.NewRequest(http.MethodGet, "https://proxy.example/masque", nil)
	if _, err := connectip.ParseProxyRequest(req2); err != nil {
		if parseErr, ok := err.(*connectip.ProxyRequestParseError); ok {
			fmt.Printf("proxy GET ERROR %d %v\n", parseErr.HTTPStatus, parseErr)
		} else {
			fmt.Printf("proxy GET ERROR %v\n", err)
		}
	}

	route := connectip.IPRoute{
		StartIP:    netip.MustParseAddr("192.0.2.1"),
		EndIP:      netip.MustParseAddr("192.0.2.6"),
		IPProtocol: 0,
	}
	fmt.Printf("route prefixes %v\n", route.Prefixes())
}
