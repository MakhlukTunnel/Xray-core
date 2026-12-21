// Independent Go peer for mkcp header finalmask vectors.
// Build from the read-only baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-finalmask-go \
//	  ~/workspace/projects/xray-rs/testing/interop/finalmask/mkcp_header.go
package main

import (
	"encoding/hex"
	"fmt"

	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet/finalmask/mkcp/header"
)

func main() {
	payload := []byte("mkcp-payload")
	for _, c := range []*header.Config{
		{ID: 0, Domain: "www.baidu.com"},
		{ID: 0, Domain: `a\.b.example.com`},
		{ID: 1}, {ID: 2}, {ID: 3}, {ID: 4}, {ID: 5},
	} {
		conn, err := header.NewConnClient(c, nil)
		if err != nil {
			fmt.Printf("id=%d domain=%q err=%v\n", c.ID, c.Domain, err)
			continue
		}
		size := conn.(interface{ Size() int }).Size()
		for i := 0; i < 3; i++ {
			buf := make([]byte, size+len(payload))
			copy(buf[size:], payload)
			n, _ := conn.WriteTo(buf, nil)
			out := buf[:n]
			if c.ID == 0 {
				out[0], out[1] = 0, 0 // random transaction ID
			}
			fmt.Printf("id=%d domain=%q size=%d packet=%s\n",
				c.ID, c.Domain, size, hex.EncodeToString(out))
		}
	}
	for _, c := range []*header.Config{
		{ID: 6}, {ID: -1},
		{ID: 0, Domain: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com"},
	} {
		_, err := header.NewConnClient(c, nil)
		fmt.Printf("id=%d domain=%q err=%v\n", c.ID, c.Domain, err)
	}
	for _, l := range []conf.MkcpLegacy{
		{}, {Value: "secret"}, {Header: "dns"}, {Header: "DNS", Value: "example.com"},
		{Header: "dtls"}, {Header: "srtp"}, {Header: "utp"},
		{Header: "wechat"}, {Header: "wireguard"}, {Header: "bogus"},
	} {
		msg, err := l.Build()
		fmt.Printf("legacy header=%q value=%q msg=%T %v err=%v\n",
			l.Header, l.Value, msg, msg, err)
	}
}
