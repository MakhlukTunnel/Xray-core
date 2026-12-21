// Run from the primary module so JSON parsing and wire encoding use its code.
package main

import (
	"encoding/json"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
	"os"
)

type row struct {
	Input json.RawMessage `json:"input"`
	Wire  []int           `json:"wire"`
}

func main() {
	// One host key per case avoids nondeterministic map iteration in Go.
	inputs := []string{
		`{}`,
		`{"servers":["localhost","127.0.0.1","[::1]","udp+local://127.0.0.1:5353","https://resolver.example/query","fakedns"]}`,
		`{"tag":"dns","clientIp":"10.0.0.1","queryStrategy":"UseIPv4","disableCache":true,"serveStale":true,"serveExpiredTTL":86400,"disableFallback":true,"disableFallbackIfMatch":true,"enableParallelQuery":true,"servers":[{"id":"first","address":"8.8.8.8","port":5353,"domains":["domain:example.com"],"skipFallback":true,"serveStale":false,"disableCache":false,"serveExpiredTTL":0,"timeoutMs":500,"finalQuery":true,"tag":"dns2","clientIp":"::1","queryStrategy":"use-sys"}]}`,
		`{"queryStrategy":"UseSystem","servers":[{"address":"::ffff:192.0.2.1","expectIPs":"192.0.2.0/24,*","unexpectedIPs":["*","::1"]},{"address":"::1","expectedIPs":[],"expectIPs":["*","192.0.2.0/24"],"unexpectedIPs":["::1","*"]},{"address":"::1","expectedIPs":["*","192.0.2.0/24"],"unexpectedIPs":"*,::1"}]}`,
		`{"servers":[{"address":"localhost","domains":["full:a.test","domain:b.test"],"tag":"Tag"},{"address":"192.0.2.1","domains":["domain:B.test","full:a.test"],"tag":" TAG ","disableCache":true}]}`,
		`{"queryStrategy":"use_ip_v6","clientIp":"[::1]","hosts":{"full:one.test":["::1","192.0.2.3","::ffff:10.1.2.3"]}}`,
		`{"hosts":{"domain:alias.test":["::1","target.test","192.0.2.3"]}}`,
		`{"hosts":{"keyword:missing":"#3"}}`,
		`{"hosts":{"no.test":"#bad"}}`,
		`{"hosts":{"empty.test":[]}}`,
		`{"script":"return 1","servers":[{"id":"a","address":"localhost"}]}`,
		`{"servers":[{"address":"::1","expectedIPs":["0.0.0.0/0"],"expectIPs":["invalid"],"queryStrategy":"use-ip-v6","serveStale":true,"serveExpiredTTL":172800}]}`,
		`{"clientIp":"domain.invalid"}`, `{"servers":[{}]}`, `{"servers":[{"address":"::1","port":65536}]}`,
		`{"servers":[{"address":"::1","clientIp":"invalid"}]}`, `{"servers":[{"address":"::1","serveExpiredTTL":4294967296}]}`,
		`{"script":"x","disableFallback":true}`, `{"script":"x","disableFallbackIfMatch":true}`, `{"script":"x","enableParallelQuery":true}`,
		`{"script":"x","servers":[{"address":"localhost","domains":"test"}]}`,
		`{"script":"x","servers":[{"address":"localhost","finalQuery":true}]}`,
		`{"script":"x","servers":[{"address":"localhost","skipFallback":true}]}`,
	}
	var out []row
	for _, raw := range inputs {
		r := row{Input: json.RawMessage(raw)}
		var cfg conf.DNSConfig
		if json.Unmarshal(r.Input, &cfg) == nil {
			if msg, err := cfg.Build(); err == nil {
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
				if err != nil {
					panic(err)
				}
				r.Wire = make([]int, len(wire))
				for i, b := range wire {
					r.Wire[i] = int(b)
				}
			}
		}
		out = append(out, r)
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		panic(err)
	}
}
