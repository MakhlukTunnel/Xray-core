// Compare JSON builders and user registry behavior with the pinned Xray-core.
package main

import (
	"encoding/hex"
	"encoding/json"
	conf "github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
	"os"
)

type fixture struct {
	Direction string          `json:"direction"`
	Input     json.RawMessage `json:"input"`
	Wire      string          `json:"wire,omitempty"`
	Error     bool            `json:"error,omitempty"`
}

func main() {
	var output []fixture
	for _, direction := range []string{"server", "client"} {
		inputs := []string{}
		if direction == "server" {
			inputs = []string{
				`{"method":"aes-256-GCM","password":"xray-password"}`,
				`{"method":"aead_aes_128_gcm","password":"p","email":"e","level":255,"network":"tcp,UDP"}`,
				`{"method":"xchacha20-poly1305","password":"p","network":["udp","unix","invalid"," tcp"]}`,
				`{"method":"chacha20-poly1305","password":"p","iv_check":true}`,
				`{"users":[]}`, `{"users":null}`, `{"clients":[]}`, `{"users":[],"clients":null}`,
				`{"method":"invalid","password":"ignored","users":[{"method":"aes-128-gcm","password":"p","email":"a","level":3}]}`,
				`{"users":[{"method":"aes-256-gcm","password":"p","email":"a"}],"clients":[{"method":"chacha20-ietf-poly1305","password":"q","email":"b"}]}`,
				`{"users":[{"method":"invalid","password":"ignored"}],"clients":[]}`,
				`{"clients":[{"method":"aes-128-gcm","password":"p"}],"network":[]}`,
				`{"method":"aes-128-gcm","password":"p","network":null}`,
				`{"method":"aes-128-gcm","password":"p","network":""}`,
				`{"method":"aes-128-gcm","password":""}`, `{"method":"none","password":"p"}`,
				`{"users":[{"method":"aes-128-gcm","password":""}]}`,
				`{"method":"aes-128-gcm","password":"p","level":256}`,
				`{"method":null,"password":null,"clients":[]}`,
				`{"clients":[{"method":"aes-128-gcm","password":"p","level":null,"email":null}],"iv_check":{"ignored":true}}`,
			}
		} else {
			inputs = []string{
				`{"address":"127.0.0.1","port":1234,"method":"aes-256-gcm","password":"p","level":255,"email":"e"}`,
				`{"address":"::1","port":1234,"method":"aead_aes_128_gcm","password":"p"}`,
				`{"address":"[::1]","port":1234,"method":"aes-128-gcm","password":"p"}`,
				`{"address":"::ffff:127.0.0.1","port":1234,"method":"aes-128-gcm","password":"p"}`,
				`{"address":" 127.0.0.1 ","port":1234,"method":"aes-128-gcm","password":"p"}`,
				`{"address":"host","port":1234,"method":"aes-128-gcm","password":"p","uot":{"ignored":true}}`,
				`{"address":"example.com","port":1234,"method":"xchacha20-ietf-poly1305","password":"p","servers":[{},{}]}`,
				`{"servers":[{"address":"example.com","port":1234,"method":"chacha20-poly1305","password":"p","email":"b","level":5}]}`,
				`{"address":null,"servers":[{"address":"example.com","port":1234,"method":"aes-128-gcm","password":"p"}]}`,
				`{}`, `{"servers":[{},{}]}`, `{"servers":[{"port":1234,"method":"aes-128-gcm","password":"p"}]}`,
				`{"address":"host","method":"aes-128-gcm","password":"p"}`,
				`{"address":"host","port":1234,"method":"none","password":"p"}`,
				`{"address":"host","port":1234,"method":"aes-128-gcm","password":""}`,
			}
		}
		for _, input := range inputs {
			var msg proto.Message
			var err error
			if direction == "server" {
				var config conf.ShadowsocksServerConfig
				err = json.Unmarshal([]byte(input), &config)
				if err == nil {
					msg, err = config.Build()
				}
			} else {
				var config conf.ShadowsocksClientConfig
				err = json.Unmarshal([]byte(input), &config)
				if err == nil {
					msg, err = config.Build()
				}
			}
			row := fixture{Direction: direction, Input: json.RawMessage(input), Error: err != nil}
			if err == nil {
				wire, err := proto.Marshal(msg)
				if err != nil {
					panic(err)
				}
				row.Wire = hex.EncodeToString(wire)
			}
			output = append(output, row)
		}
	}
	file, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(output); err != nil {
		panic(err)
	}
}
