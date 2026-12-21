// Run from /root/Xray-core: go run /root/proyek/xray-rs/proxy/shadowsocks/testdata/generate.go
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"os"
)

type vector struct {
	Method   string   `json:"method"`
	Password string   `json:"password"`
	Key      string   `json:"key"`
	Salt     string   `json:"salt"`
	Chunks   []string `json:"chunks"`
	TCP      string   `json:"tcp"`
	UDP      string   `json:"udp"`
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	var vectors []vector
	for _, item := range []struct {
		method string
		cipher shadowsocks.CipherType
	}{
		{"aes-128-gcm", shadowsocks.CipherType_AES_128_GCM},
		{"aes-256-gcm", shadowsocks.CipherType_AES_256_GCM},
		{"chacha20-ietf-poly1305", shadowsocks.CipherType_CHACHA20_POLY1305},
		{"xchacha20-ietf-poly1305", shadowsocks.CipherType_XCHACHA20_POLY1305},
	} {
		raw, err := (&shadowsocks.Account{CipherType: item.cipher, Password: "tcp-password"}).AsAccount()
		must(err)
		account := raw.(*shadowsocks.MemoryAccount)
		salt := make([]byte, account.Cipher.IVSize())
		for i := range salt {
			salt[i] = byte(i)
		}
		// Same target/payload as upstream TestTCPRequest, with a deterministic salt.
		chunks := [][]byte{{1, 127, 0, 0, 1, 4, 210}, []byte("test string"), bytes.Repeat([]byte{0, 1, 0xff, 0x7f}, 6000)}
		var tcp bytes.Buffer
		tcp.Write(salt)
		writer, err := account.Cipher.NewEncryptionWriter(account.Key, salt, &tcp)
		must(err)
		var encoded []string
		for _, chunk := range chunks {
			must(writer.WriteMultiBuffer(buf.MergeBytes(nil, chunk)))
			encoded = append(encoded, hex.EncodeToString(chunk))
		}
		packet := buf.New()
		packet.Write(salt)
		packet.Write(append(chunks[0], chunks[1]...))
		must(account.Cipher.EncodePacket(account.Key, packet))
		vectors = append(vectors, vector{item.method, "tcp-password", hex.EncodeToString(account.Key), hex.EncodeToString(salt), encoded, hex.EncodeToString(tcp.Bytes()), hex.EncodeToString(packet.Bytes())})
		packet.Release()
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	must(encoder.Encode(vectors))
}
