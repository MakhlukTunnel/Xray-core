// Independently exercise exported primitives from the unmodified primary Go baseline.
package main

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vmess/aead"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
	"hash/crc32"
	"os"
)

func main() {
	id, err := uuid.ParseString("00010203-0405-0607-0809-0a0b0c0d0e0f")
	if err != nil {
		panic(err)
	}
	key := protocol.NewID(id).CmdKey()
	if len(os.Args) > 1 {
		wire, err := hex.DecodeString(os.Args[1])
		if err != nil || len(wire) < 16 {
			panic("bad input")
		}
		var auth [16]byte
		copy(auth[:], wire[:16])
		plain, _, _, err := aead.OpenVMessAEADHeader(*(*[16]byte)(key), auth, bytes.NewReader(wire[16:]))
		if err != nil {
			panic(err)
		}
		fmt.Println(hex.EncodeToString(plain))
		return
	}
	path := []string{"VMess Header AEAD Key", string([]byte{0, 1, 2, 255}), string(bytes.Repeat([]byte{0x82}, 8))}
	longPath := []string{string(bytes.Repeat([]byte{0xab}, 100)), "nested"}
	auth := aead.CreateAuthID(key, 1700000000)
	block, _ := aes.NewCipher(aead.KDF16(key, "AES Auth ID Encryption"))
	plain := make([]byte, 16)
	block.Decrypt(plain, auth[:])
	if crc32.ChecksumIEEE(plain[:12]) != binary.BigEndian.Uint32(plain[12:]) {
		panic("CRC")
	}
	payload := []byte("independent primary Xray VMess header fixture\x00\xff")
	header := aead.SealVMessAEADHeader(*(*[16]byte)(key), payload)
	shake := encoding.NewShakeSizeParser([]byte("0123456789abcdef"))
	var masks []int
	for i := 0; i < 12; i++ {
		masks = append(masks, int(shake.NextPaddingLen()))
		var wire [2]byte
		shake.Encode(1234, wire[:])
		masks = append(masks, int(binary.BigEndian.Uint16(wire[:])))
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{"commandKey": hex.EncodeToString(key), "kdfEmpty": hex.EncodeToString(aead.KDF(key)), "kdfPaths": hex.EncodeToString(aead.KDF(key, path...)), "kdfLongPath": hex.EncodeToString(aead.KDF(key, longPath...)), "authID": hex.EncodeToString(auth[:]), "authRandom": hex.EncodeToString(plain[8:12]), "payload": hex.EncodeToString(payload), "sealedHeader": hex.EncodeToString(header), "shake": masks})
}
