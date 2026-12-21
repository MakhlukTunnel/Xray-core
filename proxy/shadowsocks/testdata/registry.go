// Run from /root/Xray-core with an output path as first argument.
package main

import (
	"encoding/json"
	"github.com/xtls/xray-core/common/protocol"
	ss "github.com/xtls/xray-core/proxy/shadowsocks"
	"os"
)

type action struct {
	Op         string   `json:"op"`
	Email      string   `json:"email"`
	Level      uint32   `json:"level"`
	Error      bool     `json:"error"`
	FoundLevel *uint32  `json:"found_level"`
	Users      []string `json:"users"`
}

func main() {
	registry := new(ss.Validator)
	actions := []action{
		{Op: "add", Email: "A@example.com", Level: 1}, {Op: "add", Email: "a@example.com", Level: 2}, {Op: "add", Email: "last", Level: 3},
		{Op: "get", Email: "a@EXAMPLE.com"}, {Op: "del", Email: "a@EXAMPLE.com"}, {Op: "get", Email: "a@example.com"},
		{Op: "del", Email: ""}, {Op: "del", Email: "missing"},
		{Op: "add", Email: "Σ", Level: 4}, {Op: "get", Email: "ς"},
		{Op: "add", Email: "ſ", Level: 5}, {Op: "get", Email: "S"},
		{Op: "add", Email: "ϐ", Level: 6}, {Op: "get", Email: "Β"},
		{Op: "add", Email: "K", Level: 7}, {Op: "get", Email: "k"},
		{Op: "add", Email: "İ", Level: 8}, {Op: "get", Email: "i\u0307"}, {Op: "get", Email: "İ"},
		{Op: "add", Email: "i", Level: 9}, {Op: "get", Email: "İ"}, {Op: "del", Email: "İ"},
		{Op: "get", Email: "i"}, {Op: "add", Email: "", Level: 10}, {Op: "get", Email: ""},
	}
	for i := range actions {
		a := &actions[i]
		switch a.Op {
		case "add":
			account, err := (&ss.Account{Password: "p", CipherType: ss.CipherType_AES_128_GCM}).AsAccount()
			if err != nil {
				panic(err)
			}
			a.Error = registry.Add(&protocol.MemoryUser{Email: a.Email, Level: a.Level, Account: account}) != nil
		case "del":
			a.Error = registry.Del(a.Email) != nil
		case "get":
			if user := registry.GetByEmail(a.Email); user != nil {
				level := user.Level
				a.FoundLevel = &level
			}
		}
		a.Users = []string{}
		for _, user := range registry.GetAll() {
			a.Users = append(a.Users, user.Email)
		}
	}
	file, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(actions); err != nil {
		panic(err)
	}
}
