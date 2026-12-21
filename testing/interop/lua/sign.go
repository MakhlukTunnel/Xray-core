// Command sign signs a Lua script with the official Xray-core
// common/lua.SignPrivilegedScript and writes the result to stdout.
// Usage: sign <seed-base64url> <input.lua>
package main

import (
	"fmt"
	"os"

	xlua "github.com/xtls/xray-core/common/lua"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: sign <seed-base64url> <input.lua>")
		os.Exit(2)
	}
	code, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	signed, err := xlua.SignPrivilegedScript(code, os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if _, err := os.Stdout.Write(signed); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
