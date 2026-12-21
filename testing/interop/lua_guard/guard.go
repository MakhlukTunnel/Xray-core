// Command guard parses a geodata-guarded Lua script with gopher-lua
// exactly like the baseline watchdog test
// (common/lua/geodata_security_watchdog_test.go) and prints the
// syntax error position as "<line> <column>".
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/yuin/gopher-lua/parse"
)

func main() {
	_, err := parse.Parse(strings.NewReader("\x12\x01\x00function HandleRoute() end"), "geodata")
	var syntaxErr *parse.Error
	if !errors.As(err, &syntaxErr) {
		fmt.Fprintf(os.Stderr, "want Lua rejection at the first byte, got %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("%d %d\n", syntaxErr.Pos.Line, syntaxErr.Pos.Column)
}
