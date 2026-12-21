// Independent Go peer for increment 191 common/utils unixsocket and
// weak_cache. Build from the read-only baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-utils191-go \
//	  ~/workspace/projects/xray-rs/testing/interop/utils/unixsocket.go
//
// For each input it prints one tab-separated line:
// ResolveSocketPath, then the SplitHTTPUnixURL pair, with NUL bytes
// escaped as \x00 so padded @@ names survive the pipe. The Rust
// unixsocket_interop_go test computes the same matrix and compares
// every line. It then exercises WeakCacheMap (store/load, replacement,
// range) and prints a final summary line the Rust test does not read;
// the process exits non-zero if any weak-cache check fails. Keep the
// input list in sync.
package main

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/xtls/xray-core/common/utils"
)

func escape(value string) string {
	return strings.ReplaceAll(value, "\x00", `\x00`)
}

func main() {
	inputs := []string{
		"",
		"http://example.com/api",
		"https://example.com/api",
		"relative.sock",
		"relative.sock:/api",
		"/run/xray.sock",
		"/run/xray.sock:/api/v1",
		"@abstract",
		"@abstract:/hook",
		"@@padded",
		"@@padded:/hook",
		"/a:/b:/c",
		"/",
		"@",
		"@@",
		`\run\xray.sock:/api`,
	}
	for _, input := range inputs {
		httpURL, socketPath := utils.SplitHTTPUnixURL(input)
		fmt.Printf("%s\t%s\t%s\n",
			escape(utils.ResolveSocketPath(input)),
			escape(httpURL),
			escape(socketPath))
	}

	// WeakCacheMap: store/load identity, replacement surviving the old
	// value's collection, and Range visiting live entries.
	cache := utils.NewWeakCacheMap[string, int]()
	if _, ok := cache.Load("missing"); ok {
		fmt.Fprintln(os.Stderr, "load of missing key succeeded")
		os.Exit(1)
	}
	answer := 42
	cache.Store("answer", &answer)
	if loaded, ok := cache.Load("answer"); !ok || loaded != &answer {
		fmt.Fprintln(os.Stderr, "load did not return the stored pointer")
		os.Exit(1)
	}
	first, second := 1, 2
	cache.Store("key", &first)
	cache.Store("key", &second)
	runtime.GC()
	if loaded, ok := cache.Load("key"); !ok || *loaded != 2 {
		fmt.Fprintln(os.Stderr, "replacement entry lost")
		os.Exit(1)
	}
	var seen []string
	cache.Range(func(key string, value *int) bool {
		seen = append(seen, fmt.Sprintf("%s=%d", key, *value))
		return true
	})
	sort.Strings(seen)
	fmt.Printf("weakcache %s\n", strings.Join(seen, ","))
	// Keep the values reachable until after Range.
	runtime.KeepAlive(answer)
	runtime.KeepAlive(first)
	runtime.KeepAlive(second)
}
