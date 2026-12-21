// Independent Go peer for increment 188 common/geodata/strmatcher.
// Build from the read-only baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-strmatcher188-go \
//	  ~/workspace/projects/xray-rs/testing/interop/strmatcher/regex.go
//
// Prints "<pattern index> <input index> <0|1>" Match results through
// strmatcher.Regex.New (required-literals + tail-guard prefilter),
// compared against the Rust RegexMatcher in matchers_regex_test.rs.
// Keep the pattern/input lists in sync with that file.
package main

import (
	"fmt"
	"os"

	"github.com/xtls/xray-core/common/geodata/strmatcher"
)

var patterns = []string{
	`(^|\.)91porn\.(best|com)$`,
	`.+\.awsdns-cn-[0-9][0-9]\.(biz|com|net|top)$`,
	`^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$`,
	`(?i)abc`,
	`ab(?i:CD)ef`,
	`(abc)?x`,
	`abc|abd`,
	`\Qa.b\E`,
	`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`,
	`(?i)k\.net$`,
	`[^.]+\.cn$`,
	`^$`,
	`(^|\.)youyuapi\..+$`,
	`abc`,
	`(?m)a$`,
	`^[^.]*$`,
}

var inputs = []string{
	"",
	"x",
	"www.91porn.com",
	"91porn.com",
	"ns1.awsdns-cn-01.top",
	"r1---sn-2x3abcde.googlevideo.com",
	"ABC",
	"abCDef",
	"abcdef",
	"a.b",
	"localhost",
	"www.example.com",
	"k.net",
	"K.NET",
	"K.net",
	"a.cn",
	"youyuapi.com",
	"xabcx",
	"a\nb",
	"0.example.com",
}

func main() {
	for i, pattern := range patterns {
		matcher, err := strmatcher.Regex.New(pattern)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pattern %q: %v\n", pattern, err)
			os.Exit(1)
		}
		for j, input := range inputs {
			matched := 0
			if matcher.Match(input) {
				matched = 1
			}
			fmt.Printf("%d %d %d\n", i, j, matched)
		}
	}
}
