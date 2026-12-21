// Standalone oracle for the ordered results returned by the primary Go matcher.
package main

import (
	"encoding/json"
	"fmt"
	sm "github.com/xtls/xray-core/common/geodata/strmatcher"
	"os"
	"strings"
)

type rule struct {
	Kind    sm.Type
	Pattern string
	Value   uint32
}
type result struct {
	Input                                     string
	LinearIndex, LinearValues                 []uint32
	LinearIndexAny, LinearValueAny, LinearAny bool
	Index, Values, AC                         []uint32
	IndexAny, ValueAny, ACAny                 bool
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	rules := []rule{
		{sm.Regex, "apis\\.us$", 1}, {sm.Substr, "apis", 2}, {sm.Domain, "googleapis.com", 3}, {sm.Domain, "com", 4},
		{sm.Full, "www.baidu.com", 5}, {sm.Substr, "apis", 2}, {sm.Domain, "googleapis.com", 3},
		{sm.Full, "fonts.googleapis.com", 8}, {sm.Full, "www.baidu.com", 5}, {sm.Domain, "example.com", 10},
		{sm.Full, ".example.com", 11}, {sm.Domain, ".example.com", 12}, {sm.Domain, "EXAMPLE.COM", 12},
		{sm.Full, "example.com", 14}, {sm.Substr, "aa", 15}, {sm.Substr, "a", 16}, {sm.Substr, "aaa", 17},
		{sm.Substr, "a_", 18}, {sm.Full, "", 0}, {sm.Regex, "^x", 19}, {sm.Domain, "x.y", 4294967295},
	}
	inputs := []string{"www.baidu.com", "fonts.googleapis.com", "example.googleapis.com", "testapis.us", "example.com", "x.example.com", "example.com.", ".example.com", "foo..example.com", "EXAMPLE.COM", "x.y", "xapis.us", "a!", "aaaaa", "a_a", "", "none", "apisapis", "abc.com"}
	for _, n := range []int{254, 255, 256, 1024} {
		key := strings.Repeat("z", n)
		rules = append(rules, rule{sm.Domain, key, uint32(n)})
		inputs = append(inputs, key, "host."+key)
	}
	for i := 0; i < 128; i++ {
		key := fmt.Sprintf("k%d.zone%d.test", i, i%9)
		rules = append(rules, rule{sm.Type(i % 2), key, uint32(i)})
		inputs = append(inputs, key, "sub."+key, key+".")
	}
	li, lv, la := sm.NewLinearIndexMatcher(), sm.NewLinearValueMatcher(), sm.NewLinearAnyMatcher()
	index := sm.NewMphIndexMatcher()
	values := sm.NewMphValueMatcher()
	ac := sm.NewACAutomatonMatcherGroup()
	for _, r := range rules {
		m, err := r.Kind.New(r.Pattern)
		must(err)
		li.Add(m)
		lv.Add(m, r.Value)
		la.Add(m)
		index.Add(m)
		values.Add(m, r.Value)
		if r.Kind != sm.Regex {
			must(sm.AddMatcherToGroup(ac, m, r.Value))
		}
	}
	must(li.Build())
	must(lv.Build())
	must(index.Build())
	must(values.Build())
	must(ac.Build())
	var rows []result
	for _, s := range inputs {
		rows = append(rows, result{
			Input: s, LinearIndex: li.Match(s), LinearValues: lv.Match(s),
			LinearIndexAny: li.MatchAny(s), LinearValueAny: lv.MatchAny(s), LinearAny: la.MatchAny(s),
			Index: index.Match(s), Values: values.Match(s), AC: ac.Match(s),
			IndexAny: index.MatchAny(s), ValueAny: values.MatchAny(s), ACAny: ac.MatchAny(s),
		})
	}
	must(json.NewEncoder(os.Stdout).Encode(struct {
		Rules []rule
		Rows  []result
	}{rules, rows}))
}
