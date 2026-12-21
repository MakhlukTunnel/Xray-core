// Compare bulk IP matching and reverse overrides against the primary registry.
package main

import (
	"encoding/json"
	"fmt"
	gd "github.com/xtls/xray-core/common/geodata"
	"net"
	"os"
	"slices"
)

type result struct {
	Any, All, Panic    bool
	Matched, Unmatched []string
}
type group struct {
	Rules   []string
	Results [][]result
}

func sorted(ips []net.IP) []string {
	out := []string{}
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	slices.Sort(out)
	return out
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func observe(m gd.IPMatcher, ips []net.IP) (row result) {
	row.Any = m.AnyMatch(ips)
	row.All = m.Matches(ips)
	defer func() {
		if x := recover(); x != nil {
			if fmt.Sprint(x) != "runtime error: makeslice: cap out of range" {
				panic(x)
			}
			row.Panic = true
		}
	}()
	a, b := m.FilterIPs(ips)
	row.Matched = sorted(a)
	row.Unmatched = sorted(b)
	return
}
func main() {
	lists := [][]string{{}, {"10.0.0.1"}, {"2001:db8::1"}, {"10.0.0.1", "10.0.0.2", "10.0.0.1", "192.0.2.2"}, {"192.0.2.1", "192.0.2.2"}, {"2001:db8::1", "2001:db8::2", "2001:db8:1::1", "::1"}, {"10.0.0.1", "::1", "::ffff:10.0.0.1", "2001:db8::1"}, {"::", "0.0.0.0", "ffff::1", "255.255.255.255"}, {"10.0.0.1", "192.0.2.1"}}
	var groups []group
	for _, rules := range [][]string{{"10.0.0.0/8"}, {"!10.0.0.0/8"}, {"0.0.0.0/0", "::/0"}, {"192.0.2.1/32", "2001:db8::1/128"}, {"10.0.0.1/32", "!10.0.0.0/8"}, {"10.0.0.0/8", "!192.0.2.2/32", "2001:db8::/64", "!2001:db8::2"}, {"10.0.0.0/25", "10.0.0.128/25", "!2001:db8::/32"}, {"ext:fixture.dat:TEST"}, {"ext:fixture.dat:!TEST", "10.0.0.1/32", "!192.0.2.1/32", "ext:fixture.dat:TEST"}} {
		parsed, err := gd.ParseIPRules(rules)
		must(err)
		m, err := gd.IPReg.BuildIPMatcher(parsed)
		must(err)
		g := group{Rules: rules}
		for stage := 0; stage < 5; stage++ {
			switch stage {
			case 1:
				m.ToggleReverse()
			case 2:
				m.SetReverse(false)
			case 3:
				m.SetReverse(true)
			case 4:
				m.ToggleReverse()
			}
			must(gd.IPReg.Reload())
			var rows []result
			for _, list := range lists {
				var ips []net.IP
				for _, ip := range list {
					ips = append(ips, net.ParseIP(ip))
				}
				rows = append(rows, observe(m, ips))
			}
			g.Results = append(g.Results, rows)
		}
		groups = append(groups, g)
	}
	out, err := os.Create(os.Args[1])
	must(err)
	defer out.Close()
	must(json.NewEncoder(out).Encode(struct {
		Lists  [][]string
		Groups []group
	}{lists, groups}))
}
