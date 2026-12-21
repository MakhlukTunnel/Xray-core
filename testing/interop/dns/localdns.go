// Run in the official Xray module. No host resolver configuration is changed.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"

	"github.com/miekg/dns"
	app "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/log"
	feature "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/dns/localdns"
	"github.com/xtls/xray-core/transport/internet"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

type quiet struct{}

func (quiet) Handle(log.Message) {}

func main() {
	log.RegisterHandler(quiet{})
	enc := json.NewEncoder(os.Stdout)
	if len(os.Args) == 1 {
		client := localdns.New()
		server := app.NewLocalNameServer()
		if server.Name() != "localhost" || !server.IsDisableCache() {
			panic("server metadata")
		}
		for mode := 0; mode < 2; mode++ {
			if mode == 1 {
				check(internet.RegisterDialerController(func(string, string, syscall.RawConn) error { return errors.New("unexpected network lookup") }))
			}
			for _, host := range []string{"localhost", "127.0.0.1", "::1", "::ffff:127.0.0.1", "2001:db8::53"} {
				for mask := 0; mask < 8; mask++ {
					opt := feature.IPOption{IPv4Enable: mask&1 != 0, IPv6Enable: mask&2 != 0, FakeEnable: mask&4 != 0}
					ips, ttl, err := client.LookupIP(host, opt)
					values := []string{}
					for _, ip := range ips {
						values = append(values, ip.String())
					}
					wrapped, wt, we := server.QueryIP(context.Background(), host, opt)
					if fmt.Sprint(wrapped) != fmt.Sprint(ips) || wt != ttl || we != err {
						panic("wrapper mismatch")
					}
					if err != nil && err != feature.ErrEmptyResponse {
						panic(err)
					}
					check(enc.Encode([]any{mode, host, mask, values, ttl, fmt.Sprint(err)}))
				}
			}
		}
		return
	}
	tcp, err := net.Listen("tcp", net.JoinHostPort(os.Args[1], "0"))
	check(err)
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	check(err)
	var requests [4]atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		q := m.Question[0]
		if q.Name != "controlled.test." {
			panic(q.Name)
		}
		msg := new(dns.Msg)
		msg.SetReply(m)
		i := 0
		value := "A 192.0.2.44"
		if q.Qtype == dns.TypeAAAA {
			i = 1
			value = "AAAA 2001:db8::44"
		} else if q.Qtype != dns.TypeA {
			panic(q.Qtype)
		}
		if w.RemoteAddr().Network() == "udp" {
			msg.Truncated = true
		} else {
			i += 2
			record, err := dns.NewRR(q.Name + " 17 IN " + value)
			check(err)
			msg.Answer = []dns.RR{record}
		}
		requests[i].Add(1)
		check(w.WriteMsg(msg))
	})
	a := &dns.Server{Listener: tcp, Handler: handler}
	b := &dns.Server{PacketConn: udp, Handler: handler}
	go func() { check(a.ActivateAndServe()) }()
	go func() { check(b.ActivateAndServe()) }()
	fmt.Println(tcp.Addr())
	_, err = io.Copy(io.Discard, os.Stdin)
	check(err)
	check(a.Shutdown())
	check(b.Shutdown())
	for i := range requests {
		if n := requests[i].Load(); n != 2 {
			panic(fmt.Sprintf("request %d count %d", i, n))
		}
	}
}
