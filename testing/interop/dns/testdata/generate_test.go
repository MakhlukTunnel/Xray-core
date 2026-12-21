// Run as an overlay test in package dns to exercise the actual private baseline
// functions. This file is never copied into the baseline checkout.
package dns

import (
	"context"
	"encoding/hex"
	"encoding/json"
	goerrors "errors"
	"math"
	gonet "net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	net "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	feature "github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

func TestXrayRustDNSFixtures(t *testing.T) {
	type parsed struct {
		Name  string   `json:"name"`
		Wire  string   `json:"wire"`
		Error bool     `json:"error"`
		ID    uint16   `json:"id"`
		IPs   []string `json:"ips"`
		TTL   int      `json:"ttl"`
		RCode uint16   `json:"rcode"`
		TC    bool     `json:"tc"`
	}
	var responses []parsed
	add := func(name string, wire []byte) {
		row := parsed{Name: name, Wire: hex.EncodeToString(wire)}
		record, err := parseResponse(wire)
		row.Error = err != nil
		if err == nil {
			row.ID = record.ReqID
			row.RCode = uint16(record.RCode)
			row.TC = record.RawHeader.Truncated
			row.TTL = int(math.Round(time.Until(record.Expire).Seconds()))
			for _, ip := range record.IP {
				row.IPs = append(row.IPs, ip.String())
			}
		}
		responses = append(responses, row)
	}
	pack := func(msg *dns.Msg) []byte {
		wire, err := msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	rr := func(text string) dns.RR {
		r, err := dns.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	empty := new(dns.Msg)
	empty.Id = 42
	add("empty", pack(empty))
	add("no-header", nil)
	a := new(dns.Msg)
	a.Id = 99
	a.Response = true
	a.Question = []dns.Question{{Name: "google.com.", Qtype: 1, Qclass: 1}}
	a.Answer = []dns.RR{rr("google.com. 7 IN CNAME alias.google.com."), rr("google.com. 300 IN A 8.8.8.8"), rr("google.com. 600 IN A 8.8.4.4")}
	a.Compress = true
	valid := pack(a)
	add("compressed-cname-minimum", valid)
	zero := a.Copy()
	zero.Answer[0].Header().Ttl = 0
	add("zero-ttl", pack(zero))
	v6 := a.Copy()
	v6.Answer = []dns.RR{rr("google.com. 50 IN AAAA 2001:4860:4860::8888"), rr("google.com. 10 IN AAAA ::ffff:192.0.2.1")}
	add("ipv6-mapped-filter", pack(v6))
	negative := a.Copy()
	negative.Rcode = dns.RcodeNameError
	add("nxdomain-with-answer", pack(negative))
	tc := a.Copy()
	tc.Truncated = true
	add("truncated", pack(tc))
	for n := 0; n < len(valid); n++ {
		add("prefix", valid[:n])
	}
	// Parser deliberately returns partial answers when the next answer is bad.
	weird := append([]byte{}, valid...)
	weird[6] = 0
	weird[7] = 4
	weird = append(weird, 0xc0, 0xff)
	add("bad-next-pointer", weird)
	root := new(dns.Msg)
	root.Answer = []dns.RR{rr(". 9 IN A 1.2.3.4")}
	raw := pack(root)
	for _, length := range []byte{0, 1, 3, 4, 5, 255} {
		changed := append([]byte{}, raw...)
		changed[22] = length
		add("inconsistent-rdlength", changed)
	}
	loop := append([]byte{}, raw...)
	loop[12] = 0xc0
	loop[13] = 12
	add("pointer-loop", loop)
	type query struct {
		Domain  string   `json:"domain"`
		V4      bool     `json:"v4"`
		V6      bool     `json:"v6"`
		Client  string   `json:"client"`
		Padding int      `json:"padding"`
		Error   bool     `json:"error"`
		Wire    []string `json:"wire"`
	}
	var queries []query
	for _, domain := range []string{"google.com.", "MiXeD.example.", ".", "bad..example.", strings.Repeat("a", 64) + ".", strings.Repeat("a", 256)} {
		for _, families := range [][2]bool{{true, false}, {false, true}, {true, true}, {false, false}} {
			for _, client := range []string{"", "7.8.9.10", "2001:db8:1234:5678::1"} {
				for _, padding := range []int{0, 7} {
					row := query{Domain: domain, V4: families[0], V6: families[1], Client: client, Padding: padding}
					var ip net.IP
					if client != "" {
						ip = net.ParseIP(client)
						if v4 := ip.To4(); v4 != nil {
							ip = v4
						}
					}
					id := uint16(0)
					requests, err := buildReqMsgs(domain, feature.IPOption{IPv4Enable: row.V4, IPv6Enable: row.V6}, func() uint16 { id++; return id }, genEDNS0Options(ip, padding))
					row.Error = err != nil
					for _, req := range requests {
						wire, err := req.msg.Pack()
						if err != nil {
							row.Error = true
							break
						}
						row.Wire = append(row.Wire, hex.EncodeToString(wire))
					}
					queries = append(queries, row)
				}
			}
		}
	}
	// Ensure dnsmessage import remains tied to the precise baseline codec.
	_ = dnsmessage.TypeA
	output, err := os.Create(os.Getenv("XRAY_DNS_FIXTURE"))
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(map[string]any{"responses": responses, "queries": queries}); err != nil {
		t.Fatal(err)
	}
}

// Exercise the actual ClassicNameServer state machine, not a copied model.
func TestXrayRustUDPFlow(t *testing.T) {
	for _, ecs := range []bool{false, true} {
		socket, err := gonet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer socket.Close()
		if err = socket.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		served := make(chan error, 1)
		go func() {
			wire := make([]byte, 4096)
			n, peer, err := socket.ReadFrom(wire)
			if err != nil {
				served <- err
				return
			}
			first := new(dns.Msg)
			if err = first.Unpack(wire[:n]); err != nil {
				served <- err
				return
			}
			wrong := new(dns.Msg)
			wrong.SetReply(first)
			wrong.Id += 100
			data, _ := wrong.Pack()
			socket.WriteTo(data, peer)
			truncated := new(dns.Msg)
			truncated.SetReply(first)
			truncated.Truncated = true
			if ecs {
				record, _ := dns.NewRR("google.com. 30 IN A 8.8.8.8")
				truncated.Answer = []dns.RR{record}
			}
			data, _ = truncated.Pack()
			socket.WriteTo(data, peer)
			if !ecs {
				n, secondPeer, err := socket.ReadFrom(wire)
				if err != nil {
					served <- err
					return
				}
				second := new(dns.Msg)
				if err = second.Unpack(wire[:n]); err != nil {
					served <- err
					return
				}
				if peer.String() != secondPeer.String() || first.Id == second.Id || second.IsEdns0() == nil || second.IsEdns0().UDPSize() != 1350 || !second.IsEdns0().Do() {
					served <- gonet.InvalidAddrError("retry did not preserve upstream EDNS/ID/ray contract")
					return
				}
				response := new(dns.Msg)
				response.SetReply(second)
				response.Truncated = true
				record, _ := dns.NewRR("google.com. 30 IN A 8.8.8.8")
				response.Answer = []dns.RR{record}
				data, _ = response.Pack()
				socket.WriteTo(data, peer)
			}
			served <- nil
		}()
		endpoint, _ := url.Parse("udp+local://" + socket.LocalAddr().String())
		var clientIP net.IP
		if ecs {
			clientIP = net.IP{7, 8, 9, 10}
		}
		server, err := NewUDPNameServer(endpoint, nil, true, true, false, 0, clientIP)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), core.XrayKey(1), &core.Instance{}), 2*time.Second)
		ips, ttl, err := server.QueryIP(ctx, "google.com", feature.IPOption{IPv4Enable: true})
		cancel()
		server.udpServer.RemoveRay()
		server.requestsCleanup.Close()
		if err != nil || len(ips) != 1 || ips[0].String() != "8.8.8.8" || ttl != 30 {
			t.Fatalf("ips=%v ttl=%d err=%v", ips, ttl, err)
		}
		if err = <-served; err != nil {
			t.Fatal(err)
		}
	}
}

// Export merge outcomes from the real baseline, including negative/expired records.
func TestXrayRustDNSMergeFixtures(t *testing.T) {
	type state struct {
		name    string
		ttl     int
		ip      string
		code    uint16
		missing bool
	}
	states := []state{
		{name: "missing", missing: true}, {name: "v4", ttl: 45, ip: "192.0.2.1"},
		{name: "v6", ttl: 600, ip: "2001:db8::1"}, {name: "empty", ttl: 80},
		{name: "nxdomain", ttl: 70, code: 3}, {name: "servfail", ttl: 20, code: 2},
		{name: "expired", ttl: -2, ip: "192.0.2.2"}, {name: "expired-negative", ttl: -4, code: 3},
	}
	type row struct {
		V4    bool     `json:"v4"`
		V6    bool     `json:"v6"`
		A     string   `json:"a"`
		AAAA  string   `json:"aaaa"`
		Extra bool     `json:"extra"`
		IPs   []string `json:"ips"`
		TTL   int32    `json:"ttl"`
		Error string   `json:"error"`
		RCode uint16   `json:"rcode"`
	}
	rows := []row{}
	record := func(s state) *IPRecord {
		if s.missing {
			return nil
		}
		r := &IPRecord{Expire: time.Now().Add(time.Duration(s.ttl) * time.Second), RCode: dnsmessage.RCode(s.code)}
		if s.ip != "" {
			r.IP = []net.IP{net.ParseIP(s.ip)}
		}
		return r
	}
	for _, v4 := range []bool{false, true} {
		for _, v6 := range []bool{false, true} {
			for _, a := range states {
				for _, aaaa := range states {
					for _, extra := range []bool{false, true} {
						var errs []error
						if extra {
							errs = append(errs, feature.RCodeError(5))
						}
						ips, ttl, err := merge(feature.IPOption{IPv4Enable: v4, IPv6Enable: v6}, record(a), record(aaaa), errs...)
						r := row{V4: v4, V6: v6, A: a.name, AAAA: aaaa.name, Extra: extra, IPs: []string{}, TTL: ttl, RCode: feature.RCodeFromError(err)}
						if err != nil {
							r.Error = err.Error()
						}
						for _, ip := range ips {
							r.IPs = append(r.IPs, ip.String())
						}
						rows = append(rows, r)
					}
				}
			}
		}
	}
	path := os.Getenv("XRAY_DNS_MERGE_FIXTURE")
	if path == "" {
		t.Fatal("XRAY_DNS_MERGE_FIXTURE missing")
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(rows); err != nil {
		t.Fatal(err)
	}
}

// Run the actual queryIP/fetch/pubsub/cache lifecycle as well as merge fixtures.
type xrayRustCachePeer struct {
	cache *CacheController
	send  func(context.Context, chan<- error, string, feature.IPOption)
}

func (s *xrayRustCachePeer) getCacheController() *CacheController { return s.cache }
func (s *xrayRustCachePeer) sendQuery(ctx context.Context, errs chan<- error, fqdn string, option feature.IPOption) {
	s.send(ctx, errs, fqdn, option)
}
func TestXrayRustCacheFlow(t *testing.T) {
	t.Run("shrink-thresholds", func(t *testing.T) {
		for _, tc := range []struct{ peak, left, want int }{
			{511, 0, 511}, {512, 0, 0}, {10241, 1, 10241}, {10242, 1, 1},
			{20000, 7000, 20000}, {20000, 6999, 6999},
		} {
			cache := NewCacheController("fixture", false, false, 0)
			expired := &record{A: &IPRecord{Expire: time.Now().Add(-time.Minute)}}
			fresh := &record{A: &IPRecord{Expire: time.Now().Add(time.Minute)}}
			for i := 0; i < tc.peak; i++ {
				key := strconv.Itoa(i)
				if i < tc.left {
					cache.ips[key] = fresh
				} else {
					cache.ips[key] = expired
				}
			}
			if err := cache.CacheCleanup(); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				cache.RLock()
				peak, left, migrating := cache.highWatermark, len(cache.ips), cache.dirtyips != nil
				cache.RUnlock()
				if peak != tc.want {
					t.Fatalf("%v peak %v", tc, peak)
				}
				if !migrating {
					if left != tc.left {
						t.Fatalf("%v left %v", tc, left)
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("migration did not finish")
				}
				time.Sleep(time.Millisecond)
			}
		}
	})
	t.Run("during-migration", func(t *testing.T) {
		cache := NewCacheController("fixture", false, false, 0)
		defer cache.cacheCleanup.Close()
		const key = "migration.test."
		prev := &record{A: &IPRecord{ReqID: 1, Expire: time.Now().Add(time.Minute)}, AAAA: &IPRecord{ReqID: 2, Expire: time.Now().Add(time.Minute)}}
		cache.dirtyips = map[string]*record{key: prev}
		if cache.findRecords(key) != prev {
			t.Fatal("fallback map not readable")
		}
		sub := cache.pub.Subscribe(key + "6")
		defer sub.Close()
		next := &IPRecord{ReqID: 3, Expire: time.Now().Add(time.Minute)}
		cache.updateRecord(&dnsRequest{domain: key, reqType: dnsmessage.TypeA, start: time.Now()}, next)
		if r := cache.findRecords(key); r.A != next || r.AAAA != nil {
			t.Fatalf("current map %+v", r)
		}
		select {
		case v := <-sub.Wait():
			if v != prev.AAAA {
				t.Fatal("counterpart not forwarded")
			}
		case <-time.After(time.Second):
			t.Fatal("counterpart timeout")
		}
		cache.writeAndShrink([]string{key})
		if cache.highWatermark != 0 {
			t.Fatal("overlapping cleanup")
		}
		cache.migrate()
		if r := cache.findRecords(key); r.A != next || r.AAAA != prev.AAAA {
			t.Fatalf("merged map %+v", r)
		}
	})
	t.Run("refresh-between-passes", func(t *testing.T) {
		cache := NewCacheController("fixture", false, false, 0)
		const key = "refresh.test."
		cache.ips[key] = &record{A: &IPRecord{Expire: time.Now().Add(-time.Minute)}}
		keys, err := cache.collectExpiredKeys()
		if err != nil || len(keys) != 1 {
			t.Fatal(keys, err)
		}
		current := &record{A: &IPRecord{Expire: time.Now().Add(time.Minute)}}
		cache.ips[key] = current
		cache.writeAndShrink(keys)
		if cache.findRecords(key) != current {
			t.Fatal("lost refresh")
		}
	})
	t.Run("leader-deadline", func(t *testing.T) {
		cache := NewCacheController("fixture", true, false, 0)
		defer cache.cacheCleanup.Close()
		started := make(chan struct{})
		release := make(chan struct{})
		peer := &xrayRustCachePeer{cache: cache}
		peer.send = func(ctx context.Context, _ chan<- error, domain string, _ feature.IPOption) {
			close(started)
			go func() {
				select {
				case <-release:
					cache.updateRecord(&dnsRequest{domain: domain, reqType: dnsmessage.TypeA, start: time.Now()}, &IPRecord{IP: []net.IP{net.ParseIP("192.0.2.8")}, Expire: time.Now().Add(time.Minute)})
				case <-ctx.Done():
				}
			}()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		lookup := func(ctx context.Context) error {
			_, _, err := queryIP(ctx, peer, "shared.test", feature.IPOption{IPv4Enable: true})
			return err
		}
		first := make(chan error, 1)
		go func() { first <- lookup(ctx) }()
		<-started
		short, stop := context.WithTimeout(ctx, time.Millisecond)
		defer stop()
		go func() { <-short.Done(); time.Sleep(50 * time.Millisecond); close(release) }()
		if err := lookup(short); err != nil || short.Err() == nil {
			t.Fatalf("waiter returned %v with context %v", err, short.Err())
		}
		if err := <-first; err != nil {
			t.Fatal(err)
		}
	})
	t.Run("expired-deadline", func(t *testing.T) {
		cache := NewCacheController("fixture", false, false, 0)
		defer cache.cacheCleanup.Close()
		peer := &xrayRustCachePeer{cache: cache}
		peer.send = func(context.Context, chan<- error, string, feature.IPOption) {}
		for _, dual := range []bool{false, true} {
			ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
			_, ttl, err := queryIP(ctx, peer, "expired.test", feature.IPOption{IPv4Enable: true, IPv6Enable: dual})
			cancel()
			if ttl != 0 || !goerrors.Is(err, errRecordNotFound) {
				t.Fatalf("dual=%v ttl=%v err=%v", dual, ttl, err)
			}
		}
	})
	t.Run("positive-negative-hit", func(t *testing.T) {
		for _, code := range []dnsmessage.RCode{0, 3} {
			cache := NewCacheController("fixture", false, false, 0)
			defer cache.cacheCleanup.Close()
			calls := 0
			peer := &xrayRustCachePeer{cache: cache}
			peer.send = func(_ context.Context, _ chan<- error, domain string, option feature.IPOption) {
				calls++
				go func() {
					for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
						if kind == dnsmessage.TypeA && !option.IPv4Enable || kind == dnsmessage.TypeAAAA && !option.IPv6Enable {
							continue
						}
						ip := net.ParseIP("192.0.2.8")
						if kind == dnsmessage.TypeAAAA {
							ip = net.ParseIP("2001:db8::8")
						}
						rec := &IPRecord{IP: []net.IP{ip}, Expire: time.Now().Add(60 * time.Second), RCode: code}
						cache.updateRecord(&dnsRequest{domain: domain, reqType: kind, start: time.Now()}, rec)
					}
				}()
			}
			for i := 0; i < 3; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				ips, ttl, err := queryIP(ctx, peer, "Case.test", feature.IPOption{IPv4Enable: true, IPv6Enable: true})
				cancel()
				if ttl != 60 || (code == 0 && (err != nil || len(ips) != 2)) || (code != 0 && feature.RCodeFromError(err) != uint16(code)) {
					t.Fatalf("ips=%v ttl=%d err=%v", ips, ttl, err)
				}
			}
			if calls != 1 {
				t.Fatalf("calls=%d", calls)
			}
		}
	})
	t.Run("fresh-counterpart-published", func(t *testing.T) {
		cache := NewCacheController("fixture", false, false, 0)
		defer cache.cacheCleanup.Close()
		cache.updateRecord(&dnsRequest{domain: "partial.test.", reqType: dnsmessage.TypeA, start: time.Now()}, &IPRecord{IP: []net.IP{net.ParseIP("192.0.2.8")}, Expire: time.Now().Add(time.Minute)})
		peer := &xrayRustCachePeer{cache: cache}
		peer.send = func(_ context.Context, _ chan<- error, domain string, _ feature.IPOption) {
			go cache.updateRecord(&dnsRequest{domain: domain, reqType: dnsmessage.TypeAAAA, start: time.Now()}, &IPRecord{IP: []net.IP{net.ParseIP("2001:db8::8")}, Expire: time.Now().Add(time.Minute)})
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		ips, ttl, err := queryIP(ctx, peer, "partial.test", feature.IPOption{IPv4Enable: true, IPv6Enable: true})
		if err != nil || len(ips) != 2 || ttl != 60 {
			t.Fatalf("ips=%v ttl=%d err=%v", ips, ttl, err)
		}
	})
	t.Run("stale-and-cleanup", func(t *testing.T) {
		for _, expired := range []uint32{0, 5} {
			cache := NewCacheController("fixture", false, true, expired)
			defer cache.cacheCleanup.Close()
			cache.updateRecord(&dnsRequest{domain: "stale.test.", reqType: dnsmessage.TypeA, start: time.Now()}, &IPRecord{IP: []net.IP{net.ParseIP("192.0.2.8")}, Expire: time.Now().Add(-2 * time.Second)})
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			started := make(chan struct{}, 1)
			release := make(chan struct{})
			peer := &xrayRustCachePeer{cache: cache}
			peer.send = func(_ context.Context, _ chan<- error, domain string, _ feature.IPOption) {
				started <- struct{}{}
				go func() {
					<-release
					cache.updateRecord(&dnsRequest{domain: domain, reqType: dnsmessage.TypeA, start: time.Now()}, &IPRecord{IP: []net.IP{net.ParseIP("192.0.2.9")}, Expire: time.Now().Add(time.Minute)})
				}()
			}
			ips, ttl, err := queryIP(ctx, peer, "stale.test", feature.IPOption{IPv4Enable: true})
			if err != nil || len(ips) != 1 || ttl != 1 {
				t.Fatalf("ips=%v ttl=%d err=%v", ips, ttl, err)
			}
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("no background pull")
			}
			close(release)
			// Cleanup must preserve an unexpired family when the other expires.
			cache.updateRecord(&dnsRequest{domain: "cleanup.test.", reqType: dnsmessage.TypeA, start: time.Now()}, &IPRecord{Expire: time.Now().Add(-10 * time.Second)})
			cache.updateRecord(&dnsRequest{domain: "cleanup.test.", reqType: dnsmessage.TypeAAAA, start: time.Now()}, &IPRecord{Expire: time.Now().Add(time.Minute)})
			if err := cache.CacheCleanup(); err != nil {
				t.Fatal(err)
			}
			rec := cache.findRecords("cleanup.test.")
			if rec == nil || rec.A != nil || rec.AAAA == nil {
				t.Fatal("cleanup lost fresh family")
			}
		}
	})
}

type xrayRustResolutionPeer struct {
	name   string
	ips    []net.IP
	called bool
	err    error
}

func (s *xrayRustResolutionPeer) Name() string         { return s.name }
func (s *xrayRustResolutionPeer) IsDisableCache() bool { return true }
func (s *xrayRustResolutionPeer) QueryIP(_ context.Context, _ string, option feature.IPOption) ([]net.IP, uint32, error) {
	s.called = true
	var ips []net.IP
	for _, ip := range s.ips {
		if ip.To4() != nil && option.IPv4Enable || ip.To4() == nil && option.IPv6Enable {
			ips = append(ips, ip)
		}
	}
	return ips, 37, s.err
}
func TestXrayRustResolutionFixtures(t *testing.T) {
	for _, strategies := range [][2]QueryStrategy{{QueryStrategy_USE_IP4, QueryStrategy_USE_IP6}, {QueryStrategy_USE_IP6, QueryStrategy_USE_IP4}} {
		_, err := New(context.Background(), &Config{QueryStrategy: strategies[0], NameServer: []*NameServer{{QueryStrategy: strategies[1], Address: &net.Endpoint{Address: &net.IPOrDomain{Address: &net.IPOrDomain_Ip{Ip: []byte{127, 0, 0, 1}}}, Port: 53, Network: net.Network_UDP}}}})
		if err == nil || !strings.Contains(err.Error(), "no QueryStrategy available") {
			t.Fatalf("contradictory query strategies: %v", err)
		}
	}
	type ttlRow struct {
		OffsetMs int64 `json:"offset_ms"`
		TTL      int32 `json:"ttl"`
	}
	ttlRows := []ttlRow{}
	for _, ms := range []int64{-4294967295000, -2147483649000, -2147483648000, -2147483647000, -3100, -3000, -2900, -1000, -999, -1, 0, 1, 999, 1000, 1001, 2999, 3000, 2147483646000, 2147483647000, 2147483648000, 4294967295000} {
		record := &IPRecord{IP: []net.IP{net.ParseIP("192.0.2.8")}, Expire: time.Now().Add(time.Duration(ms) * time.Millisecond)}
		_, ttl, _ := record.getIPs()
		ttlRows = append(ttlRows, ttlRow{OffsetMs: ms, TTL: ttl})
	}

	states := []string{"missing", "empty", "rcode2", "rcode3", "wrap3", "wrap3b", "wrapempty", "multi3"}
	values := map[string]error{
		"missing": errRecordNotFound, "empty": feature.ErrEmptyResponse, "rcode2": feature.RCodeError(2), "rcode3": feature.RCodeError(3),
		"wrap3": xerrors.New("wrapper").Base(feature.RCodeError(3)), "wrap3b": xerrors.New("wrapper").Base(feature.RCodeError(3)),
		"wrapempty": xerrors.New("wrapper").Base(feature.ErrEmptyResponse), "multi3": xerrors.Combine(feature.RCodeError(3), feature.RCodeError(3)),
	}
	type errorRow struct {
		Inputs  []string `json:"inputs"`
		Error   string   `json:"error"`
		RCode   uint16   `json:"rcode"`
		Empty   bool     `json:"empty"`
		Missing bool     `json:"missing"`
	}
	errorRows := []errorRow{}
	var appendErrors func([]string, int)
	appendErrors = func(names []string, remaining int) {
		var inputs []error
		for _, name := range names {
			inputs = append(inputs, values[name])
		}
		err := mergeQueryErrors("domain.test", inputs)
		row := errorRow{Inputs: append([]string{}, names...), Error: err.Error(), RCode: feature.RCodeFromError(err), Empty: goerrors.Is(err, feature.ErrEmptyResponse), Missing: goerrors.Is(err, errRecordNotFound)}
		errorRows = append(errorRows, row)
		if remaining > 0 {
			for _, name := range states {
				appendErrors(append(append([]string{}, names...), name), remaining-1)
			}
		}
	}
	appendErrors(nil, 3)
	type selectionRow struct {
		Skip           []bool `json:"skip"`
		Final          []bool `json:"final"`
		Disable        bool   `json:"disable"`
		DisableIfMatch bool   `json:"disable_if_match"`
		Domain         string `json:"domain"`
		Order          []int  `json:"order"`
	}
	selectionRows := []selectionRow{}
	rules := []*geodata.DomainRule{}
	for i := 0; i < 2; i++ {
		rules = append(rules, &geodata.DomainRule{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Full, Value: "match.test"}}})
	}
	matcher, err := geodata.DomainReg.BuildDomainMatcher(rules)
	if err != nil {
		t.Fatal(err)
	}
	for mask := 0; mask < 64; mask++ {
		for _, disable := range []bool{false, true} {
			for _, ifMatch := range []bool{false, true} {
				for _, domain := range []string{"MATCH.TEST", "none.test", "match.test."} {
					s := &DNS{ctx: context.Background(), disableFallback: disable, disableFallbackIfMatch: ifMatch, domainMatcher: matcher, matcherInfos: []*DomainMatcherInfo{{clientIdx: 1}, {clientIdx: 2}}}
					row := selectionRow{Skip: []bool{}, Final: []bool{}, Disable: disable, DisableIfMatch: ifMatch, Domain: domain, Order: []int{}}
					for i := 0; i < 3; i++ {
						skip := mask&(1<<i) != 0
						final := mask&(1<<(i+3)) != 0
						row.Skip = append(row.Skip, skip)
						row.Final = append(row.Final, final)
						s.clients = append(s.clients, &Client{server: &xrayRustResolutionPeer{name: string(rune('0' + i))}, skipFallback: skip, finalQuery: final})
					}
					for _, client := range s.sortClients(strings.TrimSuffix(domain, ".")) {
						row.Order = append(row.Order, int(client.Name()[0]-'0'))
					}
					selectionRows = append(selectionRows, row)
				}
			}
		}
	}
	type filterRow struct {
		Root       int      `json:"root"`
		Server     int      `json:"server"`
		V4         bool     `json:"v4"`
		V6         bool     `json:"v6"`
		Expected   int      `json:"expected"`
		Unexpected int      `json:"unexpected"`
		Prior      bool     `json:"prior"`
		Unprior    bool     `json:"unprior"`
		IPs        []string `json:"ips"`
		Error      string   `json:"error"`
		TTL        uint32   `json:"ttl"`
		Called     bool     `json:"called"`
	}
	filterRows := []filterRow{}
	allIPs := []net.IP{net.ParseIP("192.0.2.8"), net.ParseIP("198.51.100.9"), net.ParseIP("2001:db8::8")}
	buildMatcher := func(choice int) geodata.IPMatcher {
		var ips []net.IP
		switch choice {
		case 0:
			return nil
		case 1:
			ips = allIPs[:1]
		case 2:
			ips = allIPs[1:2]
		case 3:
			ips = []net.IP{net.ParseIP("203.0.113.20")}
		case 4:
			ips = allIPs
		}
		var rules []*geodata.IPRule
		for _, ip := range ips {
			prefix := uint32(128)
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
				prefix = 32
			}
			rules = append(rules, &geodata.IPRule{Value: &geodata.IPRule_Custom{Custom: &geodata.CIDRRule{Cidr: &geodata.CIDR{Ip: ip, Prefix: prefix}}}})
		}
		matcher, err := geodata.IPReg.BuildIPMatcher(rules)
		if err != nil {
			t.Fatal(err)
		}
		return matcher
	}
	matchers := []geodata.IPMatcher{nil}
	for i := 1; i <= 4; i++ {
		matchers = append(matchers, buildMatcher(i))
	}
	for root := 0; root < 3; root++ {
		for server := 0; server < 3; server++ {
			rootOption := ResolveIpOptionOverride(QueryStrategy(root), feature.IPOption{IPv4Enable: true, IPv6Enable: true})
			serverOption := ResolveIpOptionOverride(QueryStrategy(server), rootOption)
			if !serverOption.IPv4Enable && !serverOption.IPv6Enable {
				continue
			} // New rejects this combination.
			for flags := 0; flags < 4; flags++ {
				for expected := 0; expected < 5; expected++ {
					for unexpected := 0; unexpected < 5; unexpected++ {
						for _, prior := range []bool{false, true} {
							for _, unprior := range []bool{false, true} {
								v4, v6 := flags&1 != 0, flags&2 != 0
								peer := &xrayRustResolutionPeer{ips: allIPs}
								client := &Client{server: peer, ipOption: &serverOption, timeoutMs: time.Second, expectedIPs: matchers[expected], unexpectedIPs: matchers[unexpected], actPrior: prior, actUnprior: unprior}
								ips, ttl, err := client.QueryIP(context.Background(), "filter.test", feature.IPOption{IPv4Enable: v4 && rootOption.IPv4Enable, IPv6Enable: v6 && rootOption.IPv6Enable})
								row := filterRow{Root: root, Server: server, V4: v4, V6: v6, Expected: expected, Unexpected: unexpected, Prior: prior, Unprior: unprior, IPs: []string{}, TTL: ttl, Called: peer.called}
								for _, ip := range ips {
									row.IPs = append(row.IPs, ip.String())
								}
								if err != nil {
									row.Error = err.Error()
								}
								filterRows = append(filterRows, row)
							}
						}
					}
				}
			}
		}
	}
	path := os.Getenv("XRAY_DNS_RESOLUTION_FIXTURE")
	if path == "" {
		t.Fatal("XRAY_DNS_RESOLUTION_FIXTURE missing")
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(map[string]any{"errors": errorRows, "selection": selectionRows, "filters": filterRows, "record_ttls": ttlRows}); err != nil {
		t.Fatal(err)
	}
}
