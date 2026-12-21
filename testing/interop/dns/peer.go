// Independent DNS wire peer. The answers mirror app/dns/dns_test.go's
// staticHandler in /root/Xray-core; no xray-rs codec is used here.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"time"

	"github.com/miekg/dns"
)

func answer(req *dns.Msg) *dns.Msg {
	response := new(dns.Msg)
	response.SetReply(req)
	ecs := false
	if opt := req.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			if option.Option() == dns.EDNS0SUBNET {
				ecs = true
			}
		}
	}
	for _, question := range req.Question {
		var value string
		switch question.Qtype {
		case dns.TypeA:
			value = "8.8.8.8"
			if ecs {
				value = "8.8.4.4"
			}
			record, err := dns.NewRR(question.Name + " 37 IN A " + value)
			if err != nil {
				panic(err)
			}
			response.Answer = append(response.Answer, record)
		case dns.TypeAAAA:
			record, err := dns.NewRR(question.Name + " 37 IN AAAA 2001:4860:4860::8888")
			if err != nil {
				panic(err)
			}
			response.Answer = append(response.Answer, record)
		}
	}
	return response
}

// Issue a short-lived leaf for the peer. Only the public CA leaves this process.
func identity() (tls.Certificate, string) {
	key := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		return k
	}
	now := time.Now()
	caKey, serverKey := key(), key()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "DNS test root"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: serverKey},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}))
}

func main() {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		_ = w.WriteMsg(answer(req))
	})
	tcpServer := &dns.Server{Listener: tcp, Handler: handler}
	udpServer := &dns.Server{PacketConn: udp, Handler: handler}
	go func() { _ = tcpServer.ActivateAndServe() }()
	go func() { _ = udpServer.ActivateAndServe() }()
	// Each HTTP/2 session carries A, AAAA, then one dual-family lookup.
	// Check the last two messages in either stream order.
	type session struct {
		count, padding int
		family         uint16
	}
	sessions := make(map[string]session)
	var mu sync.Mutex
	check := func(key string, req *dns.Msg) bool {
		if req.Id != 0 || len(req.Question) != 1 || req.IsEdns0() == nil {
			return false
		}
		size := 0
		for _, opt := range req.IsEdns0().Option {
			if pad, ok := opt.(*dns.EDNS0_PADDING); ok {
				if size != 0 {
					return false
				}
				size = len(pad.Padding)
			}
		}
		if size < 100 || size >= 300 {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		state := sessions[key]
		family := req.Question[0].Qtype
		switch state.count {
		case 0:
			if family != dns.TypeA {
				return false
			}
		case 1:
			if family != dns.TypeAAAA {
				return false
			}
		case 2:
			state.padding, state.family = size, family
		case 3:
			if state.padding != size || state.family == family {
				return false
			}
		default:
			return false
		}
		state.count++
		sessions[key] = state
		return true
	}
	serveDNS := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "expected HTTP/2 DNS POST", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 65536))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		request := new(dns.Msg)
		if err = request.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !check(r.Host+"/"+r.RemoteAddr, request) {
			http.Error(w, "invalid DNS session or EDNS padding", http.StatusBadRequest)
			return
		}
		wire, err := answer(request).Pack()
		if err != nil {
			panic(err)
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	})
	clear := httptest.NewUnstartedServer(serveDNS)
	clear.Config.Protocols = new(http.Protocols)
	clear.Config.Protocols.SetUnencryptedHTTP2(true)
	clear.Start()
	defer clear.Close()
	doh := httptest.NewUnstartedServer(serveDNS)
	doh.EnableHTTP2 = true
	cert, root := identity()
	doh.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	doh.StartTLS()
	if err = json.NewEncoder(os.Stdout).Encode(map[string]string{
		"tcp": "tcp://" + tcp.Addr().String(),
		"udp": "udp://" + udp.LocalAddr().String(),
		"h2c": "h2c://" + clear.Listener.Addr().String() + "/dns-query",
		"ca":  root,
		"doh": doh.URL + "/dns-query",
	}); err != nil {
		panic(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	_ = tcpServer.Shutdown()
	_ = udpServer.Shutdown()
	doh.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(sessions) != 8 {
		panic("expected eight HTTP/2 sessions")
	}
	for _, state := range sessions {
		if state.count != 4 {
			panic("incomplete HTTP/2 session")
		}
	}
}
