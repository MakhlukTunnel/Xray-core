// Independent Go peer for increment 169: serves one CONNECT-IP
// session using the official Xray-core connectip proxy over
// quic-go HTTP/3, so the Rust h3/h3-quinn client path can be checked
// against the baseline. Build from the baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-masque-h3-go \
//	  ~/workspace/projects/xray-rs/testing/interop/masque/h3/main.go
//
// Prints "<udp-addr> <base64-cert-der>" on stdout, assigns
// 192.0.2.2/32 to the first address request, echoes one IP packet
// datagram, then exits.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
)

func main() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{http3.NextProtoH3},
	}

	done := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		proxyReq, err := connectip.ParseProxyRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			done <- err
			return
		}
		var proxy connectip.Proxy
		conn, err := proxy.Proxy(w, proxyReq)
		if err != nil {
			done <- err
			return
		}
		// Advertise first: this flushes the response headers, like
		// the real MASQUE server assigning/advertising on accept.
		if err := conn.AdvertiseRoute([]connectip.IPRoute{{
			StartIP: netip.MustParseAddr("0.0.0.0"),
			EndIP:   netip.MustParseAddr("255.255.255.255"),
		}}); err != nil {
			done <- err
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		req, err := conn.ReceiveAddressRequest(ctx)
		if err != nil {
			done <- err
			return
		}
		if err := req.Respond([]netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}, nil); err != nil {
			done <- err
			return
		}
		buf := make([]byte, 2048)
		n, err := conn.ReadPacket(buf)
		if err != nil {
			done <- err
			return
		}
		// Reply with src/dst swapped, like a real forwarded packet.
		reply := make([]byte, n)
		copy(reply, buf[:n])
		copy(reply[12:16], buf[16:20])
		copy(reply[16:20], buf[12:16])
		reply[8] = 64
		if _, err := conn.WritePacket(reply); err != nil {
			done <- err
			return
		}
		// Give the client a moment to read the echo before closing.
		time.Sleep(300 * time.Millisecond)
		done <- nil
	})

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		panic(err)
	}
	ln, err := quic.Listen(udpConn, tlsConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		panic(err)
	}
	server := &http3.Server{
		Handler:         mux,
		TLSConfig:       tlsConf,
		EnableDatagrams: true,
	}
	go func() { _ = server.ServeListener(ln) }()

	fmt.Printf("%s %s\n", udpConn.LocalAddr().String(), base64.StdEncoding.EncodeToString(der))
	if err := <-done; err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
