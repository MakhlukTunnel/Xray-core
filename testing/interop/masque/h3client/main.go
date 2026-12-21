// Independent Go peer for increment 170: CONNECT-IP client using the
// official Xray-core connectip client over quic-go HTTP/3, against
// the Rust proxy. Build from the baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-masque-h3client-go \
//	  ~/workspace/projects/xray-rs/testing/interop/masque/h3client/main.go
//
// Usage: h3client <udp-addr> <base64-cert-der>
// Requests an address (expects 192.0.2.2/32), reads the route
// advertisement, sends one IP packet and verifies the echo.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func main() {
	if len(os.Args) != 3 {
		fail("usage: h3client <udp-addr> <base64-cert-der>")
	}
	addr, err := net.ResolveUDPAddr("udp", os.Args[1])
	if err != nil {
		fail("resolve: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(os.Args[2])
	if err != nil {
		fail("cert: %v", err)
	}
	pool := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		fail("parse cert: %v", err)
	}
	pool.AddCert(cert)
	tlsConf := &tls.Config{
		RootCAs:    pool,
		// The Rust test server presents the cert_test leaf (DNS SANs
		// localhost/127.0.0.1) signed by the CA passed in argv[2];
		// verify as "localhost" like Go's dialHTTP3.
		ServerName: "localhost",
		NextProtos: []string{http3.NextProtoH3},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		fail("listen: %v", err)
	}
	qconn, err := quic.Dial(ctx, udpConn, addr, tlsConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		fail("quic dial: %v", err)
	}
	transport := &http3.Transport{EnableDatagrams: true}
	cc := transport.NewClientConn(qconn)
	client := connectip.NewClientConn(cc)
	req, err := connectip.NewRequest(ctx, "https://example.com/.well-known/masque/ip/*/*/")
	if err != nil {
		fail("new request: %v", err)
	}
	conn, rsp, err := client.Dial(req)
	if err != nil {
		fail("dial: %v", err)
	}
	if rsp.StatusCode != 200 {
		fail("status %d", rsp.StatusCode)
	}
	if _, err := conn.RequestAddresses([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/32")}); err != nil {
		fail("request addresses: %v", err)
	}
	assigned, err := conn.ReceiveAddressAssignment(ctx)
	if err != nil {
		fail("receive assignment: %v", err)
	}
	if len(assigned) != 1 || assigned[0].IPPrefix != netip.MustParsePrefix("192.0.2.2/32") {
		fail("assigned %v", assigned)
	}
	routes, err := conn.Routes(ctx)
	if err != nil {
		fail("routes: %v", err)
	}
	if len(routes) != 1 || routes[0].EndIP != netip.MustParseAddr("255.255.255.255") {
		fail("routes %v", routes)
	}
	packet := make([]byte, 20)
	packet[0] = 0x45
	packet[3] = 20
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], []byte{192, 0, 2, 2})
	copy(packet[16:20], []byte{198, 51, 100, 1})
	if _, err := conn.WritePacket(packet); err != nil {
		fail("write packet: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := conn.ReadPacket(buf)
	if err != nil {
		fail("read packet: %v", err)
	}
	if n != 20 || buf[8] != 63 || netip.AddrFrom4([4]byte(buf[12:16])) != netip.MustParseAddr("198.51.100.1") {
		fail("echo %v", buf[:n])
	}
	fmt.Println("ok")
}
