// Independent Go peer for increment 171: transport-level MASQUE
// interop using the official Xray-core masque dialer/hub.
//
//	hub mode:  prints "<addr> <base64-cert-der>", accepts one
//	           tunnel, assigns 192.0.2.2/32, echoes one IP packet.
//	dial mode: transport dial <addr> <base64-cert-der>
//	           dials the Rust hub, expects 192.0.2.2/32, sends one
//	           IP packet and verifies the echo, prints "ok".
//
// Build from the baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-masque-transport-go \
//	  ~/workspace/projects/xray-rs/testing/interop/masque/transport/main.go
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	gonet "net"
	"net/netip"
	"os"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/masque/connectip"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func selfSigned() (certPEM, keyPEM, der []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []gonet.IP{gonet.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, der
}

func streamSettings(tlsConfig *tls.Config) *internet.MemoryStreamConfig {
	return &internet.MemoryStreamConfig{
		ProtocolName:     "masque",
		ProtocolSettings: &masque.Config{Path: masque.DefaultPath},
		SecurityType:     "tls",
		SecuritySettings: tlsConfig,
	}
}

func hub() {
	certPEM, keyPEM, der := selfSigned()
	done := make(chan error, 1)
	handler := func(conn stat.Connection) {
		go func() {
			serverConn := conn.(*masque.ServerConn)
			ipConn, err := serverConn.Accept()
			if err != nil {
				done <- err
				return
			}
			if err := ipConn.AdvertiseRoute([]connectip.IPRoute{{
				StartIP: netip.MustParseAddr("0.0.0.0"),
				EndIP:   netip.MustParseAddr("255.255.255.255"),
			}}); err != nil {
				done <- err
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			req, err := ipConn.ReceiveAddressRequest(ctx)
			if err != nil {
				done <- err
				return
			}
			if err := req.Respond([]netip.Prefix{netip.MustParsePrefix("192.0.2.2/32"), {}}, nil); err != nil {
				done <- err
				return
			}
			buf := make([]byte, 2048)
			n, err := serverConn.Read(buf)
			if err != nil {
				done <- err
				return
			}
			reply := make([]byte, n)
			copy(reply, buf[:n])
			copy(reply[12:16], buf[16:20])
			copy(reply[16:20], buf[12:16])
			reply[8] = 64
			if _, err := serverConn.Write(reply); err != nil {
				done <- err
				return
			}
			time.Sleep(300 * time.Millisecond)
			done <- nil
		}()
	}
	tlsConfig := &tls.Config{
		NextProtocol: []string{"h3"},
		Certificate: []*tls.Certificate{{
			Certificate: certPEM,
			Key:         keyPEM,
			Usage:       tls.Certificate_ENCIPHERMENT,
		}},
	}
	listener, err := masque.Listen(
		context.Background(),
		net.LocalHostIP,
		net.Port(0),
		streamSettings(tlsConfig),
		handler,
	)
	if err != nil {
		fail("listen: %v", err)
	}
	defer listener.Close()
	fmt.Printf("%s %s\n", listener.Addr().String(), base64.StdEncoding.EncodeToString(der))
	if err := <-done; err != nil {
		fail("hub: %v", err)
	}
}

func dial(addrArg, certArg string) {
	udpAddr, err := gonet.ResolveUDPAddr("udp", addrArg)
	if err != nil {
		fail("resolve: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(certArg)
	if err != nil {
		fail("cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	tlsConfig := &tls.Config{
		ServerName:   "127.0.0.1",
		NextProtocol: []string{"h3"},
		Certificate:  []*tls.Certificate{{Certificate: certPEM}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dest := net.UDPDestination(net.IPAddress(udpAddr.IP), net.Port(udpAddr.Port))
	conn, err := masque.Dial(ctx, dest, streamSettings(tlsConfig))
	if err != nil {
		fail("dial: %v", err)
	}
	defer conn.Close()
	mconn := conn.(*masque.Conn)
	if addrs := mconn.LocalAddrs(); len(addrs) != 1 || addrs[0] != netip.MustParseAddr("192.0.2.2") {
		fail("local addrs %v", addrs)
	}
	packet := make([]byte, 20)
	packet[0] = 0x45
	packet[3] = 20
	packet[8] = 64
	packet[9] = 17
	copy(packet[12:16], []byte{192, 0, 2, 2})
	copy(packet[16:20], []byte{198, 51, 100, 1})
	if _, err := conn.Write(packet); err != nil {
		fail("write: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		fail("read: %v", err)
	}
	if n != 20 || buf[8] != 63 || netip.AddrFrom4([4]byte(buf[12:16])) != netip.MustParseAddr("198.51.100.1") {
		fail("echo %v", buf[:n])
	}
	fmt.Println("ok")
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: transport hub | dial <addr> <base64-cert-der>")
	}
	switch os.Args[1] {
	case "hub":
		hub()
	case "dial":
		if len(os.Args) != 4 {
			fail("usage: transport dial <addr> <base64-cert-der>")
		}
		dial(os.Args[2], os.Args[3])
	default:
		fail("unknown mode %q", os.Args[1])
	}
}
