// Independent Go peer for increment 172: full MASQUE proxy interop
// using the official Xray-core instance (proxy/masque client and
// server), mirroring testing/scenarios/masque_test.go wiring.
//
//	server <tcpEchoAddr> <udpEchoAddr> <h2|h3>
//	    masque inbound (u@example.com / p, 10.14.0.1/24 +
//	    fd14::1/64) with freedom redirect+allow to the echo
//	    targets; prints "<port> <base64-cert-der>".
//	client <serverPort> <base64-cert-der> <h2|h3> <password>
//	    dokodemo TCP/UDP inbounds -> masque outbound;
//	    prints "<tcpPort> <udpPort>".
//
// Build from the baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-masque-proxy-go \
//	  ~/workspace/projects/xray-rs/testing/interop/masque/proxy/main.go
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	clog "github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/dokodemo"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/masque"
	"github.com/xtls/xray-core/transport/internet"
	transmasque "github.com/xtls/xray-core/transport/internet/masque"
	"github.com/xtls/xray-core/transport/internet/tls"

	_ "github.com/xtls/xray-core/main/distro/all"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func pickPort(udp bool) net.Port {
	if udp {
		conn, err := gonet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			fail("pick udp port: %v", err)
		}
		defer conn.Close()
		return net.Port(conn.LocalAddr().(*gonet.UDPAddr).Port)
	}
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fail("pick tcp port: %v", err)
	}
	defer ln.Close()
	return net.Port(ln.Addr().(*gonet.TCPAddr).Port)
}

func selfSigned() (certPEM, keyPEM, der []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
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

func streamSettings(tlsConfig *tls.Config, headers map[string]string) *internet.StreamConfig {
	return &internet.StreamConfig{
		ProtocolName: "masque",
		TransportSettings: []*internet.TransportConfig{{
			ProtocolName: "masque",
			Settings: serial.ToTypedMessage(&transmasque.Config{
				Path:    transmasque.DefaultPath,
				Headers: headers,
			}),
		}},
		SecurityType:     serial.GetMessageType(&tls.Config{}),
		SecuritySettings: []*serial.TypedMessage{serial.ToTypedMessage(tlsConfig)},
	}
}

func run(config *core.Config) {
	config.App = append(config.App,
		serial.ToTypedMessage(&dispatcher.Config{}),
		serial.ToTypedMessage(&proxyman.InboundConfig{}),
		serial.ToTypedMessage(&proxyman.OutboundConfig{}),
	)
	instance, err := core.New(config)
	if err != nil {
		fail("core.New: %v", err)
	}
	if err := instance.Start(); err != nil {
		fail("instance.Start: %v", err)
	}
	select {}
}

func parseDest(addr string) net.Destination {
	host, port, err := gonet.SplitHostPort(addr)
	if err != nil {
		fail("bad addr %s: %v", addr, err)
	}
	ip := gonet.ParseIP(host)
	p, err := net.PortFromString(port)
	if err != nil {
		fail("bad port %s: %v", addr, err)
	}
	return net.Destination{Address: net.IPAddress(ip), Port: p}
}

func server(tcpEcho, udpEcho, proto string) {
	certPEM, keyPEM, der := selfSigned()
	var alpn []string
	if proto == "h2" {
		alpn = []string{"h2"}
	}
	port := pickPort(proto != "h2")
	redirect := func(tag string, dest net.Destination) *core.OutboundHandlerConfig {
		return &core.OutboundHandlerConfig{
			Tag: tag,
			ProxySettings: serial.ToTypedMessage(&freedom.Config{
				DestinationOverride: &freedom.DestinationOverride{
					Server: &protocol.ServerEndpoint{
						Address: net.NewIPOrDomain(dest.Address),
						Port:    uint32(dest.Port),
					},
				},
				Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Allow}},
			}),
		}
	}
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&log.Config{
				ErrorLogLevel: clog.Severity_Warning,
				ErrorLogType:  log.LogType_Console,
			}),
			serial.ToTypedMessage(&router.Config{
				Rule: []*router.RoutingRule{
					{Networks: []net.Network{net.Network_TCP}, TargetTag: &router.RoutingRule_Tag{Tag: "tcp"}},
					{Networks: []net.Network{net.Network_UDP}, TargetTag: &router.RoutingRule_Tag{Tag: "udp"}},
				},
			}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
				StreamSettings: streamSettings(&tls.Config{
					Certificate:  []*tls.Certificate{{Certificate: certPEM, Key: keyPEM}},
					NextProtocol: alpn,
				}, nil),
			}),
			ProxySettings: serial.ToTypedMessage(&masque.ServerConfig{
				Users: []*protocol.User{{
					Email:   "a@example.com",
					Account: serial.ToTypedMessage(&masque.Account{Password: "secret"}),
				}},
				Address: []string{"10.14.0.1/24", "fd14::1/64"},
			}),
		}},
		Outbound: []*core.OutboundHandlerConfig{
			redirect("tcp", parseDest(tcpEcho)),
			redirect("udp", parseDest(udpEcho)),
		},
	}
	go run(config)
	time.Sleep(300 * time.Millisecond)
	fmt.Printf("%d %s\n", port, base64.StdEncoding.EncodeToString(der))
	select {}
}

func dokodemoInbound(port net.Port, network net.Network) *core.InboundHandlerConfig {
	addr := netip.MustParseAddr("192.0.2.1")
	return &core.InboundHandlerConfig{
		ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
			PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
			Listen:   net.NewIPOrDomain(net.LocalHostIP),
		}),
		ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
			RewriteAddress:  net.NewIPOrDomain(net.IPAddress(addr.AsSlice())),
			RewritePort:     443,
			AllowedNetworks: []net.Network{network},
		}),
	}
}

func client(serverPort, certB64, proto, password string) {
	der, err := base64.StdEncoding.DecodeString(certB64)
	if err != nil {
		fail("cert: %v", err)
	}
	hash := sha256.Sum256(der)
	var alpn []string
	if proto == "h2" {
		alpn = []string{"h2"}
	}
	port, err := net.PortFromString(serverPort)
	if err != nil {
		fail("port: %v", err)
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("a@example.com:"+password))
	tcpPort := pickPort(false)
	udpPort := pickPort(true)
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&log.Config{
				ErrorLogLevel: clog.Severity_Warning,
				ErrorLogType:  log.LogType_Console,
			}),
		},
		Inbound: []*core.InboundHandlerConfig{
			dokodemoInbound(tcpPort, net.Network_TCP),
			dokodemoInbound(udpPort, net.Network_UDP),
		},
		Outbound: []*core.OutboundHandlerConfig{{
			ProxySettings: serial.ToTypedMessage(&masque.ClientConfig{
				Server: &protocol.ServerEndpoint{
					Address: net.NewIPOrDomain(net.LocalHostIP),
					Port:    uint32(port),
				},
			}),
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				StreamSettings: streamSettings(&tls.Config{
					ServerName:           "localhost",
					PinnedPeerCertSha256: [][]byte{hash[:]},
					NextProtocol:         alpn,
				}, map[string]string{"Authorization": auth}),
			}),
		}},
	}
	go run(config)
	time.Sleep(300 * time.Millisecond)
	fmt.Printf("%d %d\n", tcpPort, udpPort)
	select {}
}

func main() {
	if len(os.Args) < 2 {
		fail("usage: proxy server|client ...")
	}
	switch os.Args[1] {
	case "server":
		server(os.Args[2], os.Args[3], os.Args[4])
	case "client":
		client(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
	default:
		fail("unknown mode %s", os.Args[1])
	}
}
