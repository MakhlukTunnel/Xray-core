// Run from an independent Xray-core checkout:
// go run vless_vmess_client.go API_ADDR MODE INBOUND_PORT OUTBOUND_PORT DEST_PORT
// MODE is "vless-ws", "vless-reality", "vmess-ws" or "vmess-tcp". Adds a
// vless/vmess inbound (tag api-in) and outbound (tag api-out, targeting
// 127.0.0.1:OUTBOUND_PORT) over the chosen transport/security.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman"
	proxymancommand "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/vless"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessinbound "github.com/xtls/xray-core/proxy/vmess/inbound"
	vmessoutbound "github.com/xtls/xray-core/proxy/vmess/outbound"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

const (
	uuid       = "b80fb645-a097-4c29-b4c9-4cfe37e4bd64"
	privateKey = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
	publicKey  = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
	shortIDHex = "0123456789abcdef"
	serverName = "example.com"
)

func user(mode string) *protocol.User {
	if mode[:5] == "vless" {
		return &protocol.User{
			Email: "u@example.com",
			Account: serial.ToTypedMessage(&vless.Account{
				Id: uuid, Flow: flow(mode), Encryption: "none",
			}),
		}
	}
	return &protocol.User{
		Email: "u@example.com",
		Account: serial.ToTypedMessage(&vmess.Account{
			Id:               uuid,
			SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_CHACHA20_POLY1305},
		}),
	}
}

func stream(mode string, inbound bool) *internet.StreamConfig {
	switch {
	case mode == "vmess-tcp":
		return &internet.StreamConfig{ProtocolName: "tcp"}
	case mode == "vless-ws" || mode == "vmess-ws":
		return &internet.StreamConfig{
			ProtocolName: "websocket",
			TransportSettings: []*internet.TransportConfig{{
				ProtocolName: "websocket",
				Settings: serial.ToTypedMessage(&websocket.Config{
					Host:            serverName,
					Path:            "/ws",
					HeartbeatPeriod: 15,
				}),
			}},
		}
	case mode == "vless-reality":
		shortID, err := hex.DecodeString(shortIDHex)
		must(err)
		cfg := &reality.Config{
			Fingerprint: "chrome",
			ServerName:  serverName,
			ShortId:     shortID,
		}
		if inbound {
			key, err := base64.RawURLEncoding.DecodeString(privateKey)
			must(err)
			cfg.Dest = "127.0.0.1:" + os.Args[5]
			cfg.ServerNames = []string{serverName}
			cfg.PrivateKey = key
			cfg.ShortIds = [][]byte{shortID}
		} else {
			key, err := base64.RawURLEncoding.DecodeString(publicKey)
			must(err)
			cfg.PublicKey = key
		}
		tm := serial.ToTypedMessage(cfg)
		return &internet.StreamConfig{
			ProtocolName:     "tcp",
			SecurityType:     tm.Type,
			SecuritySettings: []*serial.TypedMessage{tm},
		}
	default:
		panic("unknown mode " + mode)
	}
}

func main() {
	apiAddr, mode := os.Args[1], os.Args[2]
	inboundPort, err := strconv.Atoi(os.Args[3])
	must(err)
	outboundPort, err := strconv.Atoi(os.Args[4])
	must(err)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	connection, err := grpc.NewClient(apiAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(err)
	defer connection.Close()
	handler := proxymancommand.NewHandlerServiceClient(connection)

	_, err = handler.AddInbound(ctx, &proxymancommand.AddInboundRequest{
		Inbound: &core.InboundHandlerConfig{
			Tag: "api-in",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{{
					From: uint32(inboundPort), To: uint32(inboundPort),
				}}},
				Listen:         net.NewIPOrDomain(net.ParseAddress("127.0.0.1")),
				StreamSettings: stream(mode, true),
			}),
			ProxySettings: inboundSettings(mode),
		},
	})
	must(err)
	fmt.Println("AddInbound", mode, "ok")

	_, err = handler.AddOutbound(ctx, &proxymancommand.AddOutboundRequest{
		Outbound: &core.OutboundHandlerConfig{
			Tag: "api-out",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				StreamSettings: stream(mode, false),
			}),
			ProxySettings: outboundSettings(mode, outboundPort),
		},
	})
	must(err)
	fmt.Println("AddOutbound", mode, "ok")
}

func inboundSettings(mode string) *serial.TypedMessage {
	if mode[:5] == "vless" {
		return serial.ToTypedMessage(&vlessinbound.Config{
			Users:      []*protocol.User{user(mode)},
			Decryption: "none",
		})
	}
	return serial.ToTypedMessage(&vmessinbound.Config{
		User: []*protocol.User{user(mode)},
	})
}

func outboundSettings(mode string, port int) *serial.TypedMessage {
	endpoint := &protocol.ServerEndpoint{
		Address: net.NewIPOrDomain(net.ParseAddress("127.0.0.1")),
		Port:    uint32(port),
		User:    user(mode),
	}
	if mode[:5] == "vless" {
		return serial.ToTypedMessage(&vlessoutbound.Config{
			Vnext:     endpoint,
			Multiplex: multiplex(mode),
		})
	}
	return serial.ToTypedMessage(&vmessoutbound.Config{Receiver: endpoint})
}

func flow(mode string) string {
	if mode == "vless-reality" {
		return "xtls-rprx-vision"
	}
	return ""
}

func multiplex(mode string) *vless.Multiplex {
	if mode == "vless-reality" {
		return nil
	}
	return &vless.Multiplex{Concurrency: 8, XudpConcurrency: 16, XudpProxyUDP443: "allow"}
}
