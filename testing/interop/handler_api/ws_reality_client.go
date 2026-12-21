// Run from an independent Xray-core checkout:
// go run ws_reality_client.go API_ADDR MODE INBOUND_PORT OUTBOUND_PORT
// MODE is "ws", "reality" or "reality-mldsa65". Adds a trojan inbound (tag api-in) and a
// trojan outbound (tag api-out, targeting 127.0.0.1:OUTBOUND_PORT)
// over the chosen transport/security to the server at API_ADDR.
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
	"github.com/xtls/xray-core/proxy/trojan"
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
	password    = "example-password-change-me"
	privateKey  = "3x4DqA1GJJTzveNcBLhW8qxBOdsLrVO7K9qUOrFtLxA"
	publicKey   = "CUNqoGc3lmBexJr6uYEAHHdllxrte-__EWuJDwSU6g0"
	shortIDHex  = "0123456789abcdef"
	serverName  = "example.com"
	mldsa65Seed = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	mldsa65Verify = "SGg9kZeOMes93biwRzSC0riKX2JZSf2PWKVh5pa9TCfQWzjbsu3wHmZO_YG-HqiTaIzmiqLVHFlY-LvG606J7mfSwDIJVNVyEsrHIp_x1urwOSi9UVEfjYjYR3NsfeJzDVl45UEHExYJeIZ3Eb9VOaC_xMNQwr5XK68O4uL7Fsz-oIAo2ZrEmuu3WTfdzhEc2rYv_zzqi6IjPR5W-8XFoecm3mP63SrwFrEZF3-j2XGi2Sdxc_zlW2d0WvC3wh1Zfb65Pmoy80HEmlqL6eglCI0fKqRRVdbIrhU2fk6wA7j994UQcZSXOfn_8JAj6vRRBNKoSkWQbu1GcaRNwo0nmHu1XfaenoVh9hqApyaZUDhl_tm37nKo4XoZxAgUT0spr-9wMcOm2FcWELQsn0ISRaiPGX4WgSsDEVm2W5aH5bPpNMUiWumKebpz0rOZ1zUQ7_rRnlO4RQ8LqPzhAS_ZjSYKdKqqE_riSaAGscNPW6C4gvJjeCIvs28ig8JD8P_rXxu0FKCnDVXj1ApWtsvIiuHwO3sogtmN7qKOFFyd7f2OrxzvLtlKiwUPiWT0bR6g0MKkPg3aYYKtv09u0XW2dCJXhZvyLzpBfs8fnYkxe15TnVh68WueExPgRRT_pkuos_8rgyH4gRyz-wIsj2ROcKS4Ci-_7mBKu3N5CR6o5sXHTfwCg2ZrQMB5OHACggShNr9dqVaOt5jTSQOL2wwR4DRF54R8tQacdc8orGAcd5nZWCEN28siblGv758d5HsHOHPW0_l0Vr7eCFCC50opiyzUj0swkxVfNmyPpgHGr4WN-jLAhJGyopiH-QM1lJpdbtqmeYgqOpXWv22XCiIfS509jL84SvgarJXisylOBHiayDcnpdwEVZ-Wr0HYoFNRb-7uvFJ0brarKBngkQhxDYNfAR-mMGWHKtM01c3_srIxBQfpL8mTrjF9qX9PMJza8PZ-2Z2QIVV2CDhJ-VOyRtf-2z_bZ2eYUKWtQE5kFH-3z09q7d0Fr7S4NJaNH-iAFJYNzl2UIjZSbhKkeNaeX75pcDELMIwGhFAYz8eyq0MKE6axrHuwLMy7PZEawvEQaGE_vgKb_c4Cz1zTiVDtcsg5RO37x1YVr4f4ZMBR88VUVsVBKGOkDAbR2rVivf8FcbjTw5F7vTAIgLul6Zgjm5X6kbfWQW1POYs6280wmD7TWStNnvfUI2_QD1DZiqU6I1rEFycg932WFyZymAz-j_elpwJ4PtwroxsiWQFaES_H9GipwvlGQDkALTDvZ4tMt5i8EWIWv3qafBi6A7e1j9B1FdMRUEnTYUvnoH50QwB1DfHSxYdTOJBZ6vw9eFzN0xwHZIvtwDpcO4rUbQZNWcE9VzdHKfxOKVNi4qUZEgRTBCi8FSKvoo_1_hZV4wTKW8jCetDgxqOd1N8olWwUs4zJNoLO_kArvV6C0pxGTkTrXTe0j8Vo3-DMbo4WuuoF5RNVkPGSlOc-g2ewIW27gVAwud5VkT8IA5xCNRxZ5VFd1a-OCJoV5iXo9t7mOThsRkl9eiYyiHdN5YGn3pYptBtEJBQfl4-4MxII797DxuDeObxXBj89zWxHA3PAiJHqKcvHzG1kg7iIkIOs6GqntRscLP5uKtGNl842-8VupC-ul-anrBFIZEeMNm3x67HnsRqQmFBP1Zdb3x9J3HAAK2PBc5qdJj-61Ac_ap9sK4r0tMMyoQOgz_pd7rLQYso8IV_TYAJr58UWT0pEJO90lIgE1m9GSHcyyCAseVR4ZHtOpx1ifAhgJMyjVKQfCHezjxmzd0rSCVyNpTsGniHHauLSAH4WcZ7UAIDTNPfaUun1pZkEOcrwg6lbgz8CrRCgjBptDyYMAHKFvUovR3A6Wu9GUofSU7GKwiUUMWIQ_1ZoFLEPh6KT1vGZ08OVmZDQwSaLT1DV-fzvu_I3vQwouAGC1mWXQfFPEL-7IbuhKrYgqiOW9WwGhrTqkBeZAiQhay_orXbEqRSO75qGo2Naaqd7wdz7b7pZp339qbdTDcDKhkjI2XNzjgG6uPCLSQXoSqRkG9YCQQzZdSAmXy8jHys14V6y-gTSvZTVp3q68eDhYQEKmQCH9bRuqYiyvAUS_aD6kj2t1sRcUwHQlINnMmW1qy4Q9LpSD2u61WSlw9Xie9sID30g4TKWoxgZVMOcZJyUPr4X31wfeq4Kj-EmxHdYWl1NZIoNAItq9ejNMb5pqSltTz_SXthvIh5Lk_ZfWSmWdTNiS5I1dQwwcHVQtYU20QmnExxaW75KVxVWfBJTSux2YHYe67n64okcd0WJuA5WatVX3e9zZxlrcifqmHDvCd3-x51rkxmmh5tSBddr96ulrPM6-1nRf8VOaDg9a-Wgjptm2lPc3gCLspS4WCvRMs3MSZWf28IeUnIYgMitA1LHnwOkO72ExM39xsUpAF4efNmjSacWijVWm6XeqBiWjVqRRmvW5k4gv2JBcZivxOgcKN137UAoIyOYtS-96GvIT0dbkBZxDOKqvBGga026yQHsFs82XKPy1TgTlIppOg-T55xGyl1abco9KMpQrRi9E_ylUFndmxhfefnEcZak6BshBLxGCgUeAvLoRE8"
)

func user() *protocol.User {
	return &protocol.User{
		Email:   "u@example.com",
		Account: serial.ToTypedMessage(&trojan.Account{Password: password}),
	}
}

func stream(mode string, inbound bool) *internet.StreamConfig {
	switch mode {
	case "ws":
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
	case "reality", "reality-mldsa65":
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
			if mode == "reality-mldsa65" {
				seed, err := base64.RawURLEncoding.DecodeString(mldsa65Seed)
				must(err)
				cfg.Mldsa65Seed = seed
				cfg.LimitFallbackUpload = &reality.LimitFallback{
					AfterBytes: 1024, BytesPerSec: 1048576, BurstBytesPerSec: 2097152,
				}
				cfg.LimitFallbackDownload = &reality.LimitFallback{
					AfterBytes: 1024, BytesPerSec: 1048576, BurstBytesPerSec: 2097152,
				}
				cfg.MasterKeyLog = "none"
			}
		} else {
			key, err := base64.RawURLEncoding.DecodeString(publicKey)
			must(err)
			cfg.PublicKey = key
			if mode == "reality-mldsa65" {
				verify, err := base64.RawURLEncoding.DecodeString(mldsa65Verify)
				must(err)
				cfg.Mldsa65Verify = verify
				cfg.MasterKeyLog = "none"
			}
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
			ProxySettings: serial.ToTypedMessage(&trojan.ServerConfig{
				Users: []*protocol.User{user()},
			}),
		},
	})
	must(err)
	fmt.Println("AddInbound trojan", mode, "ok")

	_, err = handler.AddOutbound(ctx, &proxymancommand.AddOutboundRequest{
		Outbound: &core.OutboundHandlerConfig{
			Tag: "api-out",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				StreamSettings: stream(mode, false),
			}),
			ProxySettings: serial.ToTypedMessage(&trojan.ClientConfig{
				Server: &protocol.ServerEndpoint{
					Address: net.NewIPOrDomain(net.ParseAddress("127.0.0.1")),
					Port:    uint32(outboundPort),
					User:    user(),
				},
			}),
		},
	})
	must(err)
	fmt.Println("AddOutbound trojan", mode, "ok")
}
