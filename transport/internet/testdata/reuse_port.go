// Observe primary Xray system listeners without patching its read-only checkout.
package main

import (
	"context"
	"encoding/json"
	"github.com/xtls/xray-core/transport/internet"
	"io"
	"net"
	"os"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	var address struct{ TCP, UDP string }
	decoder := json.NewDecoder(os.Stdin)
	must(decoder.Decode(&address))
	ctx := context.Background()
	var primary internet.DefaultListener
	tcpAddr, err := net.ResolveTCPAddr("tcp", address.TCP)
	must(err)
	first, err := primary.Listen(ctx, tcpAddr, nil)
	must(err)
	second, err := primary.Listen(ctx, first.Addr(), nil)
	must(err)
	udpAddr, err := net.ResolveUDPAddr("udp", address.UDP)
	must(err)
	packet, err := primary.ListenPacket(ctx, udpAddr, nil)
	must(err)
	packet2, err := primary.ListenPacket(ctx, packet.LocalAddr(), nil)
	must(err)
	for _, listener := range []net.Listener{first, second} {
		go func(listener net.Listener) {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					_, err := conn.Write([]byte("G"))
					if err == nil {
						_, _ = io.Copy(conn, conn)
					}
				}()
			}
		}(listener)
	}
	for _, socket := range []net.PacketConn{packet, packet2} {
		go func(socket net.PacketConn) {
			data := make([]byte, 4096)
			for {
				n, peer, err := socket.ReadFrom(data)
				if err != nil {
					return
				}
				_, _ = socket.WriteTo(append([]byte("G"), data[:n]...), peer)
			}
		}(socket)
	}
	must(json.NewEncoder(os.Stdout).Encode(map[string]string{"tcp": first.Addr().String(), "udp": packet.LocalAddr().String()}))
	// A second command deliberately keeps stdin open while Rust binds siblings.
	var command string
	must(decoder.Decode(&command))
	must(first.Close())
	must(second.Close())
	must(packet.Close())
	must(packet2.Close())
}
