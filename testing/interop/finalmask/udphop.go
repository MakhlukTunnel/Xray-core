// Independent Go peer for finalmask udphop interop.
// Modes:
//   echo <port...>        plain UDP echo on 0.0.0.0:<port> (the
//                         client hops across 127.0.0.0/8);
//                         prints READY
//   client <port...>      official udphop client (local+remote,
//                         interval 5, remoteIPs 127.0.0.0/8,
//                         remotePorts <port...>); echo round
//                         trip, wait for a hop, round trip again;
//                         prints "LOCAL <before> <after>" and
//                         the second reply
package main

import (
	"fmt"
	stdnet "net"
	"os"
	"strconv"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/finalmask/udphop"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func ports(args []string) []uint32 {
	out := make([]uint32, 0, len(args))
	for _, arg := range args {
		p, err := strconv.ParseUint(arg, 10, 32)
		if err != nil {
			fail(err)
		}
		out = append(out, uint32(p))
	}
	return out
}

func main() {
	switch os.Args[1] {
	case "echo":
		for _, port := range ports(os.Args[2:]) {
			conn, err := stdnet.ListenPacket("udp", fmt.Sprintf("0.0.0.0:%d", port))
			if err != nil {
				fail(err)
			}
			go func(conn stdnet.PacketConn) {
				buf := make([]byte, 4096)
				for {
					n, addr, err := conn.ReadFrom(buf)
					if err != nil {
						return
					}
					_, _ = conn.WriteTo(buf[:n], addr)
				}
			}(conn)
		}
		fmt.Println("READY")
		select {}
	case "client":
		remotePorts := ports(os.Args[2:])
		cfg := &udphop.Config{
			Local:       true,
			Remote:      true,
			IntervalMin: 5,
			IntervalMax: 5,
			RemoteIPs:   []string{"127.0.0.0/8"},
			RemotePorts: remotePorts,
		}
		dialer := &finalmask.Dialer{
			DialUDP: func(dest net.Destination) (net.Conn, error) {
				conn, err := stdnet.ListenPacket("udp4", "0.0.0.0:0")
				if err != nil {
					return nil, err
				}
				return &net.PacketConnWrapper{
					PacketConn: conn,
					Dest:       &net.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)},
				}, nil
			},
		}
		dest := net.UDPDestination(net.LocalHostIP, net.Port(remotePorts[0]))
		conn, err := cfg.WrapPacketConnClient(nil, &dest, dialer)
		if err != nil {
			fail(err)
		}
		defer conn.Close()
		roundTrip := func(payload string) string {
			if _, err := conn.WriteTo([]byte(payload), nil); err != nil {
				fail(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 4096)
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				fail(err)
			}
			return string(buf[:n])
		}
		before := conn.LocalAddr().String()
		if reply := roundTrip("hop-0"); reply != "hop-0" {
			fail(fmt.Errorf("first reply %q", reply))
		}
		// Clear the read deadline before sleeping: udphop carries
		// deadlines onto the hopped socket, so a stale deadline
		// would queue a timeout error ahead of the next reply.
		_ = conn.SetReadDeadline(time.Time{})
		// Interval is exactly 5s; wait past one hop.
		time.Sleep(6 * time.Second)
		after := conn.LocalAddr().String()
		reply := roundTrip("hop-1")
		fmt.Printf("LOCAL %s %s\n%s\n", before, after, reply)
	default:
		fail(fmt.Errorf("unknown mode %s", os.Args[1]))
	}
}
