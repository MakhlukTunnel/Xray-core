// Observe unmodified Go UDP Hub queueing, shutdown and read-error behavior.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	packet "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/transport/internet"
	primary "github.com/xtls/xray-core/transport/internet/udp"
	"golang.org/x/sys/unix"
)

type discardLog struct{}

func (discardLog) Handle(log.Message) {}

var raw syscall.RawConn

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func wait(test func() bool) {
	deadline := time.Now().Add(4 * time.Second)
	for !test() {
		if time.Now().After(deadline) {
			panic("condition did not become ready")
		}
		runtime.Gosched()
	}
}
func stacks() string {
	b := make([]byte, 1<<20)
	return string(b[:runtime.Stack(b, true)])
}
func idle() bool {
	empty := false
	check(raw.Control(func(fd uintptr) {
		_, _, err := unix.Recvfrom(int(fd), make([]byte, 1), unix.MSG_PEEK|unix.MSG_DONTWAIT)
		empty = err == unix.EAGAIN || err == unix.EWOULDBLOCK
	}))
	if !empty {
		return false
	}
	for _, stack := range strings.Split(stacks(), "\n\n") {
		if strings.Contains(stack, "/udp.(*Hub).start(") && strings.Contains(strings.SplitN(stack, "\n", 2)[0], "IO wait") {
			return true
		}
	}
	return false
}
func waiting(name, state string) bool {
	for _, stack := range strings.Split(stacks(), "\n\n") {
		if strings.Contains(stack, name) && strings.Contains(strings.SplitN(stack, "\n", 2)[0], state) {
			return true
		}
	}
	return false
}
func ended() bool                                        { return !strings.Contains(stacks(), "/udp.(*Hub).start(") }
func receiveOne(h *primary.Hub, out chan *packet.Packet) { out <- <-h.Receive() }
func cancelReceive(h *primary.Hub, cancel <-chan struct{}, done chan struct{}) {
	select {
	case p := <-h.Receive():
		if p != nil {
			p.Payload.Release()
		}
	case <-cancel:
	}
	close(done)
}
func receive(h *primary.Hub) *packet.Packet {
	select {
	case p := <-h.Receive():
		return p
	case <-time.After(4 * time.Second):
		panic("receive timeout")
	}
}
func fingerprint(p *packet.Packet) map[string]any {
	sum := sha256.Sum256(p.Payload.Bytes())
	return map[string]any{"size": p.Payload.Len(), "sha256": hex.EncodeToString(sum[:])}
}
func exclusive(addr *net.UDPAddr) bool {
	s, err := net.ListenUDP("udp", addr)
	if err != nil {
		return false
	}
	check(s.Close())
	return true
}

type testCase struct {
	Address, Scenario string
	Capacity          int
}

func observe(c testCase) map[string]any {
	addr, err := net.ResolveUDPAddr("udp", c.Address)
	check(err)
	h, err := primary.ListenUDP(context.Background(), xnet.IPAddress(addr.IP), 0,
		&internet.MemoryStreamConfig{SocketSettings: &internet.SocketConfig{ReceiveOriginalDestAddress: true}},
		primary.HubCapacity(c.Capacity), primary.HubReceiveOriginalDestination(false))
	check(err)
	local := h.Addr().(*net.UDPAddr)
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP})
	check(err)
	defer sender.Close()
	send := func(data []byte) { _, err := sender.WriteToUDP(data, local); check(err) }
	out := map[string]any{}
	switch c.Scenario {
	case "buffer":
		values := []map[string]any{}
		send([]byte{})
		for _, size := range []int{1, 8192, 8193, 65507} {
			data := make([]byte, size)
			for i := range data {
				data[i] = byte(i % 251)
			}
			send(data)
			p := receive(h)
			v := fingerprint(p)
			v["source"] = p.Source.RawNetAddr().String() == sender.LocalAddr().String()
			v["target"] = p.Target.RawNetAddr().String() == local.String()
			values = append(values, v)
			p.Payload.Release()
		}
		out["packets"] = values
	case "full":
		for i := 0; i < c.Capacity; i++ {
			send([]byte(fmt.Sprint(i)))
			want := i + 1
			wait(func() bool { return len(h.Receive()) == want })
		}
		send([]byte("dropped-one"))
		send([]byte("dropped-two"))
		wait(idle)
		check(h.Close())
		wait(ended)
		values := []string{}
		for p := range h.Receive() {
			values = append(values, string(p.Payload.Bytes()))
			p.Payload.Release()
		}
		out["packets"] = values
	case "zero":
		send([]byte("no-waiter"))
		wait(idle)
		cancel, done := make(chan struct{}), make(chan struct{})
		go cancelReceive(h, cancel, done)
		wait(func() bool { return waiting("main.cancelReceive(", "select") })
		close(cancel)
		<-done
		send([]byte("cancelled-waiter"))
		wait(idle)
		got := make(chan *packet.Packet, 1)
		go receiveOne(h, got)
		wait(func() bool { return waiting("main.receiveOne(", "chan receive") })
		send([]byte("handoff"))
		var p *packet.Packet
		select {
		case p = <-got:
		case <-time.After(4 * time.Second):
			panic("handoff timeout")
		}
		out["packet"] = string(p.Payload.Bytes())
		p.Payload.Release()
	case "read-error":
		dead, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP})
		check(err)
		deadAddr := dead.LocalAddr().(*net.UDPAddr)
		check(dead.Close())
		check(raw.Control(func(fd uintptr) {
			var remote unix.Sockaddr
			if ip := deadAddr.IP.To4(); ip != nil {
				a := &unix.SockaddrInet4{Port: deadAddr.Port}
				copy(a.Addr[:], ip)
				remote = a
			} else {
				a := &unix.SockaddrInet6{Port: deadAddr.Port}
				copy(a.Addr[:], deadAddr.IP)
				remote = a
			}
			check(unix.Connect(int(fd), remote))
			_, err := unix.Write(int(fd), []byte("icmp-read-error"))
			check(err)
		}))
		p := receive(h)
		if p != nil {
			panic("read error returned payload")
		}
		wait(ended)
		out["portHeldAfterReadError"] = !exclusive(local)
	case "idle":
		wait(idle)
		dest := xnet.UDPDestination(xnet.IPAddress(addr.IP), xnet.Port(sender.LocalAddr().(*net.UDPAddr).Port))
		n, err := h.WriteTo([]byte("outbound"), dest)
		check(err)
		check(sender.SetReadDeadline(time.Now().Add(4 * time.Second)))
		b := make([]byte, 32)
		got, source, err := sender.ReadFromUDP(b)
		check(err)
		out["outbound"] = n == 8 && string(b[:got]) == "outbound" && source.String() == local.String()
	default:
		panic("unknown scenario")
	}
	check(h.Close())
	check(h.Close())
	wait(ended)
	out["rebindImmediately"] = exclusive(local)
	out["addrAfterClose"] = h.Addr().String() == local.String()
	_, err = h.WriteTo([]byte("closed"), xnet.UDPDestination(xnet.IPAddress(addr.IP), xnet.Port(sender.LocalAddr().(*net.UDPAddr).Port)))
	out["writeAfterCloseFails"] = err != nil
	if c.Scenario != "full" && c.Scenario != "read-error" {
		out["cacheClosed"] = receive(h) == nil
	}
	return out
}
func main() {
	runtime.GOMAXPROCS(1)
	log.RegisterHandler(discardLog{})
	check(internet.RegisterListenerController(func(network, address string, c syscall.RawConn) error { raw = c; return nil }))
	var cases []testCase
	check(json.NewDecoder(os.Stdin).Decode(&cases))
	results := []map[string]any{}
	for _, c := range cases {
		results = append(results, observe(c))
	}
	check(json.NewEncoder(os.Stdout).Encode(results))
}
