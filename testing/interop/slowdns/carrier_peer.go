// Exercise the exported, unchanged Go SlowDNS listener with an echo handler.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/slowdns"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/crypto/curve25519"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

func main() {
	mode := flag.String("mode", "server", "server or client")
	resolver := flag.String("resolver", "", "UDP resolver")
	public := flag.String("public-key", "", "server public key")
	qtype := flag.String("qtype", "TXT", "DNS carrier")
	configFile := flag.String("config", "", "Xray JSON client config")
	target := flag.String("target", "", "proxy destination")
	flag.Parse()
	if *mode == "client" || *mode == "proxy" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		var instance *core.Instance
		if *mode == "proxy" {
			raw, err := os.ReadFile(*configFile)
			if err != nil {
				panic(err)
			}
			instance, err = core.StartInstance("json", raw)
			if err != nil {
				panic(err)
			}
			defer instance.Close()
		}
		dial := func() (net.Conn, error) {
			if instance != nil {
				dest, err := xnet.ParseDestination("tcp:" + *target)
				if err != nil {
					return nil, err
				}
				return core.Dial(ctx, instance, dest)
			}
			return slowdns.DialSlowDNS(ctx, xnet.Destination{}, &internet.MemoryStreamConfig{ProtocolSettings: &slowdns.Config{Domain: "t.example", Pubkey: *public, Server: *resolver, Qtype: *qtype}})
		}
		var wg sync.WaitGroup
		errors := make(chan error, 3)
		for i := 0; i < 3; i++ {
			wg.Add(1)
			go func(salt int) {
				defer wg.Done()
				conn, err := dial()
				if err != nil {
					errors <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(45 * time.Second))
				want := make([]byte, 224*1024)
				for j := range want {
					want[j] = byte(j + salt)
				}
				written := make(chan error, 1)
				go func() { _, err := io.Copy(conn, bytes.NewReader(want)); written <- err }()
				got := make([]byte, len(want))
				_, err = io.ReadFull(conn, got)
				if err != nil {
					errors <- err
					return
				}
				if err = <-written; err != nil {
					errors <- err
					return
				}
				if !bytes.Equal(want, got) {
					errors <- fmt.Errorf("corrupt echo")
				}
			}(i)
		}
		wg.Wait()
		close(errors)
		for err := range errors {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	pub, err := curve25519.X25519(key, curve25519.Basepoint)
	if err != nil {
		panic(err)
	}
	listener, err := slowdns.ListenSlowDNS(context.Background(), xnet.ParseAddress("127.0.0.1"), 0,
		&internet.MemoryStreamConfig{ProtocolSettings: &slowdns.Config{Domain: "t.example", Privkey: hex.EncodeToString(key), MaxSessions: 32}},
		func(conn stat.Connection) { go func() { defer conn.Close(); io.Copy(conn, conn) }() })
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{"resolver": fmt.Sprint(listener.Addr()), "publicKey": hex.EncodeToString(pub)}); err != nil {
		panic(err)
	}
	// Test driver owns lifetime and closes stdin before reaping this process.
	io.Copy(io.Discard, os.Stdin)
}
