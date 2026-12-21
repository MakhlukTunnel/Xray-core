// Independent loopback DNS-over-QUIC peer. The controlling process checks the
// complete query and chooses the reply for each stream, including malformed ones.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
)

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	var attempts atomic.Int32
	conf := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{os.Args[3]}}
	conf.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		n := attempts.Add(1)
		fmt.Printf("hello %d %s %s\n", n, strings.Join(info.SupportedProtos, ","), info.ServerName)
		if n == 1 && os.Args[4] == "retry" {
			return nil, errors.New("reject first handshake")
		}
		return nil, nil
	}
	listener, err := quic.ListenAddr(os.Args[5], conf, nil)
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	fmt.Println("ready", listener.Addr())
	stdin := bufio.NewScanner(os.Stdin)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	for i := 1; ; i++ {
		conn, err := listener.Accept(ctx)
		if err != nil {
			panic(err)
		}
		fmt.Println("connected", i, conn.ConnectionState().TLS.NegotiatedProtocol)
		for {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				break
			}
			_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
			query, err := io.ReadAll(io.LimitReader(stream, 8193))
			if err != nil {
				panic(err)
			}
			fmt.Printf("request %d %d %x\n", i, stream.StreamID(), query)
			if !stdin.Scan() {
				return
			}
			cmd, body, _ := strings.Cut(stdin.Text(), " ")
			reply, err := hex.DecodeString(body)
			if err != nil {
				panic(err)
			}
			if cmd == "reset" {
				stream.CancelWrite(3)
				continue
			}
			if cmd == "hold" {
				continue
			}
			if len(reply) > 1 {
				if _, err = stream.Write(reply[:1]); err != nil {
					panic(err)
				}
				time.Sleep(3 * time.Millisecond)
				reply = reply[1:]
			}
			if _, err = stream.Write(reply); err != nil {
				panic(err)
			}
			if cmd != "no-fin" {
				_ = stream.Close()
			}
			if cmd == "reconnect" {
				time.Sleep(100 * time.Millisecond)
				_ = conn.CloseWithError(0, "test reconnect")
				fmt.Println("closed", i)
				break
			}
		}
	}
}
