// Independent frame peer. The supplemental Go WebSocket config lacks rawRequest;
// frame mode supplies a prelude then uses the actual PATCH-capable Upgrader.
// Protocol mode runs the unmodified supplemental Go WebSocket inbound directly.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	transportws "github.com/xtls/xray-core/transport/internet/websocket"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	ws "github.com/dharak36/websocket"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

// Keep diagnostics independent of the core's asynchronous file logger.
type diagnosticLogger struct{}

func (diagnosticLogger) Handle(message log.Message) { fmt.Fprintln(os.Stderr, message.String()) }

type hijacker struct {
	conn   net.Conn
	reader *bufio.Reader
	header http.Header
}

func (h *hijacker) Header() http.Header         { return h.header }
func (h *hijacker) Write(p []byte) (int, error) { return h.conn.Write(p) }
func (h *hijacker) WriteHeader(status int)      { panic(fmt.Sprint("unexpected HTTP status ", status)) }
func (h *hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, bufio.NewReadWriter(h.reader, bufio.NewWriter(h.conn)), nil
}
func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "handshake-client" {
		dialer := ws.Dialer{HandshakeTimeout: 4 * time.Second}
		headers := http.Header{}
		if len(args) > 2 {
			headers.Set("Sec-WebSocket-Protocol", "ZWFybHk")
		}
		conn, _, err := dialer.Dial("ws://"+args[1]+"/", headers)
		if err != nil {
			fmt.Println("rejected")
			return
		}
		defer conn.Close()
		fmt.Println("accepted")
		return
	}
	if len(args) > 0 && args[0] == "inbound" {
		port, err := strconv.Atoi(args[1])
		must(err)
		metadata := len(args) > 2 && args[2] == "metadata"
		heartbeat := uint32(0)
		if metadata {
			heartbeat = 1
		}
		listener, err := transportws.ListenWS(context.Background(), xnet.LocalHostIP, xnet.Port(port), &internet.MemoryStreamConfig{ProtocolName: "websocket", ProtocolSettings: &transportws.Config{Host: "configured.example", Path: "/configured", HeartbeatPeriod: heartbeat}}, func(conn stat.Connection) {
			go func() {
				defer conn.Close()
				if !metadata {
					_, _ = io.Copy(conn, conn)
					return
				}
				bytes := make([]byte, 1024)
				for {
					_, err := conn.Read(bytes)
					if err != nil {
						return
					}
					if _, err = io.WriteString(conn, conn.RemoteAddr().String()); err != nil {
						return
					}
				}
			}()
		})
		must(err)
		defer listener.Close()
		fmt.Println(listener.Addr())
		_, err = io.Copy(io.Discard, os.Stdin)
		must(err)
		return
	}
	if len(args) > 0 && args[0] == "client" {
		dialer := ws.Dialer{Method: args[2], HandshakeTimeout: 4 * time.Second}
		dialer.NetDial = func(network, address string) (net.Conn, error) {
			conn, err := net.Dial(network, address)
			if err != nil {
				return nil, err
			}
			_, err = io.WriteString(conn, "GET /front HTTP/1.1\r\nHost: front.example\r\n\r\n")
			if err != nil {
				conn.Close()
				return nil, err
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				conn.Close()
				return nil, err
			}
			defer response.Body.Close()
			if response.StatusCode != 301 {
				conn.Close()
				return nil, fmt.Errorf("expected prelude 301, got %v", response.StatusCode)
			}
			return conn, nil
		}
		conn, _, err := dialer.Dial("ws://"+args[1]+"/different?x=1", nil)
		must(err)
		defer conn.Close()
		must(conn.WriteMessage(ws.BinaryMessage, []byte("request")))
		kind, payload, err := conn.ReadMessage()
		must(err)
		if kind != ws.BinaryMessage || string(payload) != "request" {
			panic("Go client echo mismatch")
		}
		fmt.Println("ok")
		return
	}

	if len(args) > 0 && args[0] == "protocol" {
		data, err := os.ReadFile(args[1])
		must(err)
		instance, err := core.StartInstance("json", data)
		must(err)
		log.RegisterHandler(diagnosticLogger{})
		defer instance.Close()
		fmt.Println(args[2])
		_, err = io.Copy(io.Discard, os.Stdin)
		must(err)
		return
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	defer listener.Close()
	if len(args) > 0 {
		cert, err := tls.LoadX509KeyPair(args[0], args[1])
		must(err)
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	fmt.Println(listener.Addr())
	conn, err := listener.Accept()
	must(err)
	defer conn.Close()
	reader := bufio.NewReader(conn)
	prelude, err := http.ReadRequest(reader)
	must(err)
	if prelude.Method != "GET" || prelude.URL.Path != "/front" {
		panic("bad camouflage request")
	}
	_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
	must(err)
	var head bytes.Buffer
	for {
		line, err := reader.ReadString('\n')
		must(err)
		head.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head.Bytes())))
	must(err)
	if request.URL.Path != "/tunnel" || request.URL.Query().Get("x") != "1" {
		panic("bad target")
	}
	early, err := base64.RawURLEncoding.DecodeString(request.Header.Get("Sec-WebSocket-Protocol"))
	must(err)

	writer := &hijacker{conn: conn, reader: reader, header: make(http.Header)}
	upgrader := ws.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	websocket, err := upgrader.Upgrade(writer, request, nil)
	must(err)
	defer websocket.Close()
	must(websocket.WriteMessage(ws.BinaryMessage, []byte("hello")))
	if len(early) > 0 {
		must(websocket.WriteMessage(ws.BinaryMessage, early))
	}
	kind, payload, err := websocket.ReadMessage()
	must(err)
	if kind != ws.BinaryMessage || string(payload) != "request" {
		panic("bad payload")
	}
	must(websocket.WriteMessage(ws.BinaryMessage, payload))
}
