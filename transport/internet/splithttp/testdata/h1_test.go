// Read-only overlay: invoke the primary implementation's actual PostPacket.
package splithttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

type h1Observation struct {
	Name    string   `json:"name"`
	Success []bool   `json:"success"`
	Closed  bool     `json:"closed"`
	Dials   int      `json:"dials"`
	Reads   int      `json:"reads"`
	Writes  []string `json:"writes"`
}
type h1ScriptConn struct {
	net.Conn
	observation *h1Observation
	id          int
	at          int
	name        string
}

func (c *h1ScriptConn) Read(p []byte) (int, error) {
	c.observation.Reads++
	return copy(p, "HTTP/1.1 503 Nope\r\nContent-Length: 0\r\n\r\n"), nil
}
func (c *h1ScriptConn) Write(p []byte) (int, error) {
	c.at++
	c.observation.Writes = append(c.observation.Writes, string(p))
	if c.name == "short-write" {
		return len(p) / 2, nil
	}
	if c.name == "fresh-failure" || (c.id == 1 && c.at == 2 && (c.name == "retry" || c.name == "retry-fresh-failure")) || (c.name == "retry-fresh-failure" && c.id > 1) {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}
func (c *h1ScriptConn) Close() error                     { return nil }
func (c *h1ScriptConn) SetDeadline(time.Time) error      { return nil }
func (c *h1ScriptConn) SetReadDeadline(time.Time) error  { return nil }
func (c *h1ScriptConn) SetWriteDeadline(time.Time) error { return nil }

func TestXrayRustH1Packets(t *testing.T) {
	previous := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(previous)
	gc := debug.SetGCPercent(-1)
	defer debug.SetGCPercent(gc)
	// Real TCP: both calls must finish and arrive on one socket before any
	// response is sent. This complements deterministic write/error scripts.
	t.Run("tcp-before-response", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		serverDone := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				serverDone <- err
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			reader := bufio.NewReader(conn)
			for i := 0; i < 2; i++ {
				req, e := http.ReadRequest(reader)
				if e != nil {
					serverDone <- e
					return
				}
				_, e = io.Copy(io.Discard, req.Body)
				req.Body.Close()
				if e != nil {
					serverDone <- e
					return
				}
			}
			_, err = io.WriteString(conn, "HTTP/1.1 503 Nope\r\nContent-Length: 0\r\n\r\n")
			serverDone <- err
		}()
		client := &DefaultDialerClient{transportConfig: &Config{Headers: map[string]string{"User-Agent": "fixture"}, XPaddingBytes: &RangeConfig{From: 128, To: 128}}, httpVersion: "1.1", uploadRawPool: &sync.Pool{}, dialUploadConn: func(context.Context) (net.Conn, error) { return net.Dial("tcp", listener.Addr().String()) }}
		for _, seq := range []string{"0", "1"} {
			b := buf.New()
			_, _ = b.Write([]byte("packet"))
			if err := client.PostPacket(context.Background(), "http://server.example/raw/", "session", seq, buf.MultiBuffer{b}); err != nil {
				t.Fatal(err)
			}
		}
		if err := <-serverDone; err != nil {
			t.Fatal(err)
		}
	})
	var observations []h1Observation
	for _, name := range []string{"body", "response-unread", "retry", "fresh-failure", "retry-fresh-failure", "dial-failure", "header", "cookie", "empty-body", "empty-header", "get-header", "put", "custom", "get-body", "get-empty-body", "head-empty-body", "delete-empty-body", "header-chunks", "cookie-chunks", "short-write"} {
		observation := h1Observation{Name: name, Success: []bool{}, Writes: []string{}}
		cfg := &Config{Headers: map[string]string{"User-Agent": "fixture", "Accept-Encoding": "identity"}, XPaddingBytes: &RangeConfig{From: 128, To: 128}, UplinkChunkSize: &RangeConfig{From: 8, To: 8}, UplinkDataKey: "data"}
		switch name {
		case "header", "empty-header", "get-header", "header-chunks":
			cfg.UplinkDataPlacement = "header"
		case "cookie", "cookie-chunks":
			cfg.UplinkDataPlacement = "cookie"
		}
		if name == "get-header" || name == "get-body" || name == "get-empty-body" {
			cfg.UplinkHTTPMethod = "GET"
		}
		if name == "head-empty-body" {
			cfg.UplinkHTTPMethod = "HEAD"
		}
		if name == "delete-empty-body" {
			cfg.UplinkHTTPMethod = "DELETE"
		}
		if name == "put" {
			cfg.UplinkHTTPMethod = "PUT"
		}
		if name == "custom" {
			cfg.Headers = map[string]string{"User-Agent": "", "Accept-Encoding": "identity", "X-Test": "  spaced\t", "Content-Length": "999", "Connection": "keep-alive"}
		}
		client := &DefaultDialerClient{transportConfig: cfg, httpVersion: "1.1", uploadRawPool: &sync.Pool{}}
		client.dialUploadConn = func(context.Context) (net.Conn, error) {
			observation.Dials++
			if name == "dial-failure" {
				return nil, errors.New("scripted dial failure")
			}
			return &h1ScriptConn{observation: &observation, id: observation.Dials, name: name}, nil
		}
		for _, seq := range []string{"0", "1"} {
			payload := []byte("packet-" + seq)
			if strings.HasPrefix(name, "empty-") || strings.HasSuffix(name, "-empty-body") {
				payload = nil
			} else if strings.HasSuffix(name, "-chunks") {
				payload = []byte(strings.Repeat(seq, 100))
			}
			buffer := buf.New()
			_, _ = buffer.Write(payload)
			err := client.PostPacket(context.Background(), "http://server.example:8080/raw?keep=yes", "session", seq, buf.MultiBuffer{buffer})
			observation.Success = append(observation.Success, err == nil)
		}
		observation.Closed = client.IsClosed()
		observations = append(observations, observation)
	}
	file, err := os.Create(os.Getenv("XRAY_H1_FIXTURE"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err = json.NewEncoder(file).Encode(observations); err != nil {
		t.Fatal(err)
	}
}
