// Observe real ServeHTTP behavior through ordinary H1/H2 clients. With no
// address argument, the listener is the read-only primary Go implementation.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	xh "github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

func require(err error) {
	if err != nil {
		panic(err)
	}
}

type stderrLog struct{}

func (stderrLog) Handle(message xlog.Message) { fmt.Fprintln(os.Stderr, message.String()) }

func main() {
	xlog.RegisterHandler(stderrLog{})
	var test struct {
		Settings json.RawMessage   `json:"settings"`
		Headers  map[string]string `json:"headers"`
		Query    string            `json:"query"`
		Version  int               `json:"version"`
		Padding  bool              `json:"padding"`
	}
	raw, err := os.ReadFile(os.Args[1])
	require(err)
	require(json.Unmarshal(raw, &test))
	var cfg conf.SplitHTTPConfig
	require(json.Unmarshal(test.Settings, &cfg))
	built, err := cfg.Build()
	require(err)
	address := ""
	if len(os.Args) > 2 {
		address = os.Args[2]
	} else {
		// ListenXH reserves port zero for its Unix socket branch.
		reservation, err := net.Listen("tcp", "127.0.0.1:0")
		require(err)
		port := reservation.Addr().(*net.TCPAddr).Port
		require(reservation.Close())
		listener, err := xh.ListenXH(context.Background(), xnet.LocalHostIP, xnet.Port(port),
			&internet.MemoryStreamConfig{ProtocolName: "splithttp", ProtocolSettings: built},
			func(conn stat.Connection) {
				go func() { defer conn.Close(); _, _ = io.Copy(conn, conn) }()
			})
		require(err)
		defer listener.Close()
		address = listener.Addr().String()
	}
	var transport http.RoundTripper
	if test.Version == 2 {
		transport = &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, _, addr string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		}}
	} else {
		transport = &http.Transport{DisableKeepAlives: true}
	}
	defer transport.(interface{ CloseIdleConnections() }).CloseIdleConnections()
	client := &http.Client{Transport: transport}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	base := "http://" + address + "/stream/session"
	// The downlink uses ordinary legacy padding independently of the upload
	// marker variant. Obfuscated configurations use the same accepted marker.
	downURL := base + "?x_padding=" + strings.Repeat("X", 128)
	if test.Query != "" {
		downURL = base + "?" + test.Query
	}
	down, err := http.NewRequestWithContext(ctx, "GET", downURL, nil)
	require(err)
	for key, value := range test.Headers {
		down.Header.Set(key, value)
	}
	response, err := client.Do(down)
	require(err)
	if response.StatusCode != 200 {
		panic(fmt.Sprintf("download status %d", response.StatusCode))
	}
	uploadReader, uploadWriter := io.Pipe()
	defer uploadWriter.Close()
	upURL := base
	if test.Query != "" {
		upURL += "?" + test.Query
	}
	upload, err := http.NewRequestWithContext(ctx, "POST", upURL, uploadReader)
	require(err)
	for key, value := range test.Headers {
		upload.Header.Set(key, value)
	}
	type event struct {
		Status, Version, Bytes int
		Done                   bool
		Error                  string
		SSE                    bool
	}
	events := make(chan event, 16)
	go func() {
		resp, err := client.Do(upload)
		if err != nil {
			events <- event{Done: true, Error: err.Error()}
			return
		}
		defer resp.Body.Close()
		events <- event{Status: resp.StatusCode, Version: resp.ProtoMajor, SSE: resp.Header.Get("Content-Type") == "text/event-stream"}
		for {
			b := make([]byte, 128)
			n, err := io.ReadFull(resp.Body, b)
			if n > 0 {
				if strings.Trim(string(b[:n]), "X") != "" {
					panic("non-X upload padding")
				}
				events <- event{Bytes: n}
			}
			if err != nil {
				label := "eof"
				if err != io.EOF {
					label = err.Error()
				}
				events <- event{Done: true, Error: label}
				return
			}
		}
	}()
	_, err = uploadWriter.Write([]byte("hello"))
	require(err)
	echo := make([]byte, 5)
	_, err = io.ReadFull(response.Body, echo)
	require(err)
	if string(echo) != "hello" {
		panic("downlink echo mismatch")
	}
	seen := []event{}
	if test.Padding {
		bytes := 0
		for bytes < 256 {
			select {
			case event := <-events:
				seen = append(seen, event)
				if event.Done {
					panic(fmt.Sprintf("premature close %+v", event))
				}
				bytes += event.Bytes
			case <-time.After(3500 * time.Millisecond):
				panic("padding did not arrive")
			}
		}
	} else {
		deadline := time.NewTimer(1300 * time.Millisecond)
	loop:
		for {
			select {
			case event := <-events:
				seen = append(seen, event)
				if event.Bytes > 0 || event.Done {
					panic(fmt.Sprintf("unexpected padding/close %+v", event))
				}
			case <-deadline.C:
				break loop
			}
		}
	}
	// Closing GET must close the shared upload queue and finish the POST
	// response while the client has not explicitly closed its upload writer.
	require(response.Body.Close())
	deadline := time.NewTimer(1500 * time.Millisecond)
	for {
		select {
		case event := <-events:
			seen = append(seen, event)
			if event.Done {
				if event.Error != "eof" {
					panic(fmt.Sprintf("upload close %+v", event))
				}
				result := map[string]any{"padding": test.Padding, "bytes": 0, "eof": true, "status": 0, "version": 0, "sse": false}
				for _, e := range seen {
					result["bytes"] = result["bytes"].(int) + e.Bytes
					if e.Status != 0 {
						result["status"], result["version"], result["sse"] = e.Status, e.Version, e.SSE
					}
				}
				require(json.NewEncoder(os.Stdout).Encode(result))
				return
			}
		case <-deadline.C:
			panic("upload response did not close with download")
		}
	}
}
