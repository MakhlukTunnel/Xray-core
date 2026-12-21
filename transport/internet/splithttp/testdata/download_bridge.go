// Generic reverse proxies keep the primary Go/Rust XHTTP server independent.
// They expose two endpoints with different request metadata and TLS protocols,
// rewriting only the URL/metadata into the shared server's canonical path.
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"golang.org/x/net/http2"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
)

type endpoint struct{ Role, Path, Host, Security, Certificate, Key string }
type event struct {
	Role, Method, Path, Host, Session, Sequence string
	Version                                     int
}

func main() {
	data, err := os.ReadFile(os.Args[1])
	must(err)
	var config struct {
		Backend   string
		Endpoints []endpoint
	}
	must(json.Unmarshal(data, &config))
	target, err := url.Parse("http://" + config.Backend)
	must(err)
	var mu sync.Mutex
	events := []event{}
	servers := []*http.Server{}
	addresses := []string{}
	for _, ep := range config.Endpoints {
		ep := ep
		proxy := httputil.NewSingleHostReverseProxy(target)
		proxy.FlushInterval = -1
		proxy.ModifyResponse = func(r *http.Response) error {
			if r.StatusCode != http.StatusOK {
				fmt.Fprintf(os.Stderr, "%s backend status %d for %s\n", ep.Role, r.StatusCode, r.Request.URL)
			}
			return nil
		}
		director := proxy.Director
		proxy.Director = func(r *http.Request) {
			sid := r.Header.Get("X-Up-Session")
			seq := r.Header.Get("X-Up-Seq")
			if ep.Role == "down" {
				cookie, e := r.Cookie("down_session")
				if e == nil {
					sid = cookie.Value
				}
			}
			if ep.Role == "down" && r.Method != "GET" {
				panic("upload on download endpoint")
			}
			if ep.Role == "up" && r.Method == "GET" {
				panic("download on upload endpoint")
			}
			expectedPath := ep.Path
			if ep.Role == "up" { // Both metadata fields are headers, so no trailing slash is appended.
				expectedPath = strings.TrimSuffix(expectedPath, "/")
			}
			if r.URL.Path != expectedPath || r.URL.Query().Get("leg") != ep.Role || r.Host != ep.Host || r.Header.Get("X-Leg") != ep.Role || sid == "" {
				panic(fmt.Sprintf("wrong endpoint request: %s %s %s sid=%s headers=%v", r.Method, r.URL, r.Host, sid, r.Header))
			}
			mu.Lock()
			events = append(events, event{ep.Role, r.Method, r.URL.Path, r.Host, sid, seq, r.ProtoMajor})
			mu.Unlock()
			director(r)
			r.Host = "backend.example"
			r.URL.Path = "/backend/" + sid
			if seq != "" {
				r.URL.Path += "/" + seq
			}
			r.URL.RawPath = ""
			r.URL.RawQuery = ""
		}
		listener, e := net.Listen("tcp", "127.0.0.1:0")
		must(e)
		addresses = append(addresses, listener.Addr().String())
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).EnableFullDuplex()
			proxy.ServeHTTP(w, r)
		})}
		servers = append(servers, server)
		if ep.Security == "tls-h2" {
			must(http2.ConfigureServer(server, &http2.Server{}))
		} else {
			server.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
		}
		go func() {
			if ep.Security == "plain" {
				_ = server.Serve(listener)
			} else {
				_ = server.ServeTLS(listener, ep.Certificate, ep.Key)
			}
		}()
	}
	must(json.NewEncoder(os.Stdout).Encode(addresses))
	_, _ = io.Copy(io.Discard, os.Stdin)
	for _, server := range servers {
		_ = server.Close()
	}
	mu.Lock()
	must(json.NewEncoder(os.Stdout).Encode(events))
	mu.Unlock()
}
func must(err error) {
	if err != nil {
		panic(err)
	}
}
