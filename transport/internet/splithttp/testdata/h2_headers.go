// Actual primary x/net/http2 client; the independent Rust fixture captures its
// SETTINGS, opening WINDOW_UPDATE and HPACK blocks without an HTTP decoder.
package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"golang.org/x/net/http2"
)

func main() {
	transport := &http2.Transport{
		AllowHTTP: true, DisableCompression: true,
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", os.Args[1])
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	for _, test := range []struct{ path, name, value string }{
		{"/first?x=1", "X-Test", "one"},
		{"/second?x=2", "X-Test", "one"},
		{"/first?x=1", "Authorization", "Bearer x"},
		{"/large", "X-Large", strings.Repeat("a", 3500)},
		{"/large", "X-Large", strings.Repeat("a", 3500)},
	} {
		req, err := http.NewRequest("GET", "http://wire.example"+test.path, nil)
		if err != nil {
			panic(err)
		}
		req.Header.Set("User-Agent", "")
		req.Header.Set(test.name, test.value)
		response, err := client.Do(req)
		if err != nil {
			panic(err)
		}
		if response.StatusCode != 200 {
			panic("unexpected status")
		}
		if _, err = io.Copy(io.Discard, response.Body); err != nil {
			panic(err)
		}
		if err = response.Body.Close(); err != nil {
			panic(err)
		}
	}
}
