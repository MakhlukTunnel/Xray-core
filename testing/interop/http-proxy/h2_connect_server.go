// h2_connect_server is a small independent TLS/HTTP2 CONNECT peer for the
// xray-rs and Go Xray outbound interoperability probe.
package main

import (
	"bytes"
	"crypto/tls"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"sync/atomic"

	"golang.org/x/net/http2"
)

type observedConn struct {
	*tls.Conn
	opening bytes.Buffer
	logged  bool
}

// Capture just the client preface and the two opening control frames. Never
// record request headers or DATA. TLS reads need not align with frame boundaries.
func (c *observedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.logged {
		const size = len(http2.ClientPreface) + 9 + 24 + 9 + 4
		c.opening.Write(p[:min(n, size-c.opening.Len())])
		if c.opening.Len() == size {
			c.logged = true
			data := c.opening.Bytes()[len(http2.ClientPreface):]
			if bytes.HasPrefix(data, []byte{0, 0, 24, 4}) && bytes.HasPrefix(data[33:], []byte{0, 0, 4, 8}) {
				log.Printf("H2 opening %x", data)
			} else {
				log.Print("unexpected opening frame sequence")
			}
		}
	}
	return n, err
}

type flushWriter struct {
	writer  http.ResponseWriter
	flusher http.Flusher
}

func (w flushWriter) Write(data []byte) (int, error) {
	n, err := w.writer.Write(data)
	if n > 0 {
		w.flusher.Flush()
	}
	return n, err
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "TLS listen address")
	certFile := flag.String("cert", "", "PEM certificate file")
	keyFile := flag.String("key", "", "PEM key file")
	origin := flag.String("origin", "", "TCP origin address")
	authorization := flag.String("authorization", "", "expected Proxy-Authorization")
	limit := flag.Uint("limit", 0, "concurrent streams permitted per connection")
	fail := flag.Int64("fail", 0, "initial CONNECT requests to reject with 503")
	early := flag.String("early", "", "require this DATA prefix before sending response headers")
	drain := flag.Bool("drain", false, "send GOAWAY with the first successful response")
	rejectSecond := flag.Bool("reject-second", false, "reject a CONNECT on the cached connection")
	flag.Parse()
	if *certFile == "" || *keyFile == "" || *origin == "" || *authorization == "" {
		log.Fatal("cert, key, origin, and authorization are required")
	}

	certificate, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", listener.Addr())
	secure := tls.NewListener(listener, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"h2"},
		MinVersion:   tls.VersionTLS12,
	})
	var attempts atomic.Int64
	server := &http2.Server{MaxConcurrentStreams: uint32(*limit)}
	for {
		connection, err := secure.Accept()
		if err != nil {
			log.Printf("accept failed: %v", err)
			continue
		}
		go serve(connection, *origin, *authorization, server, &attempts, *fail, *early, *drain, *rejectSecond)
	}
}

func serve(connection net.Conn, origin, authorization string, server *http2.Server, attempts *atomic.Int64, fail int64, early string, drain, rejectSecond bool) {
	defer connection.Close()
	log.Printf("accepted connection from %s", connection.RemoteAddr())
	if tlsConnection, ok := connection.(*tls.Conn); ok {
		if err := tlsConnection.Handshake(); err != nil {
			log.Printf("TLS handshake failed: %v", err)
			return
		}
		log.Printf("TLS negotiated %q", tlsConnection.ConnectionState().NegotiatedProtocol)
		if tlsConnection.ConnectionState().NegotiatedProtocol != "h2" {
			log.Printf("unexpected ALPN %q", tlsConnection.ConnectionState().NegotiatedProtocol)
			return
		}
		connection = &observedConn{Conn: tlsConnection}
	}
	server.ServeConn(connection, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodConnect || request.Host != origin {
				http.Error(writer, "unexpected method or authority", http.StatusBadRequest)
				return
			}
			if request.Header.Get("Proxy-Authorization") != authorization {
				http.Error(writer, "proxy authentication required", http.StatusProxyAuthRequired)
				return
			}
			if early != "" {
				prefix := make([]byte, len(early))
				if _, err := io.ReadFull(request.Body, prefix); err != nil || string(prefix) != early {
					log.Printf("wrong initial DATA %q (read error %v)", prefix, err)
					http.Error(writer, "wrong initial DATA", http.StatusBadRequest)
					return
				}
			}
			attempt := attempts.Add(1)
			if attempt <= fail || (rejectSecond && attempt == 2) {
				log.Printf("CONNECT rejected on %s", connection.RemoteAddr())
				http.Error(writer, "retry fixture", http.StatusServiceUnavailable)
				return
			}
			upstream, err := net.Dial("tcp", origin)
			if err != nil {
				log.Printf("origin dial failed: %v", err)
				http.Error(writer, err.Error(), http.StatusBadGateway)
				return
			}
			defer upstream.Close()
			flusher, ok := writer.(http.Flusher)
			if !ok {
				http.Error(writer, "streaming response unavailable", http.StatusInternalServerError)
				return
			}
			log.Printf("CONNECT accepted for %q on %s", request.Host, connection.RemoteAddr())
			if drain && attempt == 1 {
				// x/net/http2 converts this into a graceful GOAWAY.
				writer.Header().Set("Connection", "close")
			}
			writer.WriteHeader(http.StatusOK)
			flusher.Flush()
			uploadDone := make(chan struct{})
			go func() {
				defer close(uploadDone)
				_, _ = io.Copy(upstream, request.Body)
				if tcp, ok := upstream.(*net.TCPConn); ok {
					_ = tcp.CloseWrite()
				}
			}()
			_, downErr := io.Copy(flushWriter{writer: writer, flusher: flusher}, upstream)
			if downErr != nil && downErr != io.EOF {
				log.Printf("origin response copy failed: %v", downErr)
			}
			_ = request.Body.Close()
			_ = upstream.Close()
			<-uploadDone
		}),
	})
	log.Printf("HTTP/2 connection ended")
}
