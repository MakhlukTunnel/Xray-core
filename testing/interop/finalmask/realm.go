// Independent Go peer for realm finalmask interop.
// Build from the read-only baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-realm-go \
//	  ~/workspace/projects/xray-rs/testing/interop/finalmask/realm.go
//
// Modes:
//   server           signaling + STUN + Go realm server echo
//   signal           signaling + STUN only (Rust server registers)
//   client <sigPort> <stunPort>
//                    Go realm client: send hello-realm, expect echo
//
// The signaling server implements the realm HTTP API that
// realm.Client speaks (register/heartbeat/events/connect/
// connects/<nonce>), and the STUN responder answers binding
// requests with XOR-MAPPED-ADDRESS = source address.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask/realm"
)

const (
	token   = "tok123"
	realmID = "room1"
)

type session struct {
	addresses []string
	events    chan realm.PunchEvent
}

type signaling struct {
	mu       sync.Mutex
	sessions map[string]*session
	connects map[string]chan []string
	nextID   int
}

func newSignaling() *signaling {
	return &signaling{
		sessions: make(map[string]*session),
		connects: make(map[string]chan []string),
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, realm.ErrorResponse{Error: msg, Message: msg})
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func (s *signaling) handler(w http.ResponseWriter, r *http.Request) {
	// /v1/<realmID>[/<sub>...]
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "v1" || parts[1] != realmID {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	sub := strings.Join(parts[2:], "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case sub == "" && r.Method == http.MethodPost:
		if bearer(r) != token {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var req struct {
			Addresses []string `json:"addresses"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.nextID++
		sid := fmt.Sprintf("sess%d", s.nextID)
		s.sessions[sid] = &session{addresses: req.Addresses, events: make(chan realm.PunchEvent, 16)}
		writeJSON(w, http.StatusOK, realm.RegisterResponse{SessionID: sid, TTL: 30})
	case sub == "" && r.Method == http.MethodDelete:
		delete(s.sessions, bearer(r))
		w.WriteHeader(http.StatusNoContent)
	case sub == "heartbeat" && r.Method == http.MethodPost:
		sess, ok := s.sessions[bearer(r)]
		if !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var req realm.HeartbeatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Addresses) > 0 {
			sess.addresses = req.Addresses
		}
		writeJSON(w, http.StatusOK, realm.HeartbeatResponse{TTL: 30})
	case sub == "events" && r.Method == http.MethodGet:
		sess, ok := s.sessions[bearer(r)]
		if !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		// Release the lock while streaming.
		s.mu.Unlock()
		defer s.mu.Lock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		for {
			select {
			case ev := <-sess.events:
				data, _ := json.Marshal(ev)
				fmt.Fprintf(w, "event: punch\ndata: %s\n\n", data)
				if flusher != nil {
					flusher.Flush()
				}
			case <-r.Context().Done():
				return
			}
		}
	case sub == "connect" && r.Method == http.MethodPost:
		if bearer(r) != token {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		var req realm.ConnectRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad request")
			return
		}
		var sess *session
		for _, candidate := range s.sessions {
			sess = candidate
			break
		}
		if sess == nil {
			writeErr(w, http.StatusNotFound, "no session")
			return
		}
		waiter := make(chan []string, 1)
		s.connects[req.Nonce] = waiter
		sess.events <- realm.PunchEvent{Addresses: req.Addresses, PunchMetadata: req.PunchMetadata}
		// Release the lock while waiting for the connect response.
		s.mu.Unlock()
		var addresses []string
		select {
		case addresses = <-waiter:
		case <-time.After(10 * time.Second):
			s.mu.Lock()
			writeErr(w, http.StatusGatewayTimeout, "connect timeout")
			return
		}
		s.mu.Lock()
		delete(s.connects, req.Nonce)
		writeJSON(w, http.StatusOK, realm.ConnectResponse{Addresses: addresses, PunchMetadata: req.PunchMetadata})
	case strings.HasPrefix(sub, "connects/") && r.Method == http.MethodPost:
		if _, ok := s.sessions[bearer(r)]; !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		nonce := strings.TrimPrefix(sub, "connects/")
		var req struct {
			Addresses []string `json:"addresses"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if waiter, ok := s.connects[nonce]; ok {
			waiter <- req.Addresses
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		writeErr(w, http.StatusNotFound, "not found")
	}
}

func stunResponder(conn *net.UDPConn) {
	buf := make([]byte, 1500)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 20 {
			continue
		}
		// Binding success with XOR-MAPPED-ADDRESS = source.
		resp := make([]byte, 32)
		resp[0], resp[1] = 0x01, 0x01
		resp[2], resp[3] = 0, 12
		copy(resp[4:8], []byte{0x21, 0x12, 0xA4, 0x42})
		copy(resp[8:20], buf[8:20])
		resp[20], resp[21] = 0x00, 0x20
		resp[22], resp[23] = 0, 8
		resp[25] = 0x01
		port := uint16(addr.Port) ^ 0x2112
		resp[26], resp[27] = byte(port>>8), byte(port)
		ip := addr.IP.To4()
		if ip == nil {
			continue
		}
		cookie := []byte{0x21, 0x12, 0xA4, 0x42}
		for i := 0; i < 4; i++ {
			resp[28+i] = ip[i] ^ cookie[i]
		}
		_, _ = conn.WriteToUDP(resp, addr)
	}
}

func realmConfig(sigPort, stunPort int) *realm.Config {
	return &realm.Config{
		Scheme:      "http",
		Host:        "127.0.0.1",
		Port:        fmt.Sprint(sigPort),
		Token:       token,
		ID:          realmID,
		StunServers: []string{fmt.Sprintf("127.0.0.1:%d", stunPort)},
		IPMode:      "v4",
	}
}

func main() {
	mode := os.Args[1]
	if mode == "client" {
		var sigPort, stunPort int
		fmt.Sscan(os.Args[2], &sigPort)
		fmt.Sscan(os.Args[3], &stunPort)
		raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		conn, err := realmConfig(sigPort, stunPort).WrapPacketConnClient(raw, nil, nil)
		if err != nil {
			fmt.Println("FAIL client wrap:", err)
			os.Exit(1)
		}
		if _, err := conn.WriteTo([]byte("hello-realm"), nil); err != nil {
			fmt.Println("FAIL client write:", err)
			os.Exit(1)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 1500)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				fmt.Println("FAIL client read:", err)
				os.Exit(1)
			}
			// Skip late punch packets echoed as data.
			if string(buf[:n]) == "hello-realm" {
				break
			}
		}
		fmt.Println("OK")
		return
	}

	sig := newSignaling()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	go func() { _ = http.Serve(listener, http.HandlerFunc(sig.handler)) }()
	sigPort := listener.Addr().(*net.TCPAddr).Port

	stunConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		panic(err)
	}
	go stunResponder(stunConn)
	stunPort := stunConn.LocalAddr().(*net.UDPAddr).Port

	if mode == "server" {
		raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			panic(err)
		}
		conn, err := realmConfig(sigPort, stunPort).WrapPacketConnServer(raw, nil, nil)
		if err != nil {
			panic(err)
		}
		go func() {
			buf := make([]byte, 1500)
			for {
				n, addr, err := conn.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = conn.WriteTo(buf[:n], addr)
			}
		}()
	}
	if mode == "server" {
		// Wait until the Go realm server session is registered so
		// the first client connect does not race registration.
		for {
			sig.mu.Lock()
			registered := len(sig.sessions) > 0
			sig.mu.Unlock()
			if registered {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	fmt.Printf("READY %d %d\n", sigPort, stunPort)
	select {}
}
