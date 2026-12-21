// Fake TLS server for the REALITY verify probe (increment 221).
//
// Mode "reality": reads the ClientHello, derives the REALITY
// auth key from the client's X25519 key share and the REALITY
// private key, builds a temp Ed25519 certificate whose
// signature is the valid HMAC-SHA512(authKey, pub) — then
// serves it while signing CertificateVerify with a *different*
// (ECDSA) key. A correct client (Go, and Rust after 221)
// rejects the handshake signature even though the temp cert
// itself verifies; a client that skips CertificateVerify
// verification accepts it as Verified.
//
// Mode "insecure": self-signed Ed25519 cert presented with a
// mismatched private key; prints "pin <sha256hex>" so clients
// can pin the leaf (pinnedPeerCertSha256, the allowInsecure
// replacement) and must still reject the bad CertificateVerify.
//
// Usage: fake_server <mode> <port> [reality-private-key-b64url]
package main

import (
	"crypto/ecdsa"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"
)

type prefixedConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixedConn) Read(b []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

func makeCert(pub any, priv any) []byte {
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "example.com"},
		DNSNames:              []string{"example.com"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		panic(err)
	}
	return der
}

// replaceSignature swaps the certificate signature BIT STRING
// content for sig, re-encoding the outer SEQUENCE.
func replaceSignature(der, sig []byte) []byte {
	var cert struct {
		TBS       asn1.RawValue
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		panic(err)
	}
	cert.Signature = asn1.BitString{Bytes: sig, BitLength: len(sig) * 8}
	out, err := asn1.Marshal(cert)
	if err != nil {
		panic(err)
	}
	return out
}

// parseClientHello extracts random and the X25519 key share.
func parseClientHello(record []byte) (random []byte, x25519Share []byte, err error) {
	if len(record) < 5 || record[0] != 0x16 {
		return nil, nil, fmt.Errorf("not a handshake record")
	}
	msg := record[5:]
	if len(msg) < 4 || msg[0] != 0x01 {
		return nil, nil, fmt.Errorf("not a ClientHello")
	}
	body := msg[4:]
	if len(body) < 34 {
		return nil, nil, fmt.Errorf("short ClientHello")
	}
	random = body[2:34]
	pos := 34
	if pos >= len(body) {
		return nil, nil, fmt.Errorf("short session id")
	}
	pos += 1 + int(body[pos]) // session_id
	if pos+2 > len(body) {
		return nil, nil, fmt.Errorf("short cipher suites")
	}
	pos += 2 + int(binary.BigEndian.Uint16(body[pos:]))
	if pos >= len(body) {
		return nil, nil, fmt.Errorf("short compression")
	}
	pos += 1 + int(body[pos])
	if pos+2 > len(body) {
		return nil, nil, fmt.Errorf("short extensions")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos:]))
	pos += 2
	end := pos + extLen
	if end > len(body) {
		end = len(body)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(body[pos:])
		l := int(binary.BigEndian.Uint16(body[pos+2:]))
		pos += 4
		if pos+l > end {
			break
		}
		ext := body[pos : pos+l]
		if extType == 0x0033 && len(ext) >= 2 {
			sp := 2
			for sp+4 <= len(ext) {
				group := binary.BigEndian.Uint16(ext[sp:])
				klen := int(binary.BigEndian.Uint16(ext[sp+2:]))
				sp += 4
				if sp+klen > len(ext) {
					break
				}
				if group == 0x001d && klen == 32 {
					x25519Share = ext[sp : sp+32]
				}
				sp += klen
			}
		}
		pos += l
	}
	if x25519Share == nil {
		return nil, nil, fmt.Errorf("no x25519 key share")
	}
	return random, x25519Share, nil
}

func serveReality(conn net.Conn, realityPriv []byte) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:]))
	record := make([]byte, 5+recLen)
	copy(record, hdr)
	if _, err := io.ReadFull(conn, record[5:]); err != nil {
		return
	}
	random, share, err := parseClientHello(record)
	if err != nil {
		fmt.Println("parse:", err)
		return
	}
	priv, err := ecdh.X25519().NewPrivateKey(realityPriv)
	if err != nil {
		panic(err)
	}
	pub, err := ecdh.X25519().NewPublicKey(share)
	if err != nil {
		panic(err)
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		panic(err)
	}
	authKey, err := hkdf.Key(sha256.New, shared, random[:20], "REALITY", 32)
	if err != nil {
		panic(err)
	}
	// Temp cert: Ed25519 subject key A, signature field is the
	// valid REALITY HMAC. It is signed (as a certificate) by an
	// ECDSA key B and served with B as the TLS private key, so
	// CertificateVerify uses ecdsa_secp256r1_sha256 (which the
	// Chrome fingerprint offers, unlike ed25519) but cannot
	// verify against the Ed25519 subject key.
	pubA, _, _ := ed25519.GenerateKey(rand.Reader)
	privB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der := makeCert(pubA, privB)
	mac := hmac.New(sha512.New, authKey)
	mac.Write(pubA)
	der = replaceSignature(der, mac.Sum(nil))
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  privB, // wrong key on purpose
		}},
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS13,
	}
	tlsConn := tls.Server(&prefixedConn{Conn: conn, prefix: record}, cfg)
	err = tlsConn.Handshake()
	fmt.Println("reality-copy handshake err:", err)
	if err == nil {
		io.Copy(tlsConn, tlsConn)
	}
}

var insecureDER []byte
var insecurePrivB ed25519.PrivateKey

func serveInsecure(conn net.Conn) {
	der := insecureDER
	privB := insecurePrivB
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  privB, // wrong key on purpose
		}},
		NextProtos: []string{"h2", "http/1.1"},
		MinVersion: tls.VersionTLS13,
	}
	tlsConn := tls.Server(conn, cfg)
	err := tlsConn.Handshake()
	fmt.Println("insecure-copy handshake err:", err)
	if err == nil {
		io.Copy(tlsConn, tlsConn)
	}
}

func main() {
	mode := os.Args[1]
	port := os.Args[2]
	var realityPriv []byte
	if mode == "reality" {
		var err error
		realityPriv, err = base64.RawURLEncoding.DecodeString(os.Args[3])
		if err != nil {
			panic(err)
		}
	}
	if mode == "insecure" {
		pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
		insecureDER = makeCert(pubA, privA)
		_, insecurePrivB, _ = ed25519.GenerateKey(rand.Reader)
		fmt.Printf("pin %x\n", sha256.Sum256(insecureDER))
	}
	listener, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		panic(err)
	}
	fmt.Println("listening", mode, port)
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(15 * time.Second))
			if mode == "reality" {
				serveReality(conn, realityPriv)
			} else {
				serveInsecure(conn)
			}
		}()
	}
}
