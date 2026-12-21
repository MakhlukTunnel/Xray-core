// Harness for the unchanged baseline noise.go (apart from package main).
package main

import (
    "bytes"
    "encoding/hex"
    "fmt"
    "io"
    "net"
    "os"
    "time"
)

const handshakeTimeout = 10 * time.Second
const payloadSize = 300_017

// deadlines are enforced by the Rust parent timeout and process kill-on-drop.
type stdioConn struct {}
func (stdioConn) Read(p []byte) (int, error) { return os.Stdin.Read(p) }
func (stdioConn) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (stdioConn) Close() error { return nil }
func (stdioConn) LocalAddr() net.Addr { return &net.TCPAddr{} }
func (stdioConn) RemoteAddr() net.Addr { return &net.TCPAddr{} }
func (stdioConn) SetDeadline(time.Time) error { return nil }
func (stdioConn) SetReadDeadline(time.Time) error { return nil }
func (stdioConn) SetWriteDeadline(time.Time) error { return nil }

func run() error {
    if len(os.Args) != 3 { return fmt.Errorf("usage: peer client|server keyhex") }
    key, err := hex.DecodeString(os.Args[2]); if err != nil { return err }
    initiator := os.Args[1] == "client"
    stream, err := handshakeNoise(stdioConn{}, key, initiator); if err != nil { return err }
    if !initiator {
        // Exercise legal tag-only frames: they must not appear as EOF to Rust.
        empty, err := stream.send.Encrypt(nil, nil, nil); if err != nil { return err }
        if err := writeNoiseFrame(stream.Conn, empty); err != nil { return err }
        _, err = io.Copy(stream, io.LimitReader(stream, payloadSize)); return err
    }
    payload := make([]byte, payloadSize)
    for i := range payload { payload[i] = byte(i * 37) }
    sent := make(chan error, 1)
    go func() { _, err := stream.Write(payload); sent <- err }()
    got := make([]byte, len(payload))
    if _, err := io.ReadFull(stream, got); err != nil { return err }
    if err := <-sent; err != nil { return err }
    if !bytes.Equal(payload, got) { return fmt.Errorf("payload differs") }
    return nil
}
func main() { if err := run(); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) } }
