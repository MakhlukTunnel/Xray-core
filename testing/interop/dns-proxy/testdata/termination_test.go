// Read-only overlay: exercise the baseline's actual Process/task/timer lifecycle.
package dns

import (
	"bytes"
	"context"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type terminationConn struct {
	net.Conn // Address/deadline methods are unused by Process.
	input    *bytes.Reader
	ready    chan struct{}
	closed   chan struct{}
	written  sync.Once
	finished sync.Once
}

func (c *terminationConn) Read(p []byte) (int, error) {
	select {
	case <-c.ready:
	case <-c.closed:
		return 0, io.EOF
	}
	return c.input.Read(p)
}
func (c *terminationConn) Write(p []byte) (int, error) {
	c.written.Do(func() { close(c.ready) })
	return len(p), nil
}
func (c *terminationConn) Close() error {
	c.finished.Do(func() { close(c.closed) })
	return nil
}

type terminationDialer struct{ conn *terminationConn }

func (d terminationDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	return d.conn, nil
}
func (terminationDialer) DestIpAddress() net.IP                                 { return nil }
func (terminationDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

func TestXrayRustDNSUpstreamTermination(t *testing.T) {
	for name, wire := range map[string][]byte{
		"eof": {}, "partial-prefix": {0}, "partial-body": {0, 4, 1}, "oversize": {0x20, 1},
	} {
		t.Run(name, func(t *testing.T) {
			conn := &terminationConn{input: bytes.NewReader(wire), ready: make(chan struct{}), closed: make(chan struct{})}
			defer conn.Close()
			request, input := pipe.New()
			output, response := pipe.New()
			defer request.Interrupt()
			defer output.Interrupt()
			h := &Handler{timeout: time.Hour, rules: []*DNSRule{{action: RuleAction_Direct}}}
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 53)}})
			done := make(chan error, 1)
			go func() {
				done <- h.Process(ctx, &transport.Link{Reader: request, Writer: response}, terminationDialer{conn})
			}()
			query := fixtureWire("direct.example.", 65)
			framed := append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
			if err := input.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(framed)}); err != nil {
				t.Fatal(err)
			}
			// Keep input open: completion must come from the upstream response task.
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("blocked request should be cancelled by response completion")
				}
				t.Logf("Process cause: %v", xerrors.Cause(err))
			case <-time.After(2 * time.Second):
				t.Fatal("Process retained blocked request after upstream termination")
			}
			select {
			case <-conn.closed:
			default:
				t.Fatal("Process did not close upstream")
			}
		})
	}
}
