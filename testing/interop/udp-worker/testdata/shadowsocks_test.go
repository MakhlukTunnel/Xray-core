package shadowsocks

import (
	"context"
	"encoding/json"
	stdnet "net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type rustFixtureConn struct {
	stdnet.Conn
	reader *pipe.Reader
}

func (c *rustFixtureConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return c.reader.ReadMultiBuffer()
}
func (c *rustFixtureConn) Write(b []byte) (int, error) { return len(b), nil }

type rustFixtureRay struct {
	target net.Destination
	email  string
	level  uint32
	up     *pipe.Reader
	down   *pipe.Writer
	link   *transport.Link
}
type rustFixtureDispatch struct{ rays []*rustFixtureRay }

func (d *rustFixtureDispatch) Type() interface{} { return routing.DispatcherType() }
func (d *rustFixtureDispatch) Start() error      { return nil }
func (d *rustFixtureDispatch) Close() error      { return nil }
func (d *rustFixtureDispatch) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	panic("unused")
}
func (d *rustFixtureDispatch) Dispatch(ctx context.Context, target net.Destination) (*transport.Link, error) {
	up, writer := pipe.New()
	reader, down := pipe.New()
	user := session.InboundFromContext(ctx).User
	link := &transport.Link{Reader: reader, Writer: writer}
	d.rays = append(d.rays, &rustFixtureRay{target: target, email: user.Email, level: user.Level, up: up, down: down, link: link})
	return link, nil
}

type rustFixtureLog struct{}

func (rustFixtureLog) Handle(log.Message) {}

func TestRustUDPSourceReopenFixture(t *testing.T) {
	log.RegisterHandler(rustFixtureLog{})
	synctest.Test(t, func(t *testing.T) {
		account := func(password string) protocol.Account {
			a, e := (&Account{Password: password, CipherType: CipherType_AES_128_GCM}).AsAccount()
			if e != nil {
				t.Fatal(e)
			}
			return a
		}
		first := &protocol.MemoryUser{Email: "first", Level: 7, Account: account("first")}
		second := &protocol.MemoryUser{Email: "second", Account: account("second")}
		validator := new(Validator)
		validator.Add(first)
		validator.Add(second)
		server := &Server{validator: validator}
		reader, writer := pipe.New()
		conn := &rustFixtureConn{reader: reader}
		dispatcher := new(rustFixtureDispatch)
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{})
		done := make(chan struct{})
		go func() { server.handleUDPPayload(ctx, conn, dispatcher); close(done) }()
		target := net.UDPDestination(net.LocalHostIP, 1111)
		other := net.UDPDestination(net.LocalHostIP, 2222)
		send := func(user *protocol.MemoryUser, dest net.Destination) {
			b, e := EncodeUDPPacket(&protocol.RequestHeader{Command: protocol.RequestCommandUDP, Address: dest.Address, Port: dest.Port, User: user}, []byte("packet"))
			if e != nil {
				t.Fatal(e)
			}
			if e = writer.WriteMultiBuffer(buf.MultiBuffer{b}); e != nil {
				t.Fatal(e)
			}
			synctest.Wait()
		}
		send(first, target)
		if len(dispatcher.rays) != 1 {
			t.Fatal("missing first ray")
		}
		data, e := dispatcher.rays[0].up.ReadMultiBuffer()
		if e != nil {
			t.Fatal(e)
		}
		buf.ReleaseMulti(data)
		time.Sleep(10 * time.Second)
		b := buf.New()
		b.WriteString("response")
		dispatcher.rays[0].down.WriteMultiBuffer(buf.MultiBuffer{b})
		synctest.Wait()
		time.Sleep(110 * time.Second)
		synctest.Wait()
		validator.Del("first")
		send(second, other)
		afterWrong := len(dispatcher.rays)
		send(first, other)
		rows := []map[string]interface{}{}
		for _, ray := range dispatcher.rays {
			rows = append(rows, map[string]interface{}{"port": ray.target.Port, "email": ray.email, "level": ray.level})
		}
		writer.Close()
		synctest.Wait()
		<-done
		output := map[string]interface{}{"after_wrong": afterWrong, "rays": rows}
		raw, e := json.MarshalIndent(output, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(os.Getenv("XRAY_UDP_REOPEN_FIXTURE"), append(raw, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	})
}
