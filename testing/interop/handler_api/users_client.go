// Official generated Go gRPC client over stdio, for socket-free Rust interop.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	command "github.com/xtls/xray-core/app/proxyman/command"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type stdio struct {
	io.Reader
	io.Writer
}

func (stdio) Close() error                     { return nil }
func (stdio) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (stdio) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (stdio) SetDeadline(time.Time) error      { return nil }
func (stdio) SetReadDeadline(time.Time) error  { return nil }
func (stdio) SetWriteDeadline(time.Time) error { return nil }
func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := grpc.NewClient("passthrough:///stdio", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return stdio{os.Stdin, os.Stdout}, nil }))
	must(err)
	defer conn.Close()
	client := command.NewHandlerServiceClient(conn)
	for i, cipher := range []shadowsocks.CipherType{5, 6, 7, 8} {
		u := &protocol.User{Email: fmt.Sprintf("User%d", i), Level: uint32(i + 1), Account: serial.ToTypedMessage(&shadowsocks.Account{Password: "p", CipherType: cipher, IvCheck: true})}
		_, err = client.AlterInbound(ctx, &command.AlterInboundRequest{Tag: "ss", Operation: serial.ToTypedMessage(&command.AddUserOperation{User: u})})
		must(err)
		got, err := client.GetInboundUsers(ctx, &command.GetInboundUserRequest{Tag: "ss", Email: fmt.Sprintf("USER%d", i)})
		must(err)
		u.Account = serial.ToTypedMessage(&shadowsocks.Account{Password: "p", CipherType: cipher})
		if len(got.Users) != 1 || !proto.Equal(got.Users[0], u) {
			panic("canonical user mismatch")
		}
	}
	count, err := client.GetInboundUsersCount(ctx, &command.GetInboundUserRequest{Tag: "ss", Email: "ignored"})
	must(err)
	if count.Count != 4 {
		panic("count mismatch")
	}
	missing, err := client.GetInboundUsers(ctx, &command.GetInboundUserRequest{Tag: "ss", Email: "missing"})
	must(err)
	if len(missing.Users) != 1 || !proto.Equal(missing.Users[0], &protocol.User{}) {
		panic("missing email wire mismatch")
	}
	_, err = client.AlterInbound(ctx, &command.AlterInboundRequest{Tag: "ss", Operation: serial.ToTypedMessage(&command.RemoveUserOperation{Email: "USER1"})})
	must(err)
	all, err := client.GetInboundUsers(ctx, &command.GetInboundUserRequest{Tag: "ss"})
	must(err)
	if len(all.Users) != 3 || all.Users[1].Email != "User3" {
		panic("swap-remove mismatch")
	}
	// Official generated bindings also accept the compatibility service name.
	count = &command.GetInboundUsersCountResponse{}
	must(conn.Invoke(ctx, "/v2ray.core.app.proxyman.command.HandlerService/GetInboundUsersCount", &command.GetInboundUserRequest{Tag: "ss"}, count))
	if count.Count != 3 {
		panic("alias count mismatch")
	}
	for _, operation := range []*serial.TypedMessage{
		serial.ToTypedMessage(&command.AddUserOperation{}),
		serial.ToTypedMessage(&command.RemoveUserOperation{Email: "absent"}),
		{Type: "xray.app.proxyman.command.AddUserOperation", Value: []byte{0xff}},
	} {
		_, err = client.AlterInbound(ctx, &command.AlterInboundRequest{Tag: "ss", Operation: operation})
		if status.Code(err) != codes.Unknown {
			panic(fmt.Sprintf("expected Unknown rejection, got %v", err))
		}
	}
	fmt.Fprintln(os.Stderr, "official Go user RPC interop passed")
}
