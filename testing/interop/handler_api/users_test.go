// Overlay into app/proxyman/command: invoke actual private service methods and
// the real Shadowsocks user manager without changing the baseline checkout.
package command

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"google.golang.org/protobuf/proto"
)

type usersHandler struct{ proxy.Inbound }

func (*usersHandler) Tag() string                            { return "ss" }
func (*usersHandler) Start() error                           { return nil }
func (*usersHandler) Close() error                           { return nil }
func (*usersHandler) ReceiverSettings() *serial.TypedMessage { return nil }
func (*usersHandler) ProxySettings() *serial.TypedMessage    { return nil }
func (h *usersHandler) GetInbound() proxy.Inbound            { return h.Inbound }

type usersManager struct {
	inbound.Manager
	handler inbound.Handler
}

func (m usersManager) GetHandler(_ context.Context, tag string) (inbound.Handler, error) {
	if tag != "ss" {
		return nil, errors.New("missing handler")
	}
	return m.handler, nil
}
func TestXrayRustUserService(t *testing.T) {
	instance, err := core.New(&core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&policy.Config{})}})
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	server, err := shadowsocks.NewServer(ctx, &shadowsocks.ServerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	service := &handlerServer{ihm: usersManager{handler: &usersHandler{server}}}
	type row struct {
		Method   string `json:"method"`
		Request  string `json:"request"`
		Response string `json:"response"`
		Error    string `json:"error"`
	}
	rows := []row{}
	invoke := func(method string, request proto.Message) {
		wire, _ := proto.Marshal(request)
		r := row{Method: method, Request: hex.EncodeToString(wire)}
		var response proto.Message
		var err error
		switch method {
		case "AlterInbound":
			response, err = service.AlterInbound(ctx, request.(*AlterInboundRequest))
		case "GetInboundUsers":
			response, err = service.GetInboundUsers(ctx, request.(*GetInboundUserRequest))
		case "GetInboundUsersCount":
			response, err = service.GetInboundUsersCount(ctx, request.(*GetInboundUserRequest))
		}
		if err != nil {
			r.Error = err.Error()
		} else {
			out, e := proto.Marshal(response)
			if e != nil {
				t.Fatal(e)
			}
			r.Response = hex.EncodeToString(out)
		}
		rows = append(rows, r)
	}
	add := func(email, password string, cipher shadowsocks.CipherType, level uint32) {
		invoke("AlterInbound", &AlterInboundRequest{Tag: "ss", Operation: serial.ToTypedMessage(&AddUserOperation{User: &protocol.User{Email: email, Level: level, Account: serial.ToTypedMessage(&shadowsocks.Account{Password: password, CipherType: cipher, IvCheck: true})}})})
	}
	query := func(email string) { invoke("GetInboundUsers", &GetInboundUserRequest{Tag: "ss", Email: email}) }
	count := func() { invoke("GetInboundUsersCount", &GetInboundUserRequest{Tag: "ss", Email: "ignored"}) }
	remove := func(email string) {
		invoke("AlterInbound", &AlterInboundRequest{Tag: "ss", Operation: serial.ToTypedMessage(&RemoveUserOperation{Email: email})})
	}
	query("")
	query("missing")
	count()
	for i, cipher := range []shadowsocks.CipherType{5, 6, 7, 8} {
		add([]string{"A@example.com", "a@example.com", "Σ", "last"}[i], "p", cipher, uint32(i+1))
		query("")
		count()
	}
	query("a@EXAMPLE.com")
	query("ς")
	remove("a@EXAMPLE.com")
	query("")
	query("a@example.com")
	count()
	remove("")
	remove("missing")
	add("empty-password", "", 5, 0)
	query("empty-password")
	add("invalid-cipher", "p", 0, 0)
	query("")
	count()
	invoke("AlterInbound", &AlterInboundRequest{Tag: "ss", Operation: serial.ToTypedMessage(&AddUserOperation{})})
	invoke("AlterInbound", &AlterInboundRequest{Tag: "ss", Operation: serial.ToTypedMessage(&AddUserOperation{User: &protocol.User{Account: serial.ToTypedMessage(&Config{})}})})
	invoke("AlterInbound", &AlterInboundRequest{Tag: "missing", Operation: serial.ToTypedMessage(&RemoveUserOperation{Email: "a"})})
	invoke("AlterInbound", &AlterInboundRequest{Tag: "ss", Operation: &serial.TypedMessage{Type: "xray.app.proxyman.command.AddUserOperation", Value: []byte{0xff}}})
	invoke("AlterInbound", &AlterInboundRequest{Tag: "ss", Operation: serial.ToTypedMessage(&Config{})})
	invoke("GetInboundUsers", &GetInboundUserRequest{Tag: "missing"})
	invoke("GetInboundUsersCount", &GetInboundUserRequest{Tag: "missing"})
	data, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("XRAY_USER_SERVICE_FIXTURE"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
