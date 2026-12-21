// Overlay this test into the baseline package; never modify the reference tree.
package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/xtls/xray-core/common/buf"
	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	dnsproto "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/signal"
	feature "github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

type fixtureClient struct {
	ips    []net.IP
	ttl    uint32
	err    error
	option feature.IPOption
}

func (*fixtureClient) Type() interface{} { return feature.ClientType() }
func (*fixtureClient) Start() error      { return nil }
func (*fixtureClient) Close() error      { return nil }
func (c *fixtureClient) LookupIP(_ string, option feature.IPOption) ([]net.IP, uint32, error) {
	c.option = option
	return c.ips, c.ttl, c.err
}

type fixtureWriter struct{ message []byte }

func (w *fixtureWriter) WriteMessage(b *buf.Buffer) error {
	w.message = append([]byte{}, b.Bytes()...)
	b.Release()
	return nil
}
func fixtureWire(domain string, qtype uint16) []byte {
	msg := new(mdns.Msg)
	msg.Id = 0x1234
	msg.Question = []mdns.Question{{Name: domain, Qtype: qtype, Qclass: mdns.ClassINET}}
	wire, err := msg.Pack()
	if err != nil {
		panic(err)
	}
	return wire
}
func TestXrayRustProxyDNSFixtures(t *testing.T) {
	type queryRow struct {
		Name   string `json:"name"`
		Wire   string `json:"wire"`
		OK     bool   `json:"ok"`
		ID     uint16 `json:"id"`
		Type   uint16 `json:"qtype"`
		Domain string `json:"domain"`
	}
	queries := []queryRow{}
	addQuery := func(name string, wire []byte) {
		id, qtype, domain, ok := parseQuery(wire)
		queries = append(queries, queryRow{name, hex.EncodeToString(wire), ok, id, uint16(qtype), domain})
	}
	valid := fixtureWire("MiXeD.example.", 1)
	addQuery("valid", valid)
	for i := 0; i < len(valid); i++ {
		addQuery("prefix", valid[:i])
	}
	for _, qtype := range []uint16{0, 1, 15, 28, 65, 65535} {
		addQuery("qtype", fixtureWire("example.test.", qtype))
	}
	for _, domain := range []string{".", "a.", "é.example.", "a-b.example.", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61) + "."} {
		addQuery("domain", fixtureWire(domain, 1))
	}
	mutated := append([]byte{}, valid...)
	mutated[2] = 0xff
	mutated[3] = 0xff
	addQuery("all-flags", mutated)
	mutated = append([]byte{}, valid...)
	mutated[len(mutated)-2] = 0
	mutated[len(mutated)-1] = 3
	addQuery("non-IN-class", mutated)
	mutated = append([]byte{}, valid...)
	mutated[5] = 2
	addQuery("missing-second-question", mutated)
	mutated = append([]byte{}, valid...)
	mutated[7] = 1
	addQuery("missing-answer", mutated)
	mutated = append([]byte{}, valid...)
	mutated[5] = 0
	addQuery("no-question", mutated)
	mutated = append([]byte{}, valid...)
	mutated[13] = '.'
	addQuery("dot-in-label", mutated)
	mutated = append([]byte{}, valid...)
	mutated[13] = 255
	addQuery("invalid-utf8", mutated)
	header := make([]byte, 12)
	header[0] = 0x12
	header[1] = 0x34
	header[5] = 1
	addQuery("pointer-to-root", append(append([]byte{}, header...), 0xc0, 2, 0, 1, 0, 1))
	addQuery("pointer-loop", append(append([]byte{}, header...), 0xc0, 12, 0, 1, 0, 1))
	addQuery("pointer-oob", append(append([]byte{}, header...), 0xff, 255, 0, 1, 0, 1))
	addQuery("reserved-label", append(append([]byte{}, header...), 0x40, 0, 0, 1, 0, 1))
	type responseRow struct {
		Query  string   `json:"query"`
		State  string   `json:"state"`
		TTL    uint32   `json:"ttl"`
		IPs    []string `json:"ips"`
		Wire   string   `json:"wire"`
		Closed bool     `json:"closed"`
		V4     bool     `json:"v4"`
		V6     bool     `json:"v6"`
		Fake   bool     `json:"fake"`
	}
	responses := []responseRow{}
	appendResponse := func(domain string, qtype uint16, ttl uint32, state string) {
		client := &fixtureClient{ttl: ttl}
		h := &Handler{client: client}
		writer := new(fixtureWriter)
		row := responseRow{Query: hex.EncodeToString(fixtureWire(domain, qtype)), State: state, TTL: ttl, IPs: []string{}}
		switch state {
		case "ips", "rcode-ips":
			client.ips = []net.IP{net.ParseIP("192.0.2.8"), net.ParseIP("2001:db8::8"), net.ParseIP("::ffff:192.0.2.9")}
		case "oversize":
			for i := 0; i < 600; i++ {
				client.ips = append(client.ips, net.ParseIP("192.0.2.8"))
			}
		}
		switch state {
		case "empty":
			client.err = feature.ErrEmptyResponse
		case "rcode3", "rcode-ips":
			client.err = feature.RCodeError(3)
		case "wrap3":
			client.err = xerrors.New("wrapper").Base(feature.RCodeError(3))
		case "wrapempty":
			client.err = xerrors.New("wrapper").Base(feature.ErrEmptyResponse)
		case "multi3":
			client.err = xerrors.Combine(feature.RCodeError(3), feature.RCodeError(3))
		case "timeout":
			client.err = context.DeadlineExceeded
		}
		var closed atomic.Bool
		timer := signal.CancelAfterInactivity(context.Background(), func() { closed.Store(true) }, time.Hour)
		h.handleIPQuery(0x1234, dnsmessage.Type(qtype), domain, writer, timer)
		row.Closed = closed.Load()
		timer.SetTimeout(0)
		for _, ip := range client.ips {
			row.IPs = append(row.IPs, ip.String())
		}
		row.Wire = hex.EncodeToString(writer.message)
		row.V4 = client.option.IPv4Enable
		row.V6 = client.option.IPv6Enable
		row.Fake = client.option.FakeEnable
		responses = append(responses, row)
	}
	for _, qtype := range []uint16{1, 28} {
		for _, domain := range []string{"example.test.", "MiXeD.Example.", "a.", "."} {
			for _, ttl := range []uint32{0, 1, 37, 4294967295} {
				for _, state := range []string{"ips", "empty", "nil", "rcode3", "wrap3", "wrapempty", "multi3", "timeout", "rcode-ips"} {
					appendResponse(domain, qtype, ttl, state)
				}
			}
		}
	}
	for _, qtype := range []uint16{1, 28} {
		appendResponse("large.test.", qtype, 37, "oversize")
	}
	type rejectRow struct {
		Query string `json:"query"`
		RCode uint16 `json:"rcode"`
		Wire  string `json:"wire"`
		Error string `json:"error"`
	}
	rejects := []rejectRow{}
	for _, domain := range []string{"example.test.", "MiXeD.Example.", "."} {
		for _, qtype := range []uint16{0, 15, 65, 65535} {
			for _, rcode := range []uint16{0, 3, 5, 16, 65535} {
				writer := new(fixtureWriter)
				h := new(Handler)
				err := h.rejectNonIPQuery(0x1234, dnsmessage.Type(qtype), domain, writer, dnsmessage.RCode(rcode))
				row := rejectRow{Query: hex.EncodeToString(fixtureWire(domain, qtype)), RCode: rcode, Wire: hex.EncodeToString(writer.message)}
				if err != nil {
					row.Error = err.Error()
				}
				rejects = append(rejects, row)
			}
		}
	}
	type ioRow struct {
		Wire    string `json:"wire"`
		Lengths []int  `json:"lengths"`
		Error   string `json:"error"`
	}
	frames := []ioRow{}
	for _, lengths := range [][]int{{}, {0}, {1}, {8192}, {8193}, {65535}, {0, 1, 2, 3}, {8192, 0, 1}} {
		var input []byte
		for _, length := range lengths {
			input = binary.BigEndian.AppendUint16(input, uint16(length))
			input = append(input, bytes.Repeat([]byte{0x5a}, length)...)
		}
		for _, cut := range []int{0, 1, 2} {
			if cut > len(input) {
				continue
			}
			wire := input[:len(input)-cut]
			reader := dnsproto.NewTCPReader(buf.NewReader(bytes.NewReader(wire)))
			row := ioRow{Wire: hex.EncodeToString(wire), Lengths: []int{}}
			for {
				message, err := reader.ReadMessage()
				if err != nil {
					row.Error = err.Error()
					break
				}
				row.Lengths = append(row.Lengths, int(message.Len()))
				message.Release()
			}
			frames = append(frames, row)
		}
	}
	// The baseline writer ignores empty messages, and keeps all nonempty bytes.
	writerData := new(bytes.Buffer)
	writer := &dnsproto.TCPWriter{Writer: buf.NewWriter(writerData)}
	for _, message := range [][]byte{{}, []byte("one"), {}, []byte("two")} {
		if err := writer.WriteMessage(buf.FromBytes(message)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := dnsproto.NewTCPReader(buf.NewReader(bytes.NewReader(nil))).ReadMessage(); err != io.EOF {
		t.Fatal(err)
	}
	path := os.Getenv("XRAY_PROXY_DNS_FIXTURE")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(map[string]any{"queries": queries, "responses": responses, "rejects": rejects, "frames": frames, "writer": hex.EncodeToString(writerData.Bytes())}); err != nil {
		t.Fatal(err)
	}
}
