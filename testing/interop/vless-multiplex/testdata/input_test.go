package multiplex

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type rustInputEvent struct {
	Op      string   `json:"op"`
	Data    string   `json:"data,omitempty"`
	Queued  int32    `json:"queued"`
	Results []string `json:"results"`
	Read    string   `json:"read,omitempty"`
	Error   string   `json:"error,omitempty"`
}
type rustInputTrace struct {
	Name   string           `json:"name"`
	Limit  int32            `json:"limit"`
	Events []rustInputEvent `json:"events"`
}

func rustInputError(err error) string {
	if err == nil {
		return "ok"
	}
	if err == io.EOF {
		return "eof"
	}
	if err == io.ErrClosedPipe {
		return "closed"
	}
	return err.Error()
}
func TestRustInputFixture(t *testing.T) {
	traces := []rustInputTrace{
		{"zero_limit_one_offer_then_wait", 0, []rustInputEvent{{Op: "offer", Data: "abc"}, {Op: "offer", Data: "def"}, {Op: "read"}, {Op: "read"}, {Op: "seal"}, {Op: "read"}}},
		{"equal_limit_allows_whole_offer", 4, []rustInputEvent{{Op: "offer", Data: "abcd"}, {Op: "offer", Data: "123456"}, {Op: "offer", Data: "z"}, {Op: "read"}, {Op: "read"}, {Op: "seal"}, {Op: "read"}}},
		{"negative_limit_unbounded", -1, []rustInputEvent{{Op: "offer", Data: "abcd"}, {Op: "offer", Data: "123456"}, {Op: "offer", Data: "z"}, {Op: "seal"}, {Op: "read"}, {Op: "read"}}},
		{"seal_preserves_queue_rejects_waiter", 0, []rustInputEvent{{Op: "offer", Data: "accepted"}, {Op: "offer", Data: "rejected"}, {Op: "seal"}, {Op: "read"}, {Op: "read"}}},
		{"interrupt_discards_queue_rejects_waiter", 0, []rustInputEvent{{Op: "offer", Data: "accepted"}, {Op: "offer", Data: "rejected"}, {Op: "interrupt"}, {Op: "read"}}},
	}
	for index := range traces {
		trace := &traces[index]
		synctest.Test(t, func(t *testing.T) {
			input, inputWriter := pipe.New(pipe.WithoutSizeLimit())
			output, outputWriter := pipe.New(pipe.WithoutSizeLimit())
			c := newCarrier(context.Background(), transport.Link{Reader: input, Writer: outputWriter}, time.Minute, false)
			defer func() { c.Close(); inputWriter.Close(); output.Interrupt() }()
			x := newInboundFlow(policy.ContextWithBufferPolicy(context.Background(), policy.Buffer{PerConnection: trace.Limit}), [8]byte{})
			s := &Session{parent: c, ID: 1, phase: outputOpen, flow: x}
			x.binding = s
			c.Lock()
			c.admitLocked(s)
			c.Unlock()
			completed := make(chan string, 32)
			results := []string{}
			for i := range trace.Events {
				event := &trace.Events[i]
				switch event.Op {
				case "offer":
					data := event.Data
					go func() {
						raw := buf.MultiBuffer{buf.FromBytes([]byte(data))}
						err := x.accept(raw, s)
						if err != nil {
							buf.ReleaseMulti(raw)
						}
						completed <- rustInputError(err)
					}()
				case "read":
					raw, err := x.ReadMultiBuffer()
					for _, b := range raw {
						event.Read += string(b.Bytes())
					}
					buf.ReleaseMulti(raw)
					event.Error = rustInputError(err)
				case "seal":
					s.Close()
				case "interrupt":
					x.Interrupt()
				default:
					t.Fatal("unknown operation")
				}
				synctest.Wait()
				draining := true
				for draining {
					select {
					case result := <-completed:
						results = append(results, result)
					default:
						draining = false
					}
				}
				event.Results = append([]string{}, results...)
				x.access.Lock()
				event.Queued = x.request.Len()
				x.access.Unlock()
			}
		})
	}
	encoded, err := json.MarshalIndent(traces, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_MUX_INPUT_FIXTURE"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
