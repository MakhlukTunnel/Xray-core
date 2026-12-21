package multiplex

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type rustIdleEvent struct {
	Op         string `json:"op"`
	Millis     int64  `json:"millis,omitempty"`
	ID         uint16 `json:"id,omitempty"`
	Repeat     int    `json:"repeat,omitempty"`
	Active     int    `json:"active"`
	Admissions uint16 `json:"admissions"`
	Closed     bool   `json:"closed"`
}
type rustIdleTrace struct {
	Name   string          `json:"name"`
	Events []rustIdleEvent `json:"events"`
}

func TestRustIdleFixture(t *testing.T) {
	traces := []rustIdleTrace{
		{"empty", []rustIdleEvent{{Op: "wait", Millis: 59999}, {Op: "wait", Millis: 1}}},
		{"completed_before_first_sample", []rustIdleEvent{{Op: "new", ID: 1}, {Op: "local_end", ID: 1}, {Op: "wait", Millis: 60000}, {Op: "wait", Millis: 60000}}},
		{"active_then_peer_end", []rustIdleEvent{{Op: "new", ID: 1}, {Op: "wait", Millis: 60000}, {Op: "wait", Millis: 60000}, {Op: "peer_end", ID: 1}, {Op: "wait", Millis: 60000}, {Op: "wait", Millis: 60000}}},
		{"admission_between_empty_samples", []rustIdleEvent{{Op: "new", ID: 1}, {Op: "local_end", ID: 1}, {Op: "wait", Millis: 60000}, {Op: "wait", Millis: 30000}, {Op: "new", ID: 2}, {Op: "local_end", ID: 2}, {Op: "wait", Millis: 30000}, {Op: "wait", Millis: 60000}}},
		{"replacement_counts_as_new_admission", []rustIdleEvent{{Op: "new", ID: 7}, {Op: "new", ID: 7}, {Op: "wait", Millis: 60000}, {Op: "peer_end", ID: 7}, {Op: "wait", Millis: 60000}, {Op: "wait", Millis: 60000}}},
		{"terminal_calls_are_idempotent", []rustIdleEvent{{Op: "new", ID: 1}, {Op: "local_end", ID: 1}, {Op: "local_end", ID: 1}, {Op: "peer_end", ID: 1}, {Op: "wait", Millis: 60000}, {Op: "wait", Millis: 60000}}},
		{"overlapping_children", []rustIdleEvent{{Op: "new", ID: 1}, {Op: "new", ID: 2}, {Op: "peer_end", ID: 1}, {Op: "wait", Millis: 60000}, {Op: "local_end", ID: 2}, {Op: "wait", Millis: 60000}, {Op: "wait", Millis: 60000}}},
		{"uint16_admission_wrap", []rustIdleEvent{{Op: "cycle", Repeat: 65536}, {Op: "wait", Millis: 60000}}},
	}
	for index := range traces {
		trace := &traces[index]
		synctest.Test(t, func(t *testing.T) {
			input, inputWriter := pipe.New(pipe.WithoutSizeLimit())
			output, outputWriter := pipe.New(pipe.WithoutSizeLimit())
			c := newCarrier(context.Background(), transport.Link{Reader: input, Writer: outputWriter}, time.Minute, false)
			routes := make(map[uint16]*Session)
			defer func() { c.Close(); inputWriter.Close(); output.Interrupt() }()
			admit := func(id uint16) *Session {
				if old := routes[id]; old != nil {
					old.abort()
				}
				s := &Session{parent: c, ID: id, phase: outputOpen}
				c.Lock()
				ok := c.admitLocked(s)
				c.Unlock()
				if !ok {
					t.Fatal("could not admit fixture child")
				}
				routes[id] = s
				return s
			}
			for i := range trace.Events {
				event := &trace.Events[i]
				switch event.Op {
				case "new":
					admit(event.ID)
				case "local_end":
					if s := routes[event.ID]; s != nil {
						s.Close()
					}
				case "peer_end":
					if s := routes[event.ID]; s != nil {
						s.abort()
					}
				case "cycle":
					for j := 0; j < event.Repeat; j++ {
						admit(1).abort()
					}
				case "wait":
					time.Sleep(time.Duration(event.Millis) * time.Millisecond)
				default:
					t.Fatal("unknown operation")
				}
				synctest.Wait()
				c.RLock()
				event.Active = c.active
				event.Admissions = c.count
				event.Closed = c.Closed()
				c.RUnlock()
			}
		})
	}
	encoded, err := json.MarshalIndent(traces, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_MUX_IDLE_FIXTURE"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
