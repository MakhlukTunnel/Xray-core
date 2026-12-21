package pipe

import (
	"encoding/json"
	"errors"
	"github.com/xtls/xray-core/common/buf"
	"io"
	"os"
	"testing"
	"time"
)

type fixtureStep struct {
	Result string `json:"result"`
	Data   string `json:"data"`
	Bytes  int32  `json:"bytes"`
	State  byte   `json:"state"`
}
type fixtureCase struct {
	Limit   int32         `json:"limit"`
	Discard bool          `json:"discard"`
	Actions []string      `json:"actions"`
	Steps   []fixtureStep `json:"steps"`
}

func TestXrayRustPipeFixtures(t *testing.T) {
	rows := []fixtureCase{}
	run := func(limit int32, discard bool, actions []string) {
		options := []Option{WithSizeLimit(limit)}
		if discard {
			options = append(options, DiscardOverflow())
		}
		r, w := New(options...)
		p := r.pipe
		row := fixtureCase{Limit: limit, Discard: discard, Actions: actions, Steps: []fixtureStep{}}
		for _, action := range actions {
			step := fixtureStep{}
			var err error
			switch action {
			case "w0", "w2", "w5":
				text := ""
				if action == "w2" {
					text = "ab"
				}
				if action == "w5" {
					text = "12345"
				}
				b := buf.New()
				b.WriteString(text)
				mb := buf.MultiBuffer{b}
				if !mb.IsEmpty() && p.getState(false) == errBufferFull && !discard {
					step.Result = "wait"
					buf.ReleaseMulti(mb)
				} else {
					err = w.WriteMultiBuffer(mb)
				}
			case "read":
				data, e := p.readMultiBufferInternal()
				err = e
				if data == nil && err == nil {
					step.Result = "wait"
				} else {
					step.Data = data.String()
				}
				buf.ReleaseMulti(data)
			case "close":
				err = w.Close()
			case "interrupt":
				r.Interrupt()
			}
			if err != nil {
				switch {
				case errors.Is(err, io.EOF):
					step.Result = "eof"
				case errors.Is(err, io.ErrClosedPipe):
					step.Result = "closed"
				default:
					t.Fatal(err)
				}
			} else if step.Result == "" {
				step.Result = "ok"
			}
			step.Bytes = p.Len()
			step.State = byte(p.state)
			row.Steps = append(row.Steps, step)
		}
		r.Interrupt()
		rows = append(rows, row)
	}
	actions := []string{"w0", "w2", "w5", "read", "close", "interrupt"}
	for _, limit := range []int32{-1, 0, 1, 4} {
		for _, discard := range []bool{false, true} {
			for _, a := range actions {
				for _, b := range actions {
					for _, c := range actions {
						run(limit, discard, []string{a, b, c})
					}
				}
			}
			for _, script := range [][]string{{"w2", "close", "interrupt", "read"}, {"w2", "w2", "w2", "read", "read"}, {"w2", "w5", "w2", "read"}, {"close", "interrupt", "w0", "read"}} {
				run(limit, discard, script)
			}
		}
	}
	data, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("XRAY_PIPE_FIXTURE"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestXrayRustPipeErrors(t *testing.T) {
	r, w := New()
	first := errors.New("first")
	second := errors.New("second")
	r.ReturnAnError(first)
	finished := make(chan struct{})
	go func() { r.ReturnAnError(second); close(finished) }()
	b := buf.New()
	b.WriteString("data first")
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatal(err)
	}
	data, err := r.ReadMultiBuffer()
	if err != nil || data.String() != "data first" {
		t.Fatalf("data/error priority %q %v", data.String(), err)
	}
	buf.ReleaseMulti(data)
	if _, err = r.ReadMultiBufferTimeout(time.Millisecond); !errors.Is(err, buf.ErrReadTimeout) {
		t.Fatalf("timeout consumed error: %v", err)
	}
	select {
	case <-finished:
		t.Fatal("second injection overwrote full slot")
	default:
	}
	if r.Recover() != first {
		t.Fatal("first slot changed")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("second injector did not resume")
	}
	if _, err = r.ReadMultiBuffer(); err != second {
		t.Fatalf("second slot %v", err)
	}
	if r.Recover() != nil {
		t.Fatal("error delivered twice")
	}
	w.Close()
	r.Interrupt()
	if _, err = r.ReadMultiBuffer(); err != io.EOF {
		t.Fatalf("interrupt changed drained close: %v", err)
	}
}
