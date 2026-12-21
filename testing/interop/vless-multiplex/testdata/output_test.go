package multiplex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type rustGatedWriter struct {
	entered chan struct{}
	release chan struct{}
	failure error
	wire    []byte
	calls   int
}

func (w *rustGatedWriter) WriteMultiBuffer(raw buf.MultiBuffer) error {
	defer buf.ReleaseMulti(raw)
	w.calls++
	for _, b := range raw {
		w.wire = append(w.wire, b.Bytes()...)
	}
	if w.calls == 1 {
		close(w.entered)
		<-w.release
	}
	return w.failure
}
func TestRustOutputFixture(t *testing.T) {
	rows := []map[string]any{}
	for _, failed := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			input, inputWriter := pipe.New(pipe.WithoutSizeLimit())
			physical := &rustGatedWriter{entered: make(chan struct{}), release: make(chan struct{})}
			sentinel := errors.New("injected direct output failure")
			if failed {
				physical.failure = sentinel
			}
			c := newCarrier(context.Background(), transport.Link{Reader: input, Writer: physical}, time.Minute, false)
			defer func() { c.Close(); inputWriter.Close() }()
			s := &Session{parent: c, ID: 7, phase: outputOpen, target: net.Destination{Network: net.Network_TCP}}
			c.Lock()
			c.admitLocked(s)
			c.Unlock()
			done := make(chan error, 1)
			go func() { done <- s.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("reply"))}) }()
			<-physical.entered
			synctest.Wait()
			early := false
			select {
			case <-done:
				early = true
			default:
			}
			close(physical.release)
			err := <-done
			synctest.Wait()
			meta := FrameMetadata{}
			wire := &buf.BufferedReader{Reader: buf.NewReader(bytes.NewReader(physical.wire))}
			if err := meta.Unmarshal(wire, false); err != nil {
				t.Fatal(err)
			}
			data, readErr := readPacket(wire, net.Destination{})
			payload := data.String()
			buf.ReleaseMulti(data)
			if readErr != nil || payload != "reply" || early {
				t.Fatal("invalid direct output observation")
			}
			rows = append(rows, map[string]any{"failed": failed, "completedBeforeRelease": early, "returnedError": err != nil, "sameCause": err == sentinel, "carrierClosed": c.Closed(), "calls": physical.calls, "id": meta.SessionID, "status": meta.SessionStatus, "option": meta.Option, "payload": payload})
		})
	}
	// Local interruption queues End behind a physical DATA turn already in flight.
	synctest.Test(t, func(t *testing.T) {
		input, inputWriter := pipe.New(pipe.WithoutSizeLimit())
		physical := &rustGatedWriter{entered: make(chan struct{}), release: make(chan struct{})}
		c := newCarrier(context.Background(), transport.Link{Reader: input, Writer: physical}, time.Minute, false)
		defer func() { c.Close(); inputWriter.Close() }()
		s := &Session{parent: c, ID: 7, phase: outputOpen, target: net.Destination{Network: net.Network_TCP}}
		c.Lock()
		c.admitLocked(s)
		c.Unlock()
		done := make(chan error, 1)
		go func() { done <- s.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(bytes.Repeat([]byte{0xcd}, 1024))}) }()
		<-physical.entered
		s.Interrupt()
		before := physical.calls
		close(physical.release)
		err := <-done
		synctest.Wait()
		reader := &buf.BufferedReader{Reader: buf.NewReader(bytes.NewReader(physical.wire))}
		meta := FrameMetadata{}
		if err := meta.Unmarshal(reader, false); err != nil {
			t.Fatal(err)
		}
		data, readErr := readPacket(reader, net.Destination{})
		complete := readErr == nil && data.Len() == 1024
		for _, b := range data {
			complete = complete && bytes.Equal(b.Bytes(), bytes.Repeat([]byte{0xcd}, int(b.Len())))
		}
		buf.ReleaseMulti(data)
		end := FrameMetadata{}
		if err := end.Unmarshal(reader, false); err != nil {
			t.Fatal(err)
		}
		if !complete || before != 1 || physical.calls != 2 || end.SessionStatus != SessionStatusEnd {
			t.Fatal("interruption broke the admitted frame")
		}
		rows = append(rows, map[string]any{"case": "local-interrupt", "completePayload": complete, "callsBeforeRelease": before, "callsAfterRelease": physical.calls, "returnedError": err != nil, "carrierClosed": c.Closed(), "id": end.SessionID, "status": end.SessionStatus, "option": end.Option})
	})

	encoded, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_MUX_OUTPUT_FIXTURE"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
