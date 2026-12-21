package multiplex

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type rustFailureWriter struct {
	failure error
	calls   atomic.Int32
}

func (w *rustFailureWriter) WriteMultiBuffer(raw buf.MultiBuffer) error {
	buf.ReleaseMulti(raw)
	w.calls.Add(1)
	return w.failure
}

func TestRustFailureFixture(t *testing.T) {
	rows := []map[string]any{}
	// The closed destination fails the first offer. The real Go reader must
	// discard the remainder without treating the child error as a carrier error.
	for _, size := range []int{1, 8193, 65535} {
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		physical := &rustFailureWriter{}
		c := newCarrier(context.Background(), transport.Link{Reader: reader, Writer: physical}, time.Minute, false)
		rejected := &rustFailureWriter{failure: io.ErrClosedPipe}
		s := &Session{ID: 7, parent: c, target: net.TCPDestination(net.LocalHostIP, 80), output: rejected, phase: outputOpen}
		c.Lock()
		if !c.admitLocked(s) {
			t.Fatal("admission failed")
		}
		c.Unlock()
		wire := make([]byte, size+2)
		binary.BigEndian.PutUint16(wire, uint16(size))
		wire = append(wire, []byte("next frame")...)
		input := &buf.BufferedReader{Reader: buf.NewReader(bytes.NewReader(wire))}
		err := copyFramePayload(input, s, s.target)
		rest, readErr := io.ReadAll(input)
		if err != nil || readErr != nil || string(rest) != "next frame" || c.Closed() || rejected.calls.Load() != 1 {
			t.Fatalf("closed child: copy=%v read=%v rest=%q closed=%v offers=%d", err, readErr, rest, c.Closed(), rejected.calls.Load())
		}
		rows = append(rows, map[string]any{"case": "closed-child", "size": size, "carrierClosed": c.Closed(), "payloadError": err != nil, "remaining": string(rest), "offers": rejected.calls.Load()})
		c.Close()
		writer.Close()
	}
	// Both direct DATA and scheduled End failures must cancel a reader blocked
	// in an incomplete DATA frame. The dispatch callback returns nil, so this
	// is a physical write failure, not a dispatch-admission rejection.
	for _, data := range []bool{false, true} {
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		sentinel := errors.New("injected carrier write failure")
		physical := &rustFailureWriter{failure: sentinel}
		dispatch := func(_ context.Context, _ net.Destination, link *transport.Link) error {
			raw, err := link.Reader.ReadMultiBuffer()
			buf.ReleaseMulti(raw)
			if err != nil {
				return err
			}
			if data {
				_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("reply"))})
			} else {
				common.Close(link.Writer)
			}
			return nil
		}
		worker := NewServerWorker(context.Background(), dispatch, &transport.Link{Reader: reader, Writer: physical})
		frame := buf.New()
		meta := FrameMetadata{SessionID: 1, SessionStatus: SessionStatusNew, Option: OptionData, Target: net.TCPDestination(net.LocalHostIP, 80)}
		if err := meta.WriteTo(frame); err != nil {
			t.Fatal(err)
		}
		frame.Write([]byte{0, 100, 'a'}) // withhold 99 payload bytes
		if err := writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-worker.WaitClosed():
		case <-time.After(3 * time.Second):
			t.Fatal("physical write error did not cancel pending input")
		}
		if worker.Err() != sentinel || physical.calls.Load() != 1 {
			t.Fatalf("write failure cause=%v calls=%d", worker.Err(), physical.calls.Load())
		}
		rows = append(rows, map[string]any{"case": "physical-write", "responseData": data, "carrierClosed": worker.Closed(), "sameCause": worker.Err() == sentinel, "attempts": physical.calls.Load()})
		worker.Close()
		writer.Close()
	}
	// Rejection of dispatch admission is carrier-fatal. Once accepted, a
	// backend failure uses Interrupt on its output and leaves siblings alive.
	for _, reject := range []bool{false, true} {
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		output, outputWriter := pipe.New(pipe.WithoutSizeLimit())
		firstStarted := make(chan struct{})
		sentinel := errors.New("injected admission rejection")
		dispatch := func(_ context.Context, dest net.Destination, link *transport.Link) error {
			if dest.Port == 1 {
				close(firstStarted)
				return nil
			}
			if reject {
				return sentinel
			}
			raw, err := link.Reader.ReadMultiBuffer()
			if err != nil {
				return err
			}
			if dest.Port == 2 {
				buf.ReleaseMulti(raw)
				common.Interrupt(link.Writer)
			} else if err := link.Writer.WriteMultiBuffer(raw); err != nil {
				return err
			}
			return nil
		}
		worker := NewServerWorker(context.Background(), dispatch, &transport.Link{Reader: reader, Writer: outputWriter})
		send := func(id uint16, port net.Port, data bool) {
			frame := buf.New()
			meta := FrameMetadata{SessionID: id, SessionStatus: SessionStatusNew, Target: net.TCPDestination(net.LocalHostIP, port)}
			if data {
				meta.Option = OptionData
			}
			if err := meta.WriteTo(frame); err != nil {
				t.Fatal(err)
			}
			if data {
				frame.Write([]byte{0, 100, 'a'})
			}
			if err := writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
				t.Fatal(err)
			}
		}
		send(1, 1, false)
		select {
		case <-firstStarted:
		case <-time.After(3 * time.Second):
			t.Fatal("first child not dispatched")
		}
		send(2, 2, true)
		if reject {
			select {
			case <-worker.WaitClosed():
			case <-time.After(3 * time.Second):
				t.Fatal("admission rejection did not close worker")
			}
			if worker.Err() != sentinel {
				t.Fatalf("lost rejection cause: %v", worker.Err())
			}
			rows = append(rows, map[string]any{"case": "dispatch-admission", "carrierClosed": worker.Closed(), "sameCause": worker.Err() == sentinel})
		} else {
			readFrame := func() FrameMetadata {
				raw, err := output.ReadMultiBufferTimeout(3 * time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer buf.ReleaseMulti(raw)
				var meta FrameMetadata
				wire := make([]byte, raw.Len())
				raw.Copy(wire)
				if err := meta.Unmarshal(bytes.NewReader(wire), false); err != nil {
					t.Fatal(err)
				}
				return meta
			}
			end := readFrame()
			if end.SessionID != 2 || end.SessionStatus != SessionStatusEnd || end.Option != OptionError || worker.Closed() {
				t.Fatalf("backend end: %+v, closed=%v", end, worker.Closed())
			}
			if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(make([]byte, 99))}); err != nil {
				t.Fatal(err)
			}
			send(3, 3, true)
			reply := readFrame()
			if reply.SessionID != 3 || reply.SessionStatus != SessionStatusKeep {
				t.Fatalf("next child: %+v", reply)
			}
			rows = append(rows, map[string]any{"case": "accepted-backend", "carrierClosed": worker.Closed(), "endOption": byte(end.Option), "nextChild": reply.SessionID})
		}
		worker.Close()
		writer.Close()
	}

	// Local response Close seals input and sends End before the dispatch
	// function returns. A later interrupt cannot change that End or a reused ID.
	{
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		output, outputWriter := pipe.New(pipe.WithoutSizeLimit())
		inputEnded, releaseOld, oldDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
		dispatch := func(_ context.Context, dest net.Destination, link *transport.Link) error {
			if dest.Port == 1 {
				raw, err := link.Reader.ReadMultiBuffer()
				buf.ReleaseMulti(raw)
				if err != nil {
					return err
				}
				if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("last response"))}); err != nil {
					return err
				}
				common.Close(link.Writer)
				for {
					raw, err := link.Reader.ReadMultiBuffer()
					buf.ReleaseMulti(raw)
					if err == io.EOF {
						break
					}
					if err != nil {
						return err
					}
				}
				close(inputEnded)
				<-releaseOld
				common.Interrupt(link.Writer)
				close(oldDone)
				return nil
			}
			for {
				raw, err := link.Reader.ReadMultiBuffer()
				if err != nil {
					buf.ReleaseMulti(raw)
					return nil
				}
				if err := link.Writer.WriteMultiBuffer(raw); err != nil {
					return nil
				}
			}
		}
		worker := NewServerWorker(context.Background(), dispatch, &transport.Link{Reader: reader, Writer: outputWriter})
		defer worker.Close()
		send := func(status SessionStatus, port net.Port, payload []byte, length uint16) {
			frame := buf.New()
			meta := FrameMetadata{SessionID: 7, SessionStatus: status, Option: OptionData, Target: net.TCPDestination(net.LocalHostIP, port)}
			if err := meta.WriteTo(frame); err != nil {
				t.Fatal(err)
			}
			var size [2]byte
			binary.BigEndian.PutUint16(size[:], length)
			frame.Write(size[:])
			frame.Write(payload)
			if err := writer.WriteMultiBuffer(buf.MultiBuffer{frame}); err != nil {
				t.Fatal(err)
			}
		}
		response := &buf.BufferedReader{Reader: output}
		read := func(status SessionStatus, expected string) FrameMetadata {
			var meta FrameMetadata
			if err := meta.Unmarshal(response, false); err != nil {
				t.Fatal(err)
			}
			if meta.SessionID != 7 || meta.SessionStatus != status {
				t.Fatalf("unexpected response: %+v", meta)
			}
			if meta.Option.Has(OptionData) {
				var length uint16
				if err := binary.Read(response, binary.BigEndian, &length); err != nil {
					t.Fatal(err)
				}
				payload := make([]byte, length)
				if _, err := io.ReadFull(response, payload); err != nil {
					t.Fatal(err)
				}
				if string(payload) != expected {
					t.Fatalf("payload=%q expected=%q", payload, expected)
				}
			}
			return meta
		}
		send(SessionStatusNew, 1, []byte{'a'}, 100)
		read(SessionStatusKeep, "last response")
		end := read(SessionStatusEnd, "")
		if end.Option != 0 {
			t.Fatalf("normal close option=%d", end.Option)
		}
		select {
		case <-inputEnded:
		case <-time.After(3 * time.Second):
			t.Fatal("response Close did not seal input")
		}
		if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(make([]byte, 99))}); err != nil {
			t.Fatal(err)
		}
		send(SessionStatusNew, 2, []byte("reused ID"), 9)
		read(SessionStatusKeep, "reused ID")
		close(releaseOld)
		select {
		case <-oldDone:
		case <-time.After(3 * time.Second):
			t.Fatal("old callback did not complete")
		}
		send(SessionStatusKeep, 2, []byte("after late error"), 16)
		read(SessionStatusKeep, "after late error")
		rows = append(rows, map[string]any{"case": "response-close", "endOption": byte(end.Option), "inputEOF": true, "reusedID": true, "carrierClosed": worker.Closed()})
		worker.Close()
		writer.Close()
	}
	output, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_MUX_FAILURE_FIXTURE"), append(output, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
