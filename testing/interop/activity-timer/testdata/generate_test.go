package signal_test

import (
	"context"
	"encoding/json"
	"github.com/xtls/xray-core/common/signal"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type timerEvent struct {
	Op     string `json:"op"`
	Millis int64  `json:"millis"`
	Count  int32  `json:"count"`
}
type timerTrace struct {
	Name    string       `json:"name"`
	Timeout int64        `json:"timeout"`
	Events  []timerEvent `json:"events"`
}

func TestRustActivityTimerFixture(t *testing.T) {
	traces := []timerTrace{
		{"idle", 60, []timerEvent{{Op: "wait", Millis: 60}, {Op: "wait", Millis: 120}}},
		{"interval_token", 60, []timerEvent{{Op: "wait", Millis: 10}, {Op: "update"}, {Op: "wait", Millis: 50}, {Op: "wait", Millis: 50}, {Op: "wait", Millis: 10}}},
		{"coalesced", 60, []timerEvent{{Op: "update_many"}, {Op: "wait", Millis: 60}, {Op: "wait", Millis: 60}}},
		{"set_preserves_token", 60, []timerEvent{{Op: "wait", Millis: 10}, {Op: "update"}, {Op: "set", Millis: 5}, {Op: "wait", Millis: 5}, {Op: "wait", Millis: 5}}},
		{"set_restarts_check", 60, []timerEvent{{Op: "wait", Millis: 30}, {Op: "set", Millis: 10}, {Op: "wait", Millis: 10}, {Op: "set", Millis: 100}, {Op: "update"}, {Op: "wait", Millis: 200}}},
		{"zero_initial", 0, []timerEvent{{Op: "set", Millis: 60}, {Op: "set"}, {Op: "wait", Millis: 120}}},
		{"zero_finishes", 60, []timerEvent{{Op: "update"}, {Op: "set"}, {Op: "set", Millis: 100}, {Op: "wait", Millis: 200}}},
		{"drop_handle", 60, []timerEvent{{Op: "drop"}, {Op: "wait", Millis: 60}}},
	}
	for i := range traces {
		row := &traces[i]
		synctest.Test(t, func(t *testing.T) {
			var count atomic.Int32
			timer := signal.CancelAfterInactivity(context.Background(), func() { count.Add(1) }, time.Duration(row.Timeout)*time.Millisecond)
			for j := range row.Events {
				e := &row.Events[j]
				switch e.Op {
				case "wait":
					time.Sleep(time.Duration(e.Millis) * time.Millisecond)
				case "update":
					timer.Update()
				case "update_many":
					for k := 0; k < 256; k++ {
						timer.Update()
					}
				case "set":
					timer.SetTimeout(time.Duration(e.Millis) * time.Millisecond)
				case "drop":
					timer = nil
					runtime.GC()
				}
				synctest.Wait()
				e.Count = count.Load()
			}
			runtime.KeepAlive(timer)
		})
	}
	data, err := json.MarshalIndent(traces, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(os.Getenv("XRAY_TIMER_FIXTURE"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
