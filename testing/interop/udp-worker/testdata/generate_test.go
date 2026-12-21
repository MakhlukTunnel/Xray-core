package inbound

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport/pipe"
)

type workerFixture struct {
	Queue   []int32    `json:"queue"`
	Packets []int32    `json:"packets"`
	Traffic [][2]int64 `json:"traffic"`
	Clean   []bool     `json:"clean"`
	Sweep   []bool     `json:"sweep"`
	Timer   []bool     `json:"timer"`
}

func TestRustUDPWorkerFixture(t *testing.T) {
	row := workerFixture{}
	key := connID{src: net.UDPDestination(net.LocalHostIP, 4567)}
	up, down := new(stats.Counter), new(stats.Counter)
	worker := &udpWorker{address: net.LocalHostIP, activeConn: make(map[connID]*udpConn), uplinkCounter: up, downlinkCounter: down}
	snapshot := func() { row.Traffic = append(row.Traffic, [2]int64{up.Value(), down.Value()}) }
	source, _ := worker.getConnection(key)
	for _, size := range []int{8192, 8192, 8192, 1} {
		b := buf.New()
		b.Write(make([]byte, size))
		if err := source.writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
		row.Queue = append(row.Queue, source.writer.(*pipe.Writer).Len())
	}
	snapshot()
	packets, err := source.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range packets {
		row.Packets = append(row.Packets, b.Len())
	}
	buf.ReleaseMulti(packets)
	snapshot()
	source.output = func(b []byte) (int, error) { return len(b), nil }
	if _, err := source.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	snapshot()
	source.output = func([]byte) (int, error) { return 0, io.ErrClosedPipe }
	if _, err := source.Write([]byte("failed")); err != io.ErrClosedPipe {
		t.Fatal(err)
	}
	snapshot()
	for _, seconds := range []int64{119, 120, 121} {
		atomic.StoreInt64(&source.lastActivityTime, time.Now().Unix()-seconds)
		worker.activeConn[key] = source
		// clean marks a retired udpConn inactive; each case needs a fresh done.
		if seconds == 121 {
			source.inactive = false
		}
		if err := worker.clean(); err != nil {
			t.Fatal(err)
		}
		row.Clean = append(row.Clean, worker.activeConn[key] != nil)
	}
	synctest.Test(t, func(t *testing.T) {
		w := &udpWorker{address: net.LocalHostIP, activeConn: make(map[connID]*udpConn)}
		c, _ := w.getConnection(key)
		checker := &task.Periodic{Interval: time.Minute, Execute: w.clean}
		if err := checker.Start(); err != nil {
			t.Fatal(err)
		}
		defer checker.Close()
		for i := 0; i < 3; i++ {
			time.Sleep(time.Minute)
			synctest.Wait()
			row.Sweep = append(row.Sweep, !c.done.Done())
		}
	})
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		timer := signal.CancelAfterInactivity(ctx, cancel, time.Minute)
		time.Sleep(10 * time.Second)
		timer.Update()
		time.Sleep(50 * time.Second)
		synctest.Wait()
		row.Timer = append(row.Timer, ctx.Err() != nil)
		time.Sleep(50 * time.Second)
		synctest.Wait()
		row.Timer = append(row.Timer, ctx.Err() != nil)
		time.Sleep(10 * time.Second)
		synctest.Wait()
		row.Timer = append(row.Timer, ctx.Err() != nil)
	})
	data, err := json.MarshalIndent(row, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_UDP_WORKER_FIXTURE"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
