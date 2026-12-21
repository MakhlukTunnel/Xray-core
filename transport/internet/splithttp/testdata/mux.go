package main

import (
	"context"
	"encoding/json"
	xh "github.com/xtls/xray-core/transport/internet/splithttp"
	"os"
	"sync/atomic"
	"time"
)

type fake struct {
	closed atomic.Bool
	closes atomic.Int32
}

func (f *fake) IsClosed() bool { return f.closed.Load() }
func (f *fake) Close() error   { f.closes.Add(1); return nil }
func main() {
	results := map[string]any{}
	for _, name := range []string{"connections", "reuse", "concurrency", "default"} {
		cfg := xh.XmuxConfig{}
		switch name {
		case "connections":
			cfg.MaxConnections = &xh.RangeConfig{From: 4, To: 4}
		case "reuse":
			cfg.CMaxReuseTimes = &xh.RangeConfig{From: 2, To: 2}
		case "concurrency":
			cfg.MaxConcurrency = &xh.RangeConfig{From: 2, To: 2}
		}
		manager := xh.NewXmuxManager(cfg, func() xh.XmuxConn { return &fake{} })
		seen := map[*xh.XmuxClient]bool{}
		for i := 0; i < 64; i++ {
			c := manager.GetXmuxClient(context.Background())
			if name == "concurrency" || name == "default" {
				c.AddRunning()
			}
			seen[c] = true
		}
		results[name] = len(seen)
	}
	cfg := xh.XmuxConfig{MaxConnections: &xh.RangeConfig{From: 2, To: 2}}
	m := xh.NewXmuxManager(cfg, func() xh.XmuxConn { return &fake{} })
	empty := m.GetExistingXmuxClient(context.Background()) == nil
	c := m.GetXmuxClient(context.Background())
	same := true
	for i := 0; i < 4; i++ {
		same = same && m.GetExistingXmuxClient(context.Background()) == c
	}
	results["existing"] = []bool{empty, same}
	m = xh.NewXmuxManager(xh.XmuxConfig{}, func() xh.XmuxConn { return &fake{} })
	c = m.GetXmuxClient(context.Background())
	f := c.XmuxConn.(*fake)
	c.AddRunning()
	c.LeftRequests.Store(0)
	replacement := m.GetXmuxClient(context.Background())
	before := f.closes.Load()
	retired := c.NotUsed.Load()
	c.DoneRunning()
	after := f.closes.Load()
	results["retire"] = []any{replacement != c, retired, before, after}
	m = xh.NewXmuxManager(xh.XmuxConfig{}, func() xh.XmuxConn { return &fake{} })
	c = m.GetXmuxClient(context.Background())
	c.UnreusableAt = time.Now().Add(-time.Second)
	results["expiry"] = m.GetXmuxClient(context.Background()) != c
	json.NewEncoder(os.Stdout).Encode(results)
}
