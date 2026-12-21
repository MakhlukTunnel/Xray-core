// Run individually from the read-only primary Go module.
package main

import (
	"context"
	"encoding/json"
	appstats "github.com/xtls/xray-core/app/stats"
	featurestats "github.com/xtls/xray-core/features/stats"
	"io"
	"os"
	"sort"
	"sync"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func read(ch <-chan interface{}) interface{} {
	select {
	case v, ok := <-ch:
		if !ok {
			return "closed"
		}
		return v
	case <-time.After(time.Second):
		panic("receive timeout")
	}
}
func main() {
	// Suppress primary debug logging while retaining original stdout for JSON.
	output := os.Stdout
	muted, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	must(err)
	os.Stdout = muted
	defer func() { os.Stdout = output; muted.Close() }()
	result := map[string]interface{}{}
	m, err := appstats.NewManager(context.Background(), &appstats.Config{})
	must(err)
	first, err := m.RegisterChannel("first")
	must(err)
	result["before_start"] = first.(*appstats.Channel).Running()
	_, err = m.RegisterChannel("first")
	result["duplicate"] = err.Error()
	same, err := m.GetOrRegisterChannel("first")
	must(err)
	result["same_identity"] = first == same
	// Canonical registry channels have buffer 64 and nonblocking publication.
	sub, err := first.Subscribe()
	must(err)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 64; i++ {
		first.Publish(cancelled, i)
	}
	must(m.Start())
	result["first_started"] = first.(*appstats.Channel).Running()
	values := []interface{}{}
	for i := 0; i < 64; i++ {
		values = append(values, read(sub))
	}
	result["queued_64"] = values
	second, err := m.RegisterChannel("second")
	must(err)
	result["register_while_running"] = second.(*appstats.Channel).Running()
	third, err := m.GetOrRegisterChannel("third")
	must(err)
	result["get_or_register_while_running"] = third.(*appstats.Channel).Running()
	empty, err := m.RegisterChannel("")
	must(err)
	result["empty_name_accepted"] = empty != nil
	counter, err := m.RegisterCounter("keep")
	must(err)
	counter.Add(7)
	active, err := m.RegisterOnlineMap("active")
	must(err)
	active.AddIP("192.0.2.1")
	_, err = m.RegisterOnlineMap("inactive")
	must(err)
	users := m.GetAllOnlineUsers()
	sort.Strings(users)
	result["active_users_only"] = users
	must(m.UnregisterChannel("second"))
	must(m.UnregisterChannel("absent"))
	result["unregister_closes"] = []bool{m.GetChannel("second") == nil, !second.(*appstats.Channel).Running()}
	must(m.Close())
	result["manager_close"] = []interface{}{m.GetChannel("first") == nil, !first.(*appstats.Channel).Running(), m.GetOnlineMap("active") == nil, m.GetCounter("keep").Value(), read(sub)}
	after, err := m.RegisterChannel("after")
	must(err)
	result["register_after_close"] = after.(*appstats.Channel).Running()
	fresh, err := m.RegisterChannel("first")
	must(err)
	result["new_identity_after_close"] = first != fresh
	must(m.Start())
	result["restart"] = after.(*appstats.Channel).Running()
	must(m.Close())
	// Atomic GetOrRegister publishes a single object even under contention.
	concurrent, err := appstats.NewManager(context.Background(), &appstats.Config{})
	must(err)
	var wg sync.WaitGroup
	items := make(chan featurestats.Channel, 32)
	start := make(chan struct{})
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			c, e := concurrent.GetOrRegisterChannel("shared")
			must(e)
			items <- c
		}()
	}
	close(start)
	wg.Wait()
	close(items)
	var identity featurestats.Channel
	allSame := true
	for item := range items {
		if identity == nil {
			identity = item
		}
		allSame = allSame && identity == item
	}
	result["concurrent_single_identity"] = allSame
	must(concurrent.Close())
	noop := featurestats.NoopManager{}
	_, err = noop.RegisterChannel("unused")
	result["noop_register"] = err.Error()
	_, err = noop.GetOrRegisterChannel("unused")
	result["noop_get_or_register"] = err.Error()
	result["noop_lookup"] = noop.GetChannel("unused") == nil
	must(noop.UnregisterChannel("unused"))
	must(json.NewEncoder(io.Writer(output)).Encode(result))
}
