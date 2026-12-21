// Run individually from the read-only primary Go module.
package main

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"sort"
	"sync"
	"time"

	appstats "github.com/xtls/xray-core/app/stats"
	featurestats "github.com/xtls/xray-core/features/stats"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	output := os.Stdout
	muted, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	must(err)
	os.Stdout = muted
	defer func() { os.Stdout = output; muted.Close() }()
	result := map[string]interface{}{}
	m, err := appstats.NewManager(context.Background(), &appstats.Config{})
	must(err)
	counter, err := m.RegisterCounter("bytes")
	must(err)
	result["counter_operations"] = []int64{counter.Value(), counter.Add(7), counter.Add(-2), counter.Set(11), counter.Value(), counter.Set(math.MaxInt64), counter.Add(1), counter.Add(-1)}
	_, err = m.RegisterCounter("bytes")
	result["counter_duplicate"] = err.Error()
	reused, err := m.GetOrRegisterCounter("bytes")
	must(err)
	result["counter_identity"] = counter == reused
	empty, err := m.RegisterCounter("")
	must(err)
	result["empty_counter"] = empty.Value()
	visits := 0
	m.VisitCounters(func(string, featurestats.Counter) bool { visits++; return false })
	result["counter_visitor_stop"] = visits
	var names []string
	m.VisitCounters(func(name string, _ featurestats.Counter) bool { names = append(names, name); return true })
	sort.Strings(names)
	result["counter_names"] = names
	must(m.UnregisterCounter("bytes"))
	must(m.UnregisterCounter("bytes"))
	fresh, err := m.GetOrRegisterCounter("bytes")
	must(err)
	result["counter_unregister"] = []interface{}{fresh != counter, fresh.Value(), counter.Value()}
	online, err := m.RegisterOnlineMap("user")
	must(err)
	_, err = m.RegisterOnlineMap("user")
	result["online_duplicate"] = err.Error()
	reusedMap, err := m.GetOrRegisterOnlineMap("user")
	must(err)
	result["online_identity"] = online == reusedMap
	_, err = m.RegisterOnlineMap("")
	must(err)
	result["empty_online"] = m.GetOnlineMap("") != nil
	before := time.Now().Unix()
	for _, ip := range []string{"127.0.0.1", "[::1]", "::1", "::ffff:127.0.0.1", "127.0.0.2", "", "not-an-ip", "192.0.2.1", "192.0.2.1"} {
		online.AddIP(ip)
	}
	var ips []string
	timestamps := true
	var stamp int64
	online.ForEach(func(ip string, seen int64) bool {
		ips = append(ips, ip)
		timestamps = timestamps && seen >= before && seen <= time.Now().Unix()
		if ip == "192.0.2.1" {
			stamp = seen
		}
		return true
	})
	sort.Strings(ips)
	result["online_ips"] = ips
	result["online_unix_timestamp"] = timestamps
	counts := []int{online.Count()}
	online.RemoveIP("192.0.2.1")
	counts = append(counts, online.Count())
	online.RemoveIP("192.0.2.1")
	counts = append(counts, online.Count())
	online.RemoveIP("absent")
	counts = append(counts, online.Count())
	online.AddIP("192.0.2.1")
	counts = append(counts, online.Count())
	result["online_refcounts"] = counts
	for time.Now().Unix() <= stamp {
		time.Sleep(time.Millisecond)
	}
	online.AddIP("192.0.2.1")
	refreshed := false
	online.ForEach(func(ip string, seen int64) bool {
		if ip == "192.0.2.1" {
			refreshed = seen > stamp
		}
		return true
	})
	result["online_refresh_timestamp"] = refreshed
	visits = 0
	online.ForEach(func(string, int64) bool {
		visits++
		if online.Count() != 6 {
			panic("Count under ForEach")
		}
		return false
	})
	result["online_visitor_stop"] = visits
	visits = 0
	m.VisitOnlineMaps(func(string, featurestats.OnlineMap) bool { visits++; return false })
	result["manager_online_visitor_stop"] = visits
	var users []string
	users = m.GetAllOnlineUsers()
	sort.Strings(users)
	result["active_users"] = users
	must(m.UnregisterOnlineMap("user"))
	must(m.UnregisterOnlineMap("user"))
	replacement, err := m.GetOrRegisterOnlineMap("user")
	must(err)
	result["online_unregister"] = []interface{}{replacement != online, replacement.Count(), online.Count()}

	// A counter visitor must exclude mutations of every manager map.
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		m.VisitCounters(func(string, featurestats.Counter) bool { close(started); <-release; return false })
		close(done)
	}()
	<-started
	attempted, mutated := make(chan struct{}), make(chan struct{})
	go func() { close(attempted); _, err := m.RegisterOnlineMap("locked"); must(err); close(mutated) }()
	<-attempted
	blocked := false
	select {
	case <-mutated:
	case <-time.After(25 * time.Millisecond):
		blocked = true
	}
	close(release)
	<-done
	<-mutated
	result["manager_visitor_holds_shared_lock"] = blocked
	entered, finish, visited := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		online.ForEach(func(string, int64) bool { close(entered); <-finish; return false })
		close(visited)
	}()
	<-entered
	attempted, mutated = make(chan struct{}), make(chan struct{})
	go func() { close(attempted); online.RemoveIP("not-an-ip"); close(mutated) }()
	<-attempted
	blocked = false
	select {
	case <-mutated:
	case <-time.After(25 * time.Millisecond):
		blocked = true
	}
	close(finish)
	<-visited
	<-mutated
	result["online_visitor_holds_lock"] = blocked

	var wg sync.WaitGroup
	counters := make([]featurestats.Counter, 32)
	maps := make([]featurestats.OnlineMap, 32)
	gate := make(chan struct{})
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-gate
			var err error
			counters[i], err = m.GetOrRegisterCounter("shared")
			must(err)
			maps[i], err = m.GetOrRegisterOnlineMap("shared")
			must(err)
			for j := 0; j < 100; j++ {
				counters[i].Add(1)
				maps[i].AddIP("198.51.100.1")
			}
		}(i)
	}
	close(gate)
	wg.Wait()
	same := true
	for i := range counters {
		same = same && counters[i] == counters[0] && maps[i] == maps[0]
	}
	result["concurrent_identity_and_count"] = []interface{}{same, counters[0].Value(), maps[0].Count()}
	for i := 0; i < 3200; i++ {
		maps[0].RemoveIP("198.51.100.1")
	}
	result["concurrent_online_refcount_balance"] = maps[0].Count()
	must(m.Close())
	result["close_retains_counter_clears_online"] = []interface{}{m.GetCounter("shared").Value(), m.GetOnlineMap("shared") == nil}
	var noop featurestats.Manager = featurestats.NoopManager{}
	_, err = noop.RegisterCounter("x")
	result["noop_counter_register"] = err.Error()
	_, err = noop.GetOrRegisterCounter("x")
	result["noop_counter_get_or_register"] = err.Error()
	_, err = noop.RegisterOnlineMap("x")
	result["noop_online_register"] = err.Error()
	_, err = noop.GetOrRegisterOnlineMap("x")
	result["noop_online_get_or_register"] = err.Error()
	must(noop.UnregisterCounter("x"))
	must(noop.UnregisterOnlineMap("x"))
	visits = 0
	noop.VisitCounters(func(string, featurestats.Counter) bool { visits++; return true })
	noop.VisitOnlineMaps(func(string, featurestats.OnlineMap) bool { visits++; return true })
	result["noop_queries"] = []interface{}{noop.GetCounter("x") == nil, noop.GetOnlineMap("x") == nil, visits, len(noop.GetAllOnlineUsers())}
	must(json.NewEncoder(output).Encode(result))
}
