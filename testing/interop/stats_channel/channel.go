// Run individually from the read-only primary Go module.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	appstats "github.com/xtls/xray-core/app/stats"
	"os"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func pending(ch <-chan interface{}) bool {
	select {
	case <-ch:
		return false
	case <-time.After(25 * time.Millisecond):
		return true
	}
}
func empty(c *appstats.Channel) {
	deadline := time.Now().Add(time.Second)
	for len(c.Subscribers()) != 0 {
		if time.Now().After(deadline) {
			panic("close did not remove subscribers")
		}
		time.Sleep(time.Millisecond)
	}
}
func receive(ch <-chan interface{}) interface{} {
	select {
	case value, ok := <-ch:
		if !ok {
			return "closed"
		}
		return value
	case <-time.After(time.Second):
		panic("receive timed out")
	}
}
func main() {
	result := map[string]interface{}{}
	{
		c := appstats.NewChannel(&appstats.ChannelConfig{Blocking: true, BufferSize: 2})
		sub, err := c.Subscribe()
		must(err)
		must(c.Close()) // Before Start, closed is nil: Close does nothing.
		c.Publish(context.Background(), 7)
		result["before_start"] = []interface{}{c.Running(), len(c.Subscribers()), pending(sub)}
		must(c.Start())
		result["queued_before_start"] = receive(sub)
		must(c.Close())
		empty(c)
		result["closed_after_start"] = receive(sub)
	}
	{
		c := appstats.NewChannel(&appstats.ChannelConfig{Blocking: true})
		must(c.Start())
		first, err := c.Subscribe()
		must(err)
		second, err := c.Subscribe()
		must(err)
		ctx, cancel := context.WithCancel(context.Background())
		c.Publish(ctx, 1)
		must(c.Close())
		result["blocked_close"] = []interface{}{c.Running(), len(c.Subscribers()), pending(second)}
		result["delivery_after_close"] = []interface{}{receive(first), receive(second)}
		empty(c)
		result["closed_after_delivery"] = []interface{}{receive(first), receive(second)}
		cancel()
		must(c.Start())
		again, err := c.Subscribe()
		must(err)
		go c.Publish(context.Background(), 9)
		result["restart_after_cleanup"] = receive(again)
		must(c.Close())
		empty(c)
	}
	{
		c := appstats.NewChannel(&appstats.ChannelConfig{Blocking: true})
		must(c.Start())
		sub, err := c.Subscribe()
		must(err)
		first, cancelFirst := context.WithCancel(context.Background())
		c.Publish(first, 1) // Worker is now broadcasting and cannot receive again.
		next, cancelNext := context.WithCancel(context.Background())
		done := make(chan interface{})
		go func() { c.Publish(next, 2); close(done) }()
		if !pending(done) {
			panic("second publisher did not block")
		}
		must(c.Close())
		result["publisher_after_close_pending"] = pending(done)
		cancelNext()
		select {
		case <-done:
		case <-time.After(time.Second):
			panic("publisher cancellation failed")
		}
		result["subscriber_before_cancel_pending"] = pending(sub)
		cancelFirst()
		empty(c)
		result["subscriber_after_cancel"] = receive(sub)
	}
	{
		c := appstats.NewChannel(&appstats.ChannelConfig{Blocking: true, BufferSize: 2})
		must(c.Start())
		sub, err := c.Subscribe()
		must(err)
		c.Publish(context.Background(), 11)
		c.Publish(context.Background(), 12)
		deadline := time.Now().Add(time.Second)
		for len(sub) != 2 {
			if time.Now().After(deadline) {
				panic("buffer not filled")
			}
			time.Sleep(time.Millisecond)
		}
		must(c.Close())
		empty(c)
		result["buffered_before_eof"] = []interface{}{receive(sub), receive(sub), receive(sub)}
	}
	{
		c := appstats.NewChannel(&appstats.ChannelConfig{Blocking: false, BufferSize: 2})
		sub, err := c.Subscribe()
		must(err)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		// Primary nonblocking helpers send immediately into available buffers,
		// even with an already-cancelled publication context.
		c.Publish(ctx, 21)
		c.Publish(ctx, 22)
		must(c.Start())
		result["nonblocking_ready_cancelled_context"] = []interface{}{receive(sub), receive(sub)}
		must(c.Close())
		empty(c)
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
