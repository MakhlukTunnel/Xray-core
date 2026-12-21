// Queue observations use the exported primary implementation, without copying it.
package main

import (
	"encoding/json"
	"fmt"
	xh "github.com/xtls/xray-core/transport/internet/splithttp"
	"io"
	"os"
	"time"
)

type action struct {
	Op   string `json:"op"`
	Data string `json:"data"`
	Seq  uint64 `json:"seq"`
	Size int    `json:"size"`
}
type scenario struct {
	Capacity int      `json:"capacity"`
	Actions  []action `json:"actions"`
}
type result struct {
	Data    string `json:"data,omitempty"`
	Error   string `json:"error,omitempty"`
	Pending bool   `json:"pending,omitempty"`
}

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var cases []scenario
	if err = json.Unmarshal(raw, &cases); err != nil {
		panic(err)
	}
	all := [][]result{}
	for _, c := range cases {
		queue := xh.NewUploadQueue(c.Capacity)
		var running chan result
		observations := []result{}
		read := func(size int) result {
			b := make([]byte, size)
			n, e := queue.Read(b)
			r := result{Data: string(b[:n])}
			if e == io.EOF {
				r.Error = "eof"
			} else if e != nil {
				r.Error = "error"
			}
			return r
		}
		push := func(a action) result {
			if queue.Push(xh.Packet{Payload: []byte(a.Data), Seq: a.Seq}) != nil {
				return result{Error: "error"}
			}
			return result{}
		}
		for _, a := range c.Actions {
			switch a.Op {
			case "push":
				observations = append(observations, push(a))
			case "read":
				observations = append(observations, read(a.Size))
			case "close":
				queue.Close()
				observations = append(observations, result{})
			case "start-read":
				running = make(chan result, 1)
				go func() { running <- read(a.Size) }()
			case "start-push":
				running = make(chan result, 1)
				go func() { running <- push(a) }()
			case "pending":
				select {
				case r := <-running:
					panic(fmt.Sprintf("unexpected completion %+v", r))
				case <-time.After(20 * time.Millisecond):
					observations = append(observations, result{Pending: true})
				}
			case "finish":
				select {
				case r := <-running:
					observations = append(observations, r)
				case <-time.After(time.Second):
					panic("operation timed out")
				}
			default:
				panic(a.Op)
			}
		}
		queue.Close()
		all = append(all, observations)
	}
	if err = json.NewEncoder(os.Stdout).Encode(all); err != nil {
		panic(err)
	}
}
