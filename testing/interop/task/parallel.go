// Independent Go peer for increment 190 common/task ParallelForN.
// Build from the read-only baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-task190-go \
//	  ~/workspace/projects/xray-rs/testing/interop/task/parallel.go
//
// Each scenario pins runtime.GOMAXPROCS so the chunk partitioning is
// deterministic, then prints "name err seen-ranges". An error probe
// inside a chunk reveals that chunk's boundaries: the erroring
// worker stops at the probe index while every other chunk runs to
// completion before errgroup.Wait returns. The Rust
// parallel_for_n_interop_go test computes the same scenarios through
// parallel_for_n_with_workers and compares every line. Keep the
// scenario list in sync.
package main

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/xtls/xray-core/common/task"
)

func ranges(seen []atomic.Bool) string {
	var parts []string
	for i := 0; i < len(seen); {
		if !seen[i].Load() {
			i++
			continue
		}
		j := i
		for j < len(seen) && seen[j].Load() {
			j++
		}
		parts = append(parts, fmt.Sprintf("%d-%d", i, j-1))
		i = j
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ",")
}

func scenario(name string, gomaxprocs, n, errAt int) {
	runtime.GOMAXPROCS(gomaxprocs)
	seen := make([]atomic.Bool, n)
	err := task.ParallelForN(n, func(i int) error {
		seen[i].Store(true)
		if i == errAt {
			return errors.New("boom")
		}
		return nil
	})
	errText := "nil"
	if err != nil {
		errText = err.Error()
	}
	fmt.Printf("%s %s %s\n", name, errText, ranges(seen))
}

func main() {
	// n=0: fn never called.
	scenario("empty", 4, 0, -1)
	// Full coverage, no error.
	scenario("cover10", 4, 10, -1)
	// Error probes pinning chunk boundaries for n=10, workers=4:
	// chunk=3 -> [0,3) [3,6) [6,9) [9,10).
	scenario("err0", 4, 10, 0)
	scenario("err4", 4, 10, 4)
	scenario("err9", 4, 10, 9)
	// Chunk overshoot: n=5, workers=4 -> chunk=2 ->
	// [0,2) [2,4) [4,5); fourth worker start past n never runs.
	scenario("overshoot-cover", 4, 5, -1)
	scenario("overshoot-err4", 4, 5, 4)
	// Workers clamped to n.
	scenario("clamp-err1", 64, 3, 1)
	// Single worker runs everything in order until its error.
	scenario("single-err3", 1, 8, 3)
}
