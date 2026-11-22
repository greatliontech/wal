//go:build !dst

package wal_test

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	before := snapshotGoroutines()
	code := m.Run()
	if code != 0 {
		os.Exit(code)
	}
	deadline := time.Now().Add(2 * time.Second)
	var leaks []string
	for {
		runtime.Gosched()
		leaks = findLeakedGoroutines(before)
		if len(leaks) == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(leaks) > 0 {
		fmt.Fprintf(os.Stderr, "wal: found %d leaked goroutine(s) after tests completed:\n\n%s\n",
			len(leaks), strings.Join(leaks, "\n\n"))
		os.Exit(1)
	}
}

func snapshotGoroutines() map[uint64]struct{} {
	ids := map[uint64]struct{}{}
	for _, block := range dumpGoroutineBlocks() {
		if id, ok := parseGoroutineID(block); ok {
			ids[id] = struct{}{}
		}
	}
	return ids
}

func findLeakedGoroutines(before map[uint64]struct{}) []string {
	var leaks []string
	for _, block := range dumpGoroutineBlocks() {
		id, ok := parseGoroutineID(block)
		if !ok {
			continue
		}
		if _, existed := before[id]; existed {
			continue
		}
		if isIgnoredRuntimeGoroutine(block) {
			continue
		}
		leaks = append(leaks, block)
	}
	return leaks
}

func dumpGoroutineBlocks() []string {
	buf := make([]byte, 64<<10)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			raw := strings.TrimSpace(string(buf[:n]))
			if raw == "" {
				return nil
			}
			return strings.Split(raw, "\n\n")
		}
		buf = make([]byte, len(buf)*2)
	}
}

func parseGoroutineID(block string) (uint64, bool) {
	const prefix = "goroutine "
	if !strings.HasPrefix(block, prefix) {
		return 0, false
	}
	rest := block[len(prefix):]
	sp := strings.IndexByte(rest, ' ')
	if sp <= 0 {
		return 0, false
	}
	id, err := strconv.ParseUint(rest[:sp], 10, 64)
	if err != nil {
		return 0, false
	}
	return id, true
}

func isIgnoredRuntimeGoroutine(block string) bool {
	if strings.Contains(block, "wal_test.dumpGoroutineBlocks(") {
		return true
	}
	ignoredMarkers := []string{
		"os/signal.signal_recv(",
		"os/signal.loop(",
		"runtime.bgsweep(",
		"runtime.bgscavenge(",
		"runtime.gcBgMarkWorker(",
		"runtime.runfinq(",
		"runtime.runCleanups(",
		"runtime/pprof.profileWriter(",
	}
	stackBody := block
	if idx := strings.Index(block, "\ncreated by "); idx >= 0 {
		stackBody = block[:idx]
	}
	for _, m := range ignoredMarkers {
		if strings.Contains(stackBody, m) {
			return true
		}
	}
	return false
}
