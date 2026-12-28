//go:build cgo

package awslc

import (
	"runtime"
	"sort"
	"strconv"
	"sync"
)

// The runtime.AddCleanup safety net (D-3). Every owning type except SecureBuffer (D-16) registers its free
// through addCleanup, which counts each cleanup that runs, by type. A cleanup runs only for an object that
// was dropped without Close, because Close stops it first. In production the count is never read and the
// cleanup frees quietly; the awslc_leakcheck test build fails when any cleanup ran (TestNoCleanupRan and
// the package's TestMain in leakcheck_test.go).

var cleanupsRan struct {
	mu sync.Mutex
	by map[string]int
}

// addCleanup registers free(arg) as obj's cleanup and counts it under kind when it runs.
func addCleanup[T, S any](obj *T, kind string, free func(S), arg S) runtime.Cleanup {
	return runtime.AddCleanup(obj, func(a S) {
		noteCleanup(kind)
		free(a)
	}, arg)
}

func noteCleanup(kind string) {
	cleanupsRan.mu.Lock()
	defer cleanupsRan.mu.Unlock()
	if cleanupsRan.by == nil {
		cleanupsRan.by = map[string]int{}
	}
	cleanupsRan.by[kind]++
}

// cleanupCounts returns how many cleanups ran so far, in total and per type ("Key=2 MAC=1"), sorted.
func cleanupCounts() (total int, by []string) {
	cleanupsRan.mu.Lock()
	defer cleanupsRan.mu.Unlock()
	for k, n := range cleanupsRan.by {
		total += n
		by = append(by, k+"="+strconv.Itoa(n))
	}
	sort.Strings(by)
	return total, by
}
