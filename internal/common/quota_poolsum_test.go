package common

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 50 concurrent quota checks for one user run ONE usage sum, and a check a moment
// later reuses it (2026-12-01: 44 concurrent copies saturated MySQL).
func TestPoolSumIsSharedAcrossConcurrentChecks(t *testing.T) {
	var calls int32
	compute := func() (poolSumRow, error) {
		atomic.AddInt32(&calls, 1)
		time.Sleep(50 * time.Millisecond)
		return poolSumRow{FiveTokens: 7}, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := cachedPoolSum("u1|1|2", compute); err != nil || r.FiveTokens != 7 {
				t.Errorf("got %v %v", r, err)
			}
		}()
	}
	wg.Wait()
	if _, _ = cachedPoolSum("u1|1|2", compute); atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("computed %d times, want 1", calls)
	}
	if _, _ = cachedPoolSum("u2|1|2", compute); atomic.LoadInt32(&calls) != 2 {
		t.Fatal("another user gets its own sum")
	}
}
