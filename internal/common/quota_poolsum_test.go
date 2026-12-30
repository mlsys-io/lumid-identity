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

func TestPoolSumTTLFor(t *testing.T) {
	cases := []struct{ dur, want time.Duration }{
		{0, 5 * time.Second},                      // cheap: floor
		{200 * time.Millisecond, 5 * time.Second}, // 10x = 2s < floor
		{2 * time.Second, 20 * time.Second},       // scales with cost
		{7 * time.Second, 60 * time.Second},       // 70s capped
		{time.Hour, poolSumTTLMax},
	}
	for _, c := range cases {
		if got := poolSumTTLFor(c.dur); got != c.want {
			t.Errorf("poolSumTTLFor(%v)=%v want %v", c.dur, got, c.want)
		}
	}
}
