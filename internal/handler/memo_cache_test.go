package handler

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lumid_identity/internal/common"
)

func TestMemoCacheVersionTTLAndOneBuild(t *testing.T) {
	c := newMemoCache(50*time.Millisecond, 4)
	if _, ok := c.get("k", "v1"); ok {
		t.Fatal("empty cache hit")
	}
	c.put("k", "v1", 1)
	if v, ok := c.get("k", "v1"); !ok || v.(int) != 1 {
		t.Fatal("same key and version must hit")
	}
	if _, ok := c.get("k", "v2"); ok {
		t.Fatal("a moved version must miss")
	}
	time.Sleep(60 * time.Millisecond)
	if _, ok := c.get("k", "v1"); ok {
		t.Fatal("past the TTL must miss")
	}

	// parallel callers of a missing key build it once
	var builds atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := c.get("b", "v"); ok {
				return
			}
			defer c.lock("b")()
			if _, ok := c.get("b", "v"); ok {
				return
			}
			builds.Add(1)
			time.Sleep(10 * time.Millisecond)
			c.put("b", "v", 7)
		}()
	}
	wg.Wait()
	if builds.Load() != 1 {
		t.Fatalf("want one build for 12 parallel callers, got %d", builds.Load())
	}

	// bounded
	for i := 0; i < 10; i++ {
		c.put(string(rune('a'+i)), "v", i)
	}
	c.mu.Lock()
	n := len(c.m)
	c.mu.Unlock()
	if n > 4 {
		t.Fatalf("cache must stay within its bound, has %d", n)
	}
}

func TestWorkflowsVersionWithoutDatabaseMeansNoCache(t *testing.T) {
	// other tests leave a database in common.DB: this one must not depend on test order
	prev := common.DB
	common.DB = nil
	defer func() { common.DB = prev }()
	if _, ok := workflowsVersion("u"); ok {
		t.Fatal("no database must mean no cache")
	}
}

func TestMemoCacheServesStaleAndRefreshesBehind(t *testing.T) {
	c := newMemoCache(20*time.Millisecond, 8)
	c.put("k", "v1", "old")
	time.Sleep(40 * time.Millisecond)
	if _, _, ok := c.getAny("k", "v2", time.Minute); ok {
		t.Fatal("a changed ver must never be served stale")
	}
	v, fresh, ok := c.getAny("k", "v1", time.Minute)
	if !ok || fresh || v != "old" {
		t.Fatalf("want stale old, got %v fresh=%v ok=%v", v, fresh, ok)
	}
	if _, _, ok := c.getAny("k", "v1", 10*time.Millisecond); ok {
		t.Fatal("past maxAge must not be served")
	}
	var runs int32
	gate := make(chan struct{})
	for i := 0; i < 5; i++ { // single flight
		c.refresh("k", "v1", func() any { atomic.AddInt32(&runs, 1); <-gate; return "new" })
	}
	close(gate)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v, fresh, ok := c.getAny("k", "v1", time.Minute); ok && fresh && v == "new" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if v, fresh, _ := c.getAny("k", "v1", time.Minute); v != "new" || !fresh {
		t.Fatalf("refresh did not land: %v fresh=%v", v, fresh)
	}
	if n := atomic.LoadInt32(&runs); n != 1 {
		t.Fatalf("refresh ran %d times, want 1", n)
	}
}
