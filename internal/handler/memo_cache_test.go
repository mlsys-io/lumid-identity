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
