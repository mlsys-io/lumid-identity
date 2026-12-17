package handler

import (
	"sync"
	"time"
)

// memoCache keeps one built value per key for a short time, and only while the caller's `ver` (a cheap "has anything
// changed" token) still matches. lock(key) lets parallel callers wait for one build instead of each doing it. Used
// for the handlers whose answer is expensive to build and polled (2026-12-17, "serving lab app load slow":
// /me/workflows ~2-3 s and /me/usage ~3 s a call on a CPU-capped pod, every 20 s per open tab).
type memoCache struct {
	ttl   time.Duration
	max   int
	mu    sync.Mutex
	m     map[string]memoEntry
	locks sync.Map // key -> *sync.Mutex
}

type memoEntry struct {
	at  time.Time
	ver string
	v   any
}

func newMemoCache(ttl time.Duration, max int) *memoCache {
	return &memoCache{ttl: ttl, max: max, m: map[string]memoEntry{}}
}

func (c *memoCache) get(key, ver string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || e.ver != ver || time.Since(e.at) >= c.ttl {
		return nil, false
	}
	return e.v, true
}

func (c *memoCache) put(key, ver string, v any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max { // bounded: drop everything rather than track age; entries rebuild in one call
		c.m = map[string]memoEntry{}
	}
	c.m[key] = memoEntry{at: time.Now(), ver: ver, v: v}
}

// lock serialises the build for key and returns its unlock.
func (c *memoCache) lock(key string) func() {
	mu, _ := c.locks.LoadOrStore(key, &sync.Mutex{})
	m := mu.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}
