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
	busy  sync.Map // key -> struct{}: a background refresh is running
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

// getAny returns the entry for key even once it is past its ttl (stale) as long as it is younger than maxAge and was
// built for the same ver. The caller answers with it at once and refreshes in the background (see refresh): a
// request after a quiet minute no longer pays a 2-3 s rebuild, only the first after a CHANGE does.
func (c *memoCache) getAny(key, ver string, maxAge time.Duration) (v any, fresh, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, found := c.m[key]
	if !found || e.ver != ver {
		return nil, false, false
	}
	age := time.Since(e.at)
	if age >= maxAge {
		return nil, false, false
	}
	return e.v, age < c.ttl, true
}

// refresh runs build in the background for key unless one is already running, and puts its answer. A panic in it
// is swallowed: the stale entry stays and the next request tries again.
func (c *memoCache) refresh(key, ver string, build func() any) {
	if _, running := c.busy.LoadOrStore(key, struct{}{}); running {
		return
	}
	go func() {
		defer c.busy.Delete(key)
		defer func() { _ = recover() }()
		c.put(key, ver, build())
	}()
}
