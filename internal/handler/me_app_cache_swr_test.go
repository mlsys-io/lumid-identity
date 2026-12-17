package handler

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCacheStaleButServable(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, tenantCacheMarker)
	if cacheStaleButServable(dir, "u", "a") {
		t.Fatal("no marker: nothing to serve")
	}
	if err := os.WriteFile(marker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	set := func(age time.Duration) {
		at := time.Now().Add(-age)
		if err := os.Chtimes(marker, at, at); err != nil {
			t.Fatal(err)
		}
	}
	set(tenantCacheTTL + time.Minute)
	if !cacheStaleButServable(dir, "u", "a") {
		t.Fatal("past the TTL but under the cap: serve it while it refreshes")
	}
	set(tenantCacheStaleMax + time.Minute)
	if cacheStaleButServable(dir, "u", "a") {
		t.Fatal("older than the cap: block and refetch")
	}
}
