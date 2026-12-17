package handler

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeSpecAt(t testing.TB, dir, body string, mod time.Time) {
	t.Helper()
	p := filepath.Join(dir, ".xpcloud.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mod, mod); err != nil {
		t.Fatal(err)
	}
}

func TestReadExpManifestCachedFollowsTheFileAndHandsOutCopies(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Now().Add(-time.Hour)
	writeSpecAt(t, dir, "name: x\nexperiments:\n- id: a\n- id: b\n", t0)
	m1 := readExpManifest(dir)
	if len(m1.Experiments) != 2 {
		t.Fatalf("want 2 experiments, got %d", len(m1.Experiments))
	}
	m1.Experiments[0].ID = "mutated" // a caller changing its copy must not reach the next caller
	m2 := readExpManifest(dir)
	if m2.Experiments[0].ID != "a" {
		t.Fatalf("a caller's edit leaked into the cache: %q", m2.Experiments[0].ID)
	}
	// the file changed (new size and mtime): read again, never the kept copy
	writeSpecAt(t, dir, "name: x\nexperiments:\n- id: a\n- id: b\n- id: c\n", t0.Add(time.Minute))
	if n := len(readExpManifest(dir).Experiments); n != 3 {
		t.Fatalf("a changed spec must be re-read: want 3, got %d", n)
	}
}

func BenchmarkReadExpManifestCached(b *testing.B) {
	src := os.Getenv("MANIFEST_BENCH_SPEC")
	if src == "" {
		b.Skip("set MANIFEST_BENCH_SPEC to a spec file")
	}
	data, err := os.ReadFile(src)
	if err != nil {
		b.Fatal(err)
	}
	dir := b.TempDir()
	writeSpecAt(b, dir, string(data), time.Now().Add(-time.Hour))
	b.Run("cached", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			readExpManifest(dir)
		}
	})
	b.Run("uncached", func(b *testing.B) {
		p := filepath.Join(dir, ".xpcloud.yaml")
		for i := 0; i < b.N; i++ {
			readExpManifestUncached(p)
		}
	})
}

func readExpManifestUncached(p string) expManifest {
	bs, _ := readSpecAware(p)
	return parseExpManifestBytes(bs)
}
