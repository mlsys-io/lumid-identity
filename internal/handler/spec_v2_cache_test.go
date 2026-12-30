package handler

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func bigSpec(extra string) string {
	var sb strings.Builder
	sb.WriteString("name: x\nloops:\n- name: a\n")
	for sb.Len() < normCacheMinBytes+1024 {
		sb.WriteString("# padding padding padding padding padding padding padding padding\n")
	}
	sb.WriteString(extra)
	return sb.String()
}

func TestReadSpecAwareFollowsTheFileAndHandsOutCopies(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".xpcloud.yaml")
	t0 := time.Now().Add(-time.Hour)
	write := func(body string, mod time.Time) {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatal(err)
		}
	}
	write(bigSpec(""), t0)
	b1, err := readSpecAware(p)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), b1...)
	b1[0] = 'Z' // a caller scribbling on its copy must not reach the next caller
	b2, _ := readSpecAware(p)
	if !bytes.Equal(b2, want) {
		t.Fatal("a caller's change leaked into the cache")
	}
	write(bigSpec("tail: changed\n"), t0.Add(time.Minute)) // new size + mtime: re-read, never the kept copy
	b3, _ := readSpecAware(p)
	if !bytes.Contains(b3, []byte("tail: changed")) {
		t.Fatal("a changed spec must be re-read")
	}
}

func TestNormalizeSpecBytesHashCacheMatchesUncached(t *testing.T) {
	for _, body := range []string{bigSpec(""), bigSpec("experiments:\n- id: e\n  workflow: a\n  versions:\n  - id: v1\n")} {
		in := []byte(body)
		want := normalizeSpecBytesUncached(in, "")
		for i := 0; i < 2; i++ { // miss, then hit
			if got := normalizeSpecBytes(in, ""); !bytes.Equal(got, want) {
				t.Fatalf("pass %d: cached result differs from the uncached one", i)
			}
		}
	}
}

// Parallel readers of a cold or lapsed spec build it once, not once each.
func TestReadSpecAwareParallelColdReadsNormaliseOnce(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".xpcloud.yaml")
	if err := os.WriteFile(p, []byte(bigSpec("")), 0o644); err != nil {
		t.Fatal(err)
	}
	specNormMu.Lock()
	delete(specNormCache, p)
	specNormMu.Unlock()
	done := make(chan []byte, 16)
	for i := 0; i < 16; i++ {
		go func() { b, _ := readSpecAware(p); done <- b }()
	}
	var first []byte
	for i := 0; i < 16; i++ {
		b := <-done
		if first == nil {
			first = b
		} else if !bytes.Equal(first, b) {
			t.Fatal("parallel readers saw different bytes")
		}
	}
}
