package handler

import (
	"strings"
	"testing"
)

func TestClipForLog(t *testing.T) {
	if got := clipForLog(nil, 10); got != "-" {
		t.Fatalf("nil = %q", got)
	}
	if got := clipForLog("", 10); got != "-" {
		t.Fatalf("empty = %q", got)
	}
	if got := clipForLog("a\n  b\t c", 20); got != "a b c" {
		t.Fatalf("whitespace = %q", got)
	}
	if got := clipForLog([]string{"prompt is too long"}, 100); got != `["prompt is too long"]` {
		t.Fatalf("slice = %q", got)
	}
	if got := clipForLog(strings.Repeat("x", 50), 10); got != strings.Repeat("x", 10)+"…" {
		t.Fatalf("clip = %q", got)
	}
}
