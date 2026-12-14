package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipUTF8BytesNeverSplitsARune(t *testing.T) {
	// 3-byte CJK, 4-byte emoji, 2-byte Latin: every cut point must stay valid.
	for _, unit := range []string{"中", "😀", "é", "a"} {
		s := strings.Repeat(unit, 300)
		for n := 0; n <= 210; n++ {
			got := clipUTF8Bytes(s, n)
			if !utf8.ValidString(got) {
				t.Fatalf("%q cut at %d: invalid UTF-8", unit, n)
			}
			if len(got) > n || len(got) < n-(len(unit)-1) {
				t.Fatalf("%q cut at %d: got %d bytes", unit, n, len(got))
			}
		}
	}
	if got := clipUTF8Bytes("short", 200); got != "short" {
		t.Fatalf("short string changed: %q", got)
	}
}

// Measured 2026-12-14: a Chinese first prompt cut at byte 200 ended mid-rune
// ('\xE5\x8F'), and MySQL rejected the claude_sessions INSERT (Error 1366).
func TestFirstUserTextTitleIsValidUTF8(t *testing.T) {
	msg, _ := json.Marshal(map[string]any{"role": "user", "content": "a" + strings.Repeat("参数", 100)})
	title := firstUserText([]json.RawMessage{msg})
	if !utf8.ValidString(title) {
		t.Fatalf("title is not valid UTF-8: % x", title[len(title)-3:])
	}
	if len(title) > sessionTitleMaxBytes || len(title) < sessionTitleMaxBytes-3 {
		t.Fatalf("title is %d bytes", len(title))
	}
}
