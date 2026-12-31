package handler

import (
	"strings"
	"testing"
)

func TestExperimentTitleIsOneShortLine(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "",
		"  Fails: the run\n\tsucceeds ": "Fails: the run succeeds",
		"a\x1b[31mb\u202ec":             "a [31mb c",
		"日本 🎉":                          "日本 🎉",
	} {
		if got := experimentTitle(in); got != want {
			t.Errorf("experimentTitle(%q) = %q, want %q", in, got, want)
		}
	}
	if got := []rune(experimentTitle(strings.Repeat("é", 500))); len(got) != 200 {
		t.Errorf("length %d, want 200", len(got))
	}
}
