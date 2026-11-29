package handler

import (
	"os"
	"strings"
	"testing"
)

// A spec over 64 KB is a real thing now (quant-research, 2026-11-29): the
// editor gets it WHOLE, and one over the cap gets a reason, never a cut copy.
func TestSpecForEditorIsWholeOrNothing(t *testing.T) {
	big := []byte("name: demo\nnote: " + strings.Repeat("x", 70*1024) + "\n")
	got, why := specForEditor(big)
	if why != "" || len(got) != len(big) {
		t.Fatalf("70 KB spec: got %d bytes, reason %q; want all %d", len(got), why, len(big))
	}
	over := []byte(strings.Repeat("y", configMaxBytes+1))
	got, why = specForEditor(over)
	if got != nil || !strings.Contains(why, "over the 512 KB") {
		t.Fatalf("over the cap: got %d bytes, reason %q; want none and a reason", len(got), why)
	}
	if configMaxBytes != appFileIntentSpecMaxBytes {
		t.Fatalf("the PUT cap (%d) and the queued-write cap (%d) differ", configMaxBytes, appFileIntentSpecMaxBytes)
	}
}

// No reader slices the spec to the cap any more: a cut on a line boundary
// still parses, and saving it back deletes the end of the spec.
func TestNoSpecReaderTruncates(t *testing.T) {
	for _, f := range []string{"me_app_config.go", "me_agent_tools_observability.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(src), "b[:configMaxBytes]") {
			t.Errorf("%s truncates the spec to configMaxBytes", f)
		}
		if !strings.Contains(string(src), "specForEditor(") {
			t.Errorf("%s reads the spec without specForEditor", f)
		}
	}
}
