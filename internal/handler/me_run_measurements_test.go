package handler

import (
	"testing"
	"time"
)

func TestNearestRunID(t *testing.T) {
	pressed, _ := runTS("20261211T074641Z")
	ids := []string{
		"scheduled:my-serving-lab:gpu_check:20261211T074000Z", // before it was pressed
		"scheduled:my-serving-lab:gpu_check:20261211T074643Z", // 2 s after: this run
		"scheduled:my-serving-lab:gpu_check:20261211T075500Z", // a later run
		"scheduled:my-serving-lab:gpu_check:not-a-ts",
		"garbage",
	}
	if got := nearestRunID(ids, pressed); got != "scheduled:my-serving-lab:gpu_check:20261211T074643Z" {
		t.Fatalf("nearest = %q", got)
	}
	if got := nearestRunID(ids[:1], pressed); got != "" {
		t.Fatalf("a run before the press matched: %q", got)
	}
	far := "scheduled:a:b:" + pressed.Add(runMatchWindow+time.Second).Format("20060102T150405Z")
	if got := nearestRunID([]string{far}, pressed); got != "" {
		t.Fatalf("a run past the window matched: %q", got)
	}
}

func TestTrimRunLog(t *testing.T) {
	raw := map[string]any{"entries": []any{
		map[string]any{"cursor": "1-0", "event": map[string]any{"ts": "t1", "level": "INFO", "message": "start",
			"owner_id": "a3f4…", "node_id": "n1", "fields": nil}},
		map[string]any{"cursor": "2-0"}, // no event
		map[string]any{"cursor": "3-0", "event": map[string]any{"level": "ERROR", "message": "boom", "logger": "worker"}},
	}, "next_cursor": "3-0"}
	got := trimRunLog(raw)
	if len(got) != 2 || got[0]["message"] != "start" || got[1]["level"] != "ERROR" || got[1]["cursor"] != "3-0" {
		t.Fatalf("trimmed = %v", got)
	}
	if _, has := got[0]["owner_id"]; has {
		t.Fatal("owner_id kept")
	}
	if _, has := got[0]["node_id"]; has {
		t.Fatal("node_id kept")
	}
	// The archived form (typed entries) reads the same.
	type entry struct {
		Cursor string         `json:"cursor"`
		Event  map[string]any `json:"event"`
	}
	arch := map[string]any{"entries": []entry{{Cursor: "archived:tsk:0", Event: map[string]any{"message": "old", "owner_id": "x"}}}}
	if g := trimRunLog(arch); len(g) != 1 || g[0]["message"] != "old" || g[0]["owner_id"] != nil {
		t.Fatalf("archived = %v", g)
	}
	if g := trimRunLog(nil); len(g) != 0 {
		t.Fatalf("nil = %v", g)
	}
}
