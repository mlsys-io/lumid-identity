package handler

import (
	"strings"
	"testing"
)

// The runaway brake: N search calls in a row stop the turn, once, with words;
// any Studio/LumidOS tool or a workspace edit resets the run.
func TestRunawayBrake(t *testing.T) {
	var errs []string
	stopped := 0
	tr := newClaudeTranslator("u1", func(m map[string]any) bool {
		if m["type"] == "error" {
			errs = append(errs, m["message"].(string))
		}
		return true
	})
	tr.onRunaway = func(int) { stopped++ }
	for i := 0; i < runawayLimit-1; i++ {
		tr.noteToolForBrake("Bash")
	}
	tr.noteToolForBrake("mcp__studio__workflow_get") // progress: resets
	for i := 0; i < runawayLimit-1; i++ {
		tr.noteToolForBrake("Grep")
	}
	if stopped != 0 {
		t.Fatalf("braked early (stopped=%d)", stopped)
	}
	tr.noteToolForBrake("Read") // the limit-th in a row
	tr.noteToolForBrake("Bash") // after the brake: nothing more
	if stopped != 1 || len(errs) != 1 || !strings.Contains(errs[0], "searched the sandbox 25 times") {
		t.Fatalf("stopped=%d errs=%v", stopped, errs)
	}
	tr2 := newClaudeTranslator("u1", func(map[string]any) bool { return true })
	tr2.onRunaway = func(int) { stopped++ }
	for i := 0; i < runawayLimit*2; i++ {
		tr2.noteToolForBrake("Read")
		tr2.noteToolForBrake("Edit") // writing code in the workspace is progress
	}
	if stopped != 1 {
		t.Fatal("an editing turn was braked")
	}
}

// Today's stray card, replayed: dispatched to `umbrella`, arms set `city`,
// which umbrella's step graph doesn't declare.
func TestProposalProblems(t *testing.T) {
	spec := []byte("name: lab\npages: []\nworkflows:\n  - id: umbrella\n    run: manual\n    steps: {dag: umbrella}\n  - id: sim\n    run: manual\n    steps: {python: simulate}\n    inputs: {task: '9.2'}\n")
	files := map[string]string{"workflows/umbrella.yaml": "inputs:\n  forecast:\n    - \"fetch:https://example.com\"\nops: []\n"}
	read := func(rel string) []byte {
		if s, ok := files[rel]; ok {
			return []byte(s)
		}
		return nil
	}
	card := func(loop string, arms ...map[string]any) map[string]any {
		as := make([]any, len(arms))
		for i, a := range arms {
			as[i] = a
		}
		return map[string]any{"proposals": []any{map[string]any{"id": "umbrella_city_sweep", "dispatch": map[string]any{"loop": loop}, "arms": as}}}
	}
	arm := func(id, k, v string) map[string]any {
		return map[string]any{"id": id, "inputs": map[string]any{k: v}}
	}

	got := proposalProblems(card("umbrella", arm("singapore", "city", "singapore"), arm("jb", "city", "johor bahru")), spec, read)
	if len(got) != 1 || !strings.Contains(got[0], "varies city") || !strings.Contains(got[0], "reads: forecast") || !strings.Contains(got[0], "draft_workflow") {
		t.Fatalf("stray card: %v", got)
	}
	if got := proposalProblems(card("nope"), spec, read); len(got) != 1 || !strings.Contains(got[0], "its workflows are: sim, umbrella") {
		t.Fatalf("unknown workflow: %v", got)
	}
	if got := proposalProblems(card("sim", arm("a", "task", "9.1"), arm("b", "task", "9.2")), spec, read); got != nil {
		t.Fatalf("a good card was refused: %v", got)
	}
	// A setting given as a bare arm field is the app's own meaning: not judged.
	if got := proposalProblems(card("umbrella", map[string]any{"id": "x", "overrides": "a=1"}), spec, read); got != nil {
		t.Fatalf("bare arm field judged: %v", got)
	}
	// Unreadable steps file, or no spec: never blocks.
	if got := proposalProblems(card("umbrella", arm("s", "city", "x")), spec, func(string) []byte { return nil }); got != nil {
		t.Fatalf("unreadable file blocked: %v", got)
	}
	if got := proposalProblems(card("umbrella"), nil, read); got != nil {
		t.Fatalf("no spec blocked: %v", got)
	}
}
