package handler

import "testing"

// Studio "Add data" saves the file with the spec in one batch: identity must
// accept it in files[] and on the scheduler's allowlist — and only in
// data/sets/, never over a runtime file in data/.
func TestAppDataFilesAreOwnerWritable(t *testing.T) {
	for _, p := range []string{"data/sets/exercises.json", "data/sets/trace.csv", "data/sets/rows.jsonl"} {
		if !workflowDefFileRe.MatchString(p) {
			t.Errorf("%s: not accepted in a config save", p)
		}
		if !appFileIntentPathOK(p) {
			t.Errorf("%s: not on the scheduler allowlist", p)
		}
		if !appFileIntentOpOK(p, "write") || !appFileIntentOpOK(p, "delete") {
			t.Errorf("%s: write/delete not allowed in a batch", p)
		}
		if appFileIsCode(p) {
			t.Errorf("%s: data is not code (non-admins may save it)", p)
		}
	}
	for _, p := range []string{"data/improvements.jsonl", "data/sets/x.py", "data/sets/a/b.json", "data/x.json", "data/sets/../x.json"} {
		if workflowDefFileRe.MatchString(p) || appFileIntentPathOK(p) {
			t.Errorf("%s: must be refused", p)
		}
	}
}

// Round 12: an app's agent files save with the spec, for any owner (text, not code); odd paths are refused.
func TestAgentFilesAreOwnerWritable(t *testing.T) {
	for _, p := range []string{"agents/analyst/prompt.md", "agents/analyst/cards/numbers.md", "agents/analyst/versions/fix-1/cards/structure.md", "agents/analyst/versions/v2/prompt.md"} {
		if !workflowDefFileRe.MatchString(p) || !appFileIntentPathOK(p) || !appFileIntentOpOK(p, "write") || !appFileIntentOpOK(p, "delete") || appFileIsCode(p) {
			t.Errorf("%s: should save with the spec, for any owner", p)
		}
	}
	for _, p := range []string{"agents/../x.md", "agents/a/versions/../prompt.md", "agents/a/cards/x.py", "agents/a/history/v1/prompt.md", "agents/a/b/prompt.md", "agents/a.b/prompt.md"} {
		if workflowDefFileRe.MatchString(p) || appFileIntentPathOK(p) {
			t.Errorf("%s: must be refused", p)
		}
	}
}
