package handler

import (
	"os"
	"path/filepath"
	"testing"
)

// A run that ran an experiment version says which (Studio reports a failure
// on a version as that version's result, not the workflow's health).
func TestRunVersionOf(t *testing.T) {
	cases := []struct {
		row  map[string]any
		want string
	}{
		{map[string]any{"branch_label": "mom_lowvol_rev_t500"}, "mom_lowvol_rev_t500"},
		{map[string]any{"metrics": map[string]any{"branch_label": "a"}}, "a"},
		{map[string]any{"metrics": map[string]any{"arm": "b"}}, "b"},
		{map[string]any{"metrics": map[string]any{"cost": 1.0}}, ""},
		{map[string]any{}, ""},
		// a chain stage's label names the stage, not a version
		{map[string]any{"branch_label": "stage 1 of screen"}, ""},
		{map[string]any{"branch_label": "stage 2 of screen", "metrics": map[string]any{"arm": "a1"}}, "a1"},
	}
	for _, c := range cases {
		if got := runVersionOf(c.row); got != c.want {
			t.Errorf("runVersionOf(%v) = %q, want %q", c.row, got, c.want)
		}
	}
}

// The store fills in a version the journal line lacks (a stopped cycle's
// journal line carries only its error), without duplicating the run.
func TestMergeRunRowsBackfillsVersion(t *testing.T) {
	disk := []RunRow{{RunID: "r1", State: "failed"}}
	db := []RunRow{{RunID: "r1", State: "failed", Version: "v1"}, {RunID: "r2", Version: "v2"}}
	out := mergeRunRows(disk, db)
	if len(out) != 2 || out[0].Version != "v1" || out[1].RunID != "r2" {
		t.Fatalf("merge = %+v", out)
	}
}

func TestLastRunFromJournalCarriesVersion(t *testing.T) {
	p := filepath.Join(t.TempDir(), "journal.jsonl")
	lines := `{"loop":"screen","ts":100,"ok":true,"metrics":{"arm":"old"}}
{"loop":"screen","ts":200,"ok":false,"branch_label":"mom_lowvol_rev_t500"}
{"loop":"other","ts":300,"ok":true}
`
	if err := os.WriteFile(p, []byte(lines), 0o644); err != nil {
		t.Fatal(err)
	}
	ts, ok, ver, found := lastRunFromJournal(p, "screen")
	if !found || ts != 200 || ok || ver != "mom_lowvol_rev_t500" {
		t.Fatalf("got ts=%v ok=%v ver=%q found=%v", ts, ok, ver, found)
	}
}
