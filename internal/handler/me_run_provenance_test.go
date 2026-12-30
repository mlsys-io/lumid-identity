package handler

import "testing"

func TestJournalRowCarriesProvenance(t *testing.T) {
	r := map[string]any{"loop": "screen", "ts": float64(1781000000), "ok": true,
		"git":    map[string]any{"sha": "abc", "ref": "main", "dirty": false},
		"inputs": map[string]any{"task": "9.2"}, "client": "claude-code-mcp"}
	row := journalRowToRun("demo", r)
	if row.Git["sha"] != "abc" || row.Inputs["task"] != "9.2" || row.Client != "claude-code-mcp" {
		t.Fatalf("row = %+v", row)
	}
}

func TestProvenanceToleratesAbsenceAndBadTypes(t *testing.T) {
	row := journalRowToRun("demo", map[string]any{"loop": "x", "ts": float64(1781000000), "ok": true, "git": "nope", "inputs": 3})
	if row.Git != nil || row.Inputs != nil || row.Client != "" {
		t.Fatalf("row = %+v", row)
	}
	if !provenanceOf(nil).empty() {
		t.Fatal("nil record should be empty")
	}
}

func TestProvenanceFromStoreMetricsAndMerge(t *testing.T) {
	p := provenanceOf(map[string]any{"metrics": map[string]any{"git": map[string]any{"sha": "s1"}, "client": "studio"}})
	if p.Git["sha"] != "s1" || p.Client != "studio" {
		t.Fatalf("p = %+v", p)
	}
	disk := []RunRow{{RunID: "a"}}
	db := []RunRow{{RunID: "a", Git: p.Git, Client: "studio"}}
	out := mergeRunRows(disk, db)
	if len(out) != 1 || out[0].Git["sha"] != "s1" || out[0].Client != "studio" {
		t.Fatalf("merge = %+v", out)
	}
}

func TestDetailProvenance(t *testing.T) {
	d := map[string]any{}
	detailProvenance(d, map[string]any{"version": "v2", "git": map[string]any{"sha": "z"}, "inputs": map[string]any{"a": 1}, "client": "chat"})
	if d["version"] != "v2" || d["client"] != "chat" || d["git"] == nil || d["inputs"] == nil {
		t.Fatalf("d = %v", d)
	}
	e := map[string]any{}
	detailProvenance(e, nil)
	if len(e) != 0 {
		t.Fatalf("absent summary should add nothing: %v", e)
	}
}
