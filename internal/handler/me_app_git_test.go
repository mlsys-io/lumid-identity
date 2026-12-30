package handler

import "testing"

func TestParseSyncConflict(t *testing.T) {
	c := parseSyncConflict(`{"data":{"sync":"conflict","error":"diverged","local_commits":[{"sha":"a1","subject":"install: x"}],"conflict_files":["a.txt"]}}`)
	if c == nil || c.Error != "diverged" || len(c.LocalCommits) != 1 || c.ConflictFiles[0] != "a.txt" || c.LocalFiles == nil {
		t.Fatalf("got %+v", c)
	}
	if parseSyncConflict(`{"data":{"sync":"synced"}}`) != nil || parseSyncConflict("") != nil {
		t.Fatal("a synced or empty result is not a conflict")
	}
}
