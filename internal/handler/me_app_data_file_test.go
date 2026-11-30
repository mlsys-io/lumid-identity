package handler

import (
	"testing"
	"time"

	"lumid_identity/models"
)

func TestSavedAppFileTakesTheLatestOpOnThePath(t *testing.T) {
	now := time.Now()
	rows := []models.MeAppIntent{ // newest first
		{Payload: `{"app":"lab","files":[{"path":"data/sets/b.csv","op":"write","content":"x"}]}`, CreatedAt: now},
		{Payload: `{"app":"lab","path":"data/sets/a.json","op":"write","content":"{\"v\":2}"}`, CreatedAt: now.Add(-time.Minute)},
		{Payload: `{"app":"lab","files":[{"path":".xpcloud.yaml","op":"write","content":"spec"},{"path":"data/sets/a.json","op":"write","content":"{\"v\":1}"}]}`, CreatedAt: now.Add(-2 * time.Minute)},
		{Payload: `{"app":"lab","path":"data/sets/gone.json","op":"delete"}`, CreatedAt: now.Add(-3 * time.Minute)},
		{Payload: `{"app":"lab","path":"data/sets/gone.json","op":"write","content":"old"}`, CreatedAt: now.Add(-4 * time.Minute)},
	}
	if c, _, found, del := savedAppFile(rows, "data/sets/a.json"); !found || del || c != `{"v":2}` {
		t.Fatalf("a.json: %q found=%v deleted=%v", c, found, del)
	}
	if _, _, found, del := savedAppFile(rows, "data/sets/gone.json"); !found || !del {
		t.Fatal("a delete after a write means gone")
	}
	if _, _, found, _ := savedAppFile(rows, "data/sets/none.json"); found {
		t.Fatal("never written")
	}
	for _, bad := range []string{"prompts/x.md", "commands/run.py", ".xpcloud.yaml", "data/improvements.jsonl"} {
		if appDataFileRe.MatchString(bad) {
			t.Errorf("%s must not be readable here", bad)
		}
	}
}
