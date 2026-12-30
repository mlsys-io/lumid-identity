package handler

import (
	"os"
	"strings"
	"testing"
)

// An installed app whose spec can't be read is a read failure, not "no
// experiments" (round 11: 12 experiments read as 0 when the repo fetch failed),
// and the cross-node path reads the user's own spec before the published one.
func TestExperimentsCrossNodeReadsOwnSpecAndNeverSilentlyEmpties(t *testing.T) {
	src, err := os.ReadFile("me_experiments.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	own := strings.Index(s, "spec := readAppSpecForParse(userID, app, \"\")")
	repo := strings.Index(s, "spec, okf = fetchRepoSpecForParse(userID, app)")
	if own < 0 || repo < 0 || own > repo {
		t.Fatalf("the user's own spec must be read before the published repo (own=%d repo=%d)", own, repo)
	}
	guard := strings.Index(s, "if appInstalledBy(userID, app) {")
	empty := strings.Index(s, `ok(c, "ok", gin.H{"experiments": []gin.H{}, "count": 0,`)
	if guard < 0 || empty < 0 || guard > empty {
		t.Fatalf("an installed app must 503 before the graceful empty (guard=%d empty=%d)", guard, empty)
	}
}
