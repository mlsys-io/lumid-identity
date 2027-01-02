package handler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sleptSpec = "name: quant-research\nexperiments:\n- id: nap\n  question: q\n  workflow: analyze\n  status: archived\n  slept_at: %s\n- id: other\n  status: archived\n"

// A sleeping session is `archived` plus `slept_at` (CLAUDE-CODE.md section 12.11); both
// reach the reader however the time is written. One a person archived has no slept_at.
func TestSleptAtPassthrough(t *testing.T) {
	for _, at := range []string{"2027-01-02T10:00:00Z", "'2027-01-02T10:00:00Z'", "2027-01-02 10:00:00+00:00"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".xpcloud.yaml"), []byte(strings.Replace(sleptSpec, "%s", at, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		rows := loadAppExperiments(dir)
		if len(rows) != 2 || rows[0]["status"] != "archived" || !strings.HasPrefix(rows[0]["slept_at"].(string), "2027-01-02") {
			t.Fatalf("%s: %v", at, rows)
		}
		if _, has := rows[1]["slept_at"]; has || rows[1]["status"] != "archived" {
			t.Errorf("%s: the other one: %v", at, rows[1])
		}
		if d, _ := loadExperimentDetailFor("", "", dir, "nap"); d["status"] != "archived" || d["slept_at"] != rows[0]["slept_at"] {
			t.Errorf("%s: detail %v %v", at, d["status"], d["slept_at"])
		}
	}
}

// Waking by a git push: the scheduler echoes the pushed spec, which beats both the
// stored one and an earlier save from Studio.
func TestPushWakesAnArchivedExperiment(t *testing.T) {
	setupSpecOverlayDB(t)
	saved := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Millisecond)
	nap := func() expDecl {
		t.Helper()
		m := parseExpManifestBytes(readAppSpecForParse(qrSub, "quant-research", ""))
		if len(m.Experiments) != 2 {
			t.Fatalf("experiments: %+v", m.Experiments)
		}
		return m.Experiments[0]
	}
	asleep := strings.Replace(sleptSpec, "%s", "'2027-01-02T10:00:00Z'", 1)
	seedSave(t, saved)
	seedEcho(t, asleep, saved.Add(time.Hour))
	if e := nap(); e.Status != "archived" || e.SleptAt != "2027-01-02T10:00:00Z" {
		t.Errorf("asleep: %+v", e)
	}
	seedEcho(t, strings.Replace(asleep, "status: archived\n  slept_at: '2027-01-02T10:00:00Z'", "status: active", 1), saved.Add(90*time.Minute))
	if e := nap(); e.Status != "active" || e.SleptAt != "" {
		t.Errorf("awake: %+v", e)
	}
}
