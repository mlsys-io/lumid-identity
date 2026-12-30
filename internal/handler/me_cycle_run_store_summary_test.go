package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// What LumidOS self-reported for onboarding check_setup (2026-12-19), plus the
// metrics the runner now lifts from a flat command return.
func checkSetupRun(t *testing.T, lifted bool) *models.MeAppRun {
	t.Helper()
	ce := map[string]any{"checks_passed": 4.0, "checks_total": 4.0, "sandbox_s": 1.2,
		"report": "✓ a\n✓ b", "summary": "All set: lum.id, a sandbox, a model and the warehouse all work."}
	m := map[string]any{"command_engine": ce,
		"git": map[string]any{"sha": "abc", "ref": "v0.2.0"}, "version": "", "client": "scheduler",
		"usage": map[string]any{"cpu_s": 0.4}}
	if lifted {
		m["checks_passed"], m["checks_total"], m["sandbox_s"] = 4.0, 4.0, 1.2
		m["summary"] = ce["summary"]
		m["primary_metric"] = map[string]any{"name": "checks_passed", "value": 4.0}
	}
	raw, _ := json.Marshal(m)
	ev := normalizeRunEvents(map[string]any{"steps": []any{map[string]any{
		"step_id": "engine_command", "kind": "command", "ok": true,
		"started_at": 1766142740.0, "ended_at": 1766142744.7, "summary": "commands/check_setup"}}})
	dur := 4.7
	return &models.MeAppRun{UserSub: "u", App: "onboarding", Loop: "check_setup",
		RunTs: 1766142744, Ok: true, DurationS: &dur, Metrics: string(raw), Events: ev}
}

func TestRunStoreDetailCarriesWhatTheRunReturned(t *testing.T) {
	rec := checkSetupRun(t, true)
	evs := runStepEventsFromColumn(rec.Events)
	got := composeCycleDetail("onboarding", "check_setup", "20261219T111224Z", nil, false, "",
		[]computeJobRef{}, evs, rec)
	if got == nil || got["source"] != "run_store" || got["ok"] != true {
		t.Fatalf("detail = %#v", got)
	}
	s, _ := got["summary"].(map[string]any)
	if s["duration_s"] != 4.7 || s["ok"] != true {
		t.Errorf("summary timing/ok = %#v", s)
	}
	m, _ := s["metrics"].(map[string]any)
	if m["checks_passed"] != 4.0 || m["sandbox_s"] != 1.2 || m["summary"] == nil {
		t.Errorf("app metrics = %#v", m)
	}
	for _, k := range []string{"command_engine", "git", "usage", "client", "primary_metric"} {
		if _, in := m[k]; in {
			t.Errorf("platform key %q leaked into summary.metrics", k)
		}
		if _, at := s[k]; !at {
			t.Errorf("platform key %q missing from summary", k)
		}
	}
	ce, _ := s["command_engine"].(map[string]any)
	if ce["report"] != "✓ a\n✓ b" {
		t.Errorf("command_engine = %#v", ce)
	}
	steps, _ := got["steps"].([]cycleStep)
	if len(steps) != 1 || steps[0].StepID != "engine_command" {
		t.Fatalf("steps = %#v", got["steps"])
	}
	out, _ := steps[0].Output["out"].(map[string]any)
	if out["checks_passed"] != 4.0 {
		t.Errorf("command step output = %#v", steps[0].Output)
	}
	if want := "All set: lum.id, a sandbox, a model and the warehouse all work."; steps[0].OutputSummary != want {
		t.Errorf("step line = %q, want %q", steps[0].OutputSummary, want)
	}
}

// A run recorded before the runner lifted flat returns: no app metrics, but the
// command's return and a better step line are still served.
func TestRunStoreDetailOfAnOlderRun(t *testing.T) {
	rec := checkSetupRun(t, false)
	got := composeCycleDetail("onboarding", "check_setup", "20261219T111224Z", nil, false, "",
		[]computeJobRef{}, runStepEventsFromColumn(rec.Events), rec)
	s, _ := got["summary"].(map[string]any)
	if _, has := s["metrics"]; has {
		t.Errorf("metrics invented: %#v", s["metrics"])
	}
	if ce, _ := s["command_engine"].(map[string]any); ce["summary"] == nil {
		t.Errorf("command_engine = %#v", s["command_engine"])
	}
	if st := got["steps"].([]cycleStep); st[0].OutputSummary == "commands/check_setup" {
		t.Error("step line still names the module")
	}
}

func TestRunStoreDetailOfAMeasuredChain(t *testing.T) {
	ev := normalizeRunEvents(map[string]any{
		"outcome": "ran",
		"stages": []any{
			map[string]any{"loop": "act", "ok": true, "status": "done"},
			map[string]any{"loop": "analyze", "ok": true, "status": "done", "service": "grade_polar",
				"metrics": map[string]any{"score": 0.8}, "outputs": map[string]any{"why": "Score 0.8."}},
		},
	})
	raw, _ := json.Marshal(map[string]any{"score": 0.8, "primary_metric": map[string]any{"name": "score", "value": 0.8}})
	rec := &models.MeAppRun{RunTs: 1766142744, Ok: true, Metrics: string(raw), Events: ev,
		Outputs: `{"result":{"verdict":"ok"}}`}
	got := composeCycleDetail("onboarding", "polar", "20261219T111224Z", nil, false, "",
		[]computeJobRef{}, nil, rec)
	if got == nil {
		t.Fatal("a stored run with no step timeline 404'd")
	}
	s, _ := got["summary"].(map[string]any)
	st, _ := s["stages"].([]any)
	if len(st) != 2 || s["outcome"] != "ran" {
		t.Fatalf("stages = %#v", s["stages"])
	}
	if a, _ := st[1].(map[string]any); a["status"] != "done" || a["metrics"].(map[string]any)["score"] != 0.8 ||
		a["outputs"].(map[string]any)["why"] != "Score 0.8." {
		t.Errorf("measured stage = %#v", st[1])
	}
	if m, _ := s["metrics"].(map[string]any); m["score"] != 0.8 {
		t.Errorf("metrics = %#v", s["metrics"])
	}
	if f, _ := got["files"].(map[string]any); f["result"] == nil {
		t.Errorf("files = %#v", got["files"])
	}
}

func TestRunStoreFailedRunSaysWhy(t *testing.T) {
	ev := normalizeRunEvents(map[string]any{"step_errors": []any{"2 of 4 checks passed."}})
	rec := &models.MeAppRun{RunTs: 1766142744, Ok: false, Metrics: "{}", Events: ev}
	got := composeCycleDetail("a", "l", "20261219T111224Z", nil, false, "", []computeJobRef{}, nil, rec)
	s, _ := got["summary"].(map[string]any)
	if got["ok"] != false || s["error"] != "2 of 4 checks passed." {
		t.Errorf("failed run summary = %#v", s)
	}
}

// A detail read from a cycle dir is never overwritten by the store.
func TestRunStoreDoesNotReplaceACycleDirRead(t *testing.T) {
	rec := checkSetupRun(t, true)
	data := gin.H{"summary": map[string]any{"from": "cycle.json"}, "steps": []cycleStep{}, "ok": true}
	got := composeCycleDetail("a", "l", "ts", data, true, "", []computeJobRef{}, nil, rec)
	if s := got["summary"].(map[string]any); s["from"] != "cycle.json" || len(s) != 1 {
		t.Errorf("disk summary replaced: %#v", s)
	}
	// Unreadable dir: the store fills the summary beside the reason.
	got = composeCycleDetail("a", "l", "ts", nil, false, "no volume", []computeJobRef{}, nil, rec)
	if got["unavailable"] != "no volume" || got["summary"] == nil {
		t.Errorf("unavailable detail = %#v", got)
	}
	// A truncated artifact is not served as files.
	rec.Outputs = `{"_truncated":true,"_bytes":99999}`
	if runStoreFiles(rec) != nil {
		t.Error("truncation marker served as files")
	}
}

func TestEngineCommandStepSaysWhatTheCommandReturned(t *testing.T) {
	ec, _ := json.Marshal(map[string]any{"ok": true, "duration_s": 4.7, "module": "check_setup",
		"out": map[string]any{"checks_passed": 4.0, "summary": "All set."}})
	d := cycleDetailFromFiles("a", "l", "ts", cycleFiles{"engine_command.json": ec})
	steps := d["steps"].([]cycleStep)
	if len(steps) != 1 || steps[0].OutputSummary != "All set." {
		t.Errorf("engine_command step = %#v", steps)
	}
	// Nothing to say: the old line stays.
	ec, _ = json.Marshal(map[string]any{"ok": true, "out": map[string]any{"rows": []any{}}})
	steps = cycleDetailFromFiles("a", "l", "ts", cycleFiles{"engine_command.json": ec})["steps"].([]cycleStep)
	if steps[0].OutputSummary != "ok" {
		t.Errorf("step line = %q", steps[0].OutputSummary)
	}
}

// Against a real store: what POST /internal/app-runs stores is what the detail
// serves, owner-scoped. Skips without TEST_MYSQL_DSN.
func TestRunStoreSummaryRoundTripThroughTheStore(t *testing.T) {
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set — skipping run-store integration test")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open mysql: %v", err)
	}
	releaseTestDBOnCleanup(t, db)
	if err := db.AutoMigrate(&models.MeAppRun{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	prev := common.DB
	common.DB = db
	t.Cleanup(func() { common.DB = prev })

	owner := fmt.Sprintf("rs-%d", time.Now().UnixNano()%1_000_000_000)
	t.Cleanup(func() { db.Where("user_sub = ?", owner).Delete(&models.MeAppRun{}) })
	runTs := time.Date(2026, 12, 19, 11, 12, 24, 0, time.UTC).Unix()

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/internal/app-runs", InternalAppRunRecord)
	body := map[string]any{"user_sub": owner, "app": "onboarding", "loop": "check_setup",
		"run_ts": runTs, "ok": true, "duration_s": 4.7, "source": "self_report",
		"metrics": map[string]any{"checks_passed": 4.0, "summary": "All set.",
			"command_engine": map[string]any{"checks_passed": 4.0, "report": "✓ a"}},
		"events": map[string]any{"steps": []any{map[string]any{"step_id": "engine_command",
			"kind": "command", "ok": true, "summary": "All set."}}},
	}
	raw, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/internal/app-runs", bytes.NewReader(raw)))
	if w.Code != http.StatusOK {
		t.Fatalf("POST = %d %s", w.Code, w.Body.String())
	}

	ts := runTsToCycleID(runTs)
	if cycleRunStoreRow(owner+"x", "onboarding", "check_setup", ts) != nil {
		t.Error("another user read the run — must be owner-scoped")
	}
	rec := cycleRunStoreRow(owner, "onboarding", "check_setup", ts)
	if rec == nil {
		t.Fatal("stored run not found")
	}
	got := composeCycleDetail("onboarding", "check_setup", ts, nil, false, "",
		parseComputeJobs(rec.ComputeJobs), runStepEventsFromColumn(rec.Events), rec)
	s, _ := got["summary"].(map[string]any)
	if m, _ := s["metrics"].(map[string]any); m["checks_passed"] != 4.0 || m["summary"] != "All set." {
		t.Errorf("metrics = %#v", s["metrics"])
	}
	st := got["steps"].([]cycleStep)
	if out, _ := st[0].Output["out"].(map[string]any); out["report"] != "✓ a" {
		t.Errorf("step output = %#v", st[0].Output)
	}
}
