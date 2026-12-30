package handler

import (
	"testing"
	"time"

	"lumid_identity/models"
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

func tsAt(s string) *time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return &t
}

// The Quant Lab Backtest rows of 2026-12-12 as identity holds them: one run measured it, three
// later requests were answered from it.
func backtestRow() models.MeasureResult {
	return models.MeasureResult{Key: "k1", Instrument: "lqt-backtest", Status: "succeeded", Executor: "lqt",
		ExecutorRef: "lqt:94b6559d-0000-0000-0000-000000000000", Service: "quant-research.backtest",
		ClaimedAt: *tsAt("2026-12-12T16:56:55.942Z"), AdmittedAt: tsAt("2026-12-12T16:56:55.951Z"),
		SettledAt: tsAt("2026-12-12T16:57:04.392Z"), ChargedRequestID: 3289}
}

func TestMeasurementRowFreshBacktestSaysWaitRunPlaceAndCost(t *testing.T) {
	req := models.MeasureRequest{ID: 3289, Key: "k1", Outcome: "submitted", CreatedAt: *tsAt("2026-12-12T16:56:55.900Z")}
	e := measurementRow(req, backtestRow())
	if e["reused"] != false {
		t.Fatalf("reused = %v", e["reused"])
	}
	if e["waited_s"] != 0.051 || e["ran_s"] != 8.441 {
		t.Fatalf("waited/ran = %v / %v", e["waited_s"], e["ran_s"])
	}
	if e["started_at"] != "2026-12-12T16:56:55Z" {
		t.Fatalf("started_at = %v", e["started_at"])
	}
	if e["where"] != "LQT backtest worker · cloud" || e["cost_usd"] != 0.0 || e["gpu_s"] != 0.0 {
		t.Fatalf("where/cost/gpu = %v / %v / %v", e["where"], e["cost_usd"], e["gpu_s"])
	}
	if _, has := e["measured_at"]; has {
		t.Fatal("a fresh measurement has no measured_at")
	}
}

func TestMeasurementRowReusedKeepsTheOriginalRun(t *testing.T) {
	req := models.MeasureRequest{ID: 3301, Key: "k1", Outcome: "cached", CreatedAt: *tsAt("2026-12-12T17:00:39.303Z")}
	e := measurementRow(req, backtestRow())
	if e["reused"] != true || e["waited_s"] != 0.0 {
		t.Fatalf("reused/waited = %v / %v", e["reused"], e["waited_s"])
	}
	if e["ran_s"] != 8.441 || e["measured_at"] != "2026-12-12T16:57:04Z" {
		t.Fatalf("ran/measured_at = %v / %v", e["ran_s"], e["measured_at"])
	}
	if e["where"] != "LQT backtest worker · cloud" || e["cost_usd"] != 0.0 {
		t.Fatalf("where/cost = %v / %v", e["where"], e["cost_usd"])
	}
}

func TestMeasurementRowReusedLLMCallSaysWhatItSaved(t *testing.T) {
	cost := 0.012
	row := models.MeasureResult{Key: "k2", Status: "succeeded", Executor: "llm", ExecutorRef: "llm:claude-sonnet-4-6",
		ClaimedAt: *tsAt("2026-12-12T10:00:00Z"), SettledAt: tsAt("2026-12-12T10:00:03Z"), CostUSD: &cost, ChargedRequestID: 7}
	e := measurementRow(models.MeasureRequest{ID: 9, Outcome: "cached", CreatedAt: *tsAt("2026-12-12T11:00:00Z")}, row)
	if e["cost_usd"] != 0.0 || e["saved_usd"] != 0.012 || e["where"] != "LLM pool · claude-sonnet-4-6" {
		t.Fatalf("cost/saved/where = %v / %v / %v", e["cost_usd"], e["saved_usd"], e["where"])
	}
	if e["ran_s"] != 3.0 {
		t.Fatalf("ran = %v", e["ran_s"])
	}
	if _, has := e["gpu_s"]; has && e["gpu_s"] != (*float64)(nil) {
		t.Fatalf("an LLM call's GPU seconds stay unknown, got %v", e["gpu_s"])
	}
}

func TestMeasurementRowStillWaitingHasNoTimes(t *testing.T) {
	row := models.MeasureResult{Key: "k3", Status: "queued", Executor: "lqt", ClaimedAt: *tsAt("2026-12-12T10:00:00Z")}
	e := measurementRow(models.MeasureRequest{ID: 1, Outcome: "submitted", CreatedAt: *tsAt("2026-12-12T10:00:00Z")}, row)
	if e["started_at"] != nil || e["ran_s"] != nil || e["waited_s"] != nil {
		t.Fatalf("started/ran/waited = %v / %v / %v", e["started_at"], e["ran_s"], e["waited_s"])
	}
}

func TestLqtSettledAtPrefersTheWorkersTime(t *testing.T) {
	started, now := *tsAt("2026-12-12T16:56:55Z"), *tsAt("2026-12-12T16:58:00Z")
	if got := lqtSettledAt(map[string]any{"settled_at": "2026-12-12T16:57:04.392Z"}, started, now); !got.Equal(*tsAt("2026-12-12T16:57:04.392Z")) {
		t.Fatalf("got %v", got)
	}
	for _, bad := range []any{nil, "", "garbage", "2026-12-12T16:50:00Z", "2026-12-12T17:00:00Z"} {
		if got := lqtSettledAt(map[string]any{"settled_at": bad}, started, now); !got.Equal(now) {
			t.Fatalf("%v → %v, want now", bad, got)
		}
	}
}
