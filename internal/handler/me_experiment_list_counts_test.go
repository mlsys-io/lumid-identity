package handler

// The experiment list counts a zero-count experiment from the detail's own
// series (me_experiment_list_counts.go), so the two endpoints agree.

import (
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/models"
)

func TestExpCountsFromSeries(t *testing.T) {
	raw := []gin.H{
		{"variant_id": "a", "points": []gin.H{{"ts": "1", "v": 1.0}, {"ts": "2", "v": 3.0}}},
		{"variant_id": "b", "points": []gin.H{{"ts": "1", "v": 5.0}}},
		{"variant_id": "stranger", "points": []gin.H{{"ts": "1", "v": 9.0}}},
		{"variant_id": "guess", "arm_inferred": true, "points": []gin.H{{"ts": "1", "v": 9.0}}},
	}
	n, vs := expCountsFromSeries(raw, false, []string{"a", "b", "guess"})
	if n != 3 || len(vs) != 2 {
		t.Fatalf("n=%d variants=%v", n, vs)
	}
	a := vs["a"].(gin.H)
	if a["n"] != 2 || a["mean"] != 2.0 || a["last"] != 3.0 || math.Abs(a["stdev"].(float64)-math.Sqrt2) > 1e-9 {
		t.Fatalf("a = %v", a)
	}
	if b := vs["b"].(gin.H); b["n"] != 1 || b["stdev"] != nil {
		t.Fatalf("b = %v (one result has no stdev)", b)
	}
	// No declared arms: every named series counts.
	if n, _ := expCountsFromSeries(raw, false, nil); n != 4 {
		t.Fatalf("undeclared n = %d", n)
	}
	// Running means: the last point carries the count.
	hist := []gin.H{{"variant_id": "a", "points": []gin.H{{"ts": "1", "v": 1.0, "n": 1}, {"ts": "2", "v": 2.5, "n": 4}}}}
	n, vs = expCountsFromSeries(hist, true, nil)
	if a := vs["a"].(gin.H); n != 4 || a["n"] != 4 || a["mean"] != 2.5 {
		t.Fatalf("running mean n=%d a=%v", n, a)
	}
}

func getExpList(t *testing.T, pat, app string) map[string]map[string]any {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/v1/me/apps/:app/experiments", MeAppExperiments)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/me/apps/"+app+"/experiments", nil)
	req.Header.Set("Authorization", "Bearer "+pat)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET list: %d %s", w.Code, w.Body.String())
	}
	var env struct {
		Data struct {
			Experiments []map[string]any `json:"experiments"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	out := map[string]map[string]any{}
	for _, e := range env.Data.Experiments {
		out[e["id"].(string)] = e
	}
	return out
}

// detailCounts is what lumid-ui counts from the detail (variantsFromSeries over
// the declared arms), rebuilt from the JSON the detail served.
func detailCounts(t *testing.T, d map[string]any) map[string]int {
	t.Helper()
	out := map[string]int{}
	ss, _ := d["series"].([]any)
	for _, s := range ss {
		sm := s.(map[string]any)
		pts, _ := sm["points"].([]any)
		out[sm["variant_id"].(string)] = len(pts)
	}
	return out
}

func TestExperimentListCountsAgreeWithDetail(t *testing.T) {
	db := setupSeriesDB(t)
	xp := httptest.NewServer(http.NotFoundHandler())
	defer xp.Close()
	t.Setenv("XPCLOUD_URL", xp.URL)
	sub, pat, dir := seriesTenant(t, db, "series-app")
	// evaluate()'s state counts nothing (the onboarding evolve_case shape)...
	writeExpState(t, dir, "kol_alpha", `{"metric":"realized_pnl_ticks","n_results":0,"variants":{}}`)
	// ...while the run store holds 3 + 3 runs of its two versions.
	seedRuns(t, db, sub, "series-app",
		seriesRun(1763000001, `{"arm":"current","experiment":"current","realized_pnl_ticks":1}`),
		seriesRun(1763000002, `{"arm":"musk_v1","experiment":"musk_v1","realized_pnl_ticks":4}`),
		seriesRun(1763000003, `{"arm":"current","experiment":"current","realized_pnl_ticks":2}`),
		seriesRun(1763000004, `{"arm":"musk_v1","experiment":"musk_v1","realized_pnl_ticks":5}`),
		seriesRun(1763000005, `{"arm":"current","experiment":"current","realized_pnl_ticks":3}`),
		seriesRun(1763000006, `{"arm":"musk_v1","experiment":"musk_v1","realized_pnl_ticks":6}`),
		// A version the experiment does not declare is not counted (nor drawn).
		seriesRun(1763000007, `{"arm":"intruder","experiment":"kol_alpha","realized_pnl_ticks":99}`),
	)

	// Both experiments count nothing, so both are recounted: one run-store read
	// serves them (no query per experiment).
	runReads := 0
	if err := db.Callback().Query().After("gorm:query").Register("count_run_reads", func(tx *gorm.DB) {
		if sql := tx.Statement.SQL.String(); strings.Contains(sql, "me_app_runs") && strings.Contains(sql, "LIMIT ?") && len(tx.Statement.Vars) > 0 && tx.Statement.Vars[len(tx.Statement.Vars)-1] == expRunSeriesCap {
			runReads++
		}
	}); err != nil {
		t.Fatal(err)
	}
	list := getExpList(t, pat, "series-app")
	_ = db.Callback().Query().Remove("count_run_reads")
	if runReads != 1 {
		t.Fatalf("the list read the run store %d times for 2 recounted experiments, want 1", runReads)
	}
	detail := getDetail(t, pat, "series-app", "kol_alpha")
	if detail["series_source"] != "run_store" {
		t.Fatalf("precondition: detail series_source = %v", detail["series_source"])
	}
	want := detailCounts(t, detail)
	if want["current"] != 3 || want["musk_v1"] != 3 {
		t.Fatalf("precondition: detail counts %v", want)
	}
	k := list["kol_alpha"]
	if k["n_results"] != 6.0 || k["counted_from_runs"] != true || k["counts_source"] != "run_store" {
		t.Fatalf("list row = %v", k)
	}
	vs := k["variants"].(map[string]any)
	for arm, n := range want {
		if got := vs[arm].(map[string]any)["n"]; got != float64(n) {
			t.Fatalf("variant %s: list n=%v detail %d", arm, got, n)
		}
	}
	if mean := vs["musk_v1"].(map[string]any)["mean"]; mean != 5.0 {
		t.Fatalf("musk_v1 mean = %v", mean)
	}
	// A recounted row is not also called starved/unrecorded/unfed.
	for _, key := range []string{"starved", "unrecorded", "unfed", "n_zero_reason"} {
		if _, has := k[key]; has {
			t.Fatalf("recounted row still carries %s: %v", key, k)
		}
	}
	// No runs for this one: it stays at zero, with no counted_from_runs.
	if np := list["no_parent"]; np["n_results"] != 0.0 || np["counted_from_runs"] != nil {
		t.Fatalf("no_parent = %v", np)
	}

	// When evaluate() counts something, the list serves it as before: the detail
	// serves the very same state, and the UI prefers it over the curve.
	writeExpState(t, dir, "kol_alpha", `{"metric":"realized_pnl_ticks","n_results":2,"variants":{"current":{"n":2,"mean":1.5}}}`)
	k = getExpList(t, pat, "series-app")["kol_alpha"]
	if k["n_results"] != 2.0 || k["counted_from_runs"] != nil {
		t.Fatalf("a counted state must stand: %v", k)
	}

	// A state under an older metric is not recounted: markStaleState says why.
	writeExpState(t, dir, "kol_alpha", `{"metric":"real_tape","n_results":0}`)
	k = getExpList(t, pat, "series-app")["kol_alpha"]
	if k["state_stale"] != true || k["counted_from_runs"] != nil || k["n_results"] != 0.0 {
		t.Fatalf("stale row = %v", k)
	}
}

// A bridged ledger tail (the cross-node ledger) counts too, read in one query.
func TestExperimentListCountsFromBridgedTail(t *testing.T) {
	db := setupSeriesDB(t)
	xp := httptest.NewServer(http.NotFoundHandler())
	defer xp.Close()
	t.Setenv("XPCLOUD_URL", xp.URL)
	sub, pat, _ := seriesTenant(t, db, "series-app")
	if err := db.Create(&models.MeAppExperiment{UserSub: sub, App: "series-app", ExperimentID: "kol_alpha",
		State: `{"metric":"realized_pnl_ticks","n_results":0}`, RowsTail: bridgedTail}).Error; err != nil {
		t.Fatalf("seed experiment: %v", err)
	}
	t.Cleanup(func() { db.Where("user_sub = ?", sub).Delete(&models.MeAppExperiment{}) })

	detail := getDetail(t, pat, "series-app", "kol_alpha")
	k := getExpList(t, pat, "series-app")["kol_alpha"]
	want := detailCounts(t, detail)
	if k["n_results"] != 2.0 || k["counts_source"] != "results_ledger" || len(want) != 2 {
		t.Fatalf("list %v vs detail %v", k, want)
	}
	vs := k["variants"].(map[string]any)
	for arm, n := range want {
		if vs[arm].(map[string]any)["n"] != float64(n) {
			t.Fatalf("variant %s disagrees: %v vs %d", arm, vs[arm], n)
		}
	}
}

// The list counts only runs since the current install, as the detail does: a
// reinstall starts a fresh ledger (2026-12-21 onboarding: the list said 6 from
// the previous install while the detail and verdict said 0).
func TestExperimentListCountsOnlySinceInstall(t *testing.T) {
	db := setupSeriesDB(t)
	xp := httptest.NewServer(http.NotFoundHandler())
	defer xp.Close()
	t.Setenv("XPCLOUD_URL", xp.URL)
	sub, pat, dir := seriesTenant(t, db, "series-app")
	writeExpState(t, dir, "kol_alpha", `{"metric":"realized_pnl_ticks","n_results":0,"variants":{}}`)
	seedRuns(t, db, sub, "series-app",
		seriesRun(1763000001, `{"arm":"current","experiment":"current","realized_pnl_ticks":1}`),
		seriesRun(1763000002, `{"arm":"musk_v1","experiment":"musk_v1","realized_pnl_ticks":4}`),
		seriesRun(1763000100, `{"arm":"musk_v1","experiment":"musk_v1","realized_pnl_ticks":6}`),
	)
	in := doneAt(intentRow("install", "series-app", "done", 0), time.Unix(1763000050, 0).UTC())
	in.ID = sub + "-install"
	in.UserSub = sub
	if err := db.Create(&in).Error; err != nil {
		t.Fatalf("seed intent: %v", err)
	}
	t.Cleanup(func() { db.Where("user_sub = ?", sub).Delete(&models.MeAppIntent{}) })

	k := getExpList(t, pat, "series-app")["kol_alpha"]
	if k["n_results"] != 1.0 {
		t.Fatalf("list counted runs from before the install: %v", k)
	}
	vs := k["variants"].(map[string]any)
	if _, has := vs["current"]; has || vs["musk_v1"].(map[string]any)["n"] != 1.0 {
		t.Fatalf("variants = %v", vs)
	}
}
