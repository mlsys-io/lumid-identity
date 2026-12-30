package handler

// The experiment detail's per-arm `series`, rebuilt from the RUN STORE when the
// results ledger is unreadable.
//
// loadExperimentDetailFor reads data/experiments/<id>/results.jsonl off disk.
// That ledger is written on the SCHEDULER's volume and identity mounts no tenant
// volume, so for every cloud install the read finds identity's materialised copy
// of the published bundle — declaration, never results — and the detail served
// `series: []` while the cycles that feed the experiment were self-reporting
// into me_app_runs all along. The list endpoint already overlays me_app_runs for
// the same reason (expStateFromRuns); this does the same for the curve.
//
// Same SHAPE as the disk path — [{variant_id, points: [{ts, v}]}] — so the UI's
// SeriesChart needs no second code path. The arm comes from where the scheduler
// stamps it (sdk/apps/app_runner.py `_self_report_run`: metrics.arm +
// metrics.experiment) or, for a run that resolves several claims, from each
// command_engine.results[] entry — the two shapes runArmObservations
// (admin_app_insights.go) already counts.

import (
	"encoding/json"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// expRunSeriesCap bounds both the rows read and the points served: the newest
// N runs, then the newest N points (a run with per-result arms yields several).
const expRunSeriesCap = 2000

type expRunPoint struct {
	runTs int64
	arm   string
	v     float64
	// named: the run's own record says it belongs to THIS experiment. An arm-only
	// run (named false) says nothing about which experiment of its workflow it fed.
	named bool
}

// expRunPoints extracts this experiment's (arm, value) observations from one run.
//
// A run filed under a DIFFERENT experiment is skipped: one loop can feed several
// experiments (quant-research `backtest` feeds backtest_evidence and
// backtest_performance), so loop membership alone would plot another study's
// arms here. `experiment == arm` is kept — the scheduler falls back to the U1
// alias (experiment ≡ variant id) when the lineage names no arm, so that shape
// says nothing about which study it belongs to.
func expRunPoints(r models.MeAppRun, expID, metricName string) []expRunPoint {
	if metricName == "" || r.Metrics == "" {
		return nil
	}
	var doc any
	if json.Unmarshal([]byte(r.Metrics), &doc) != nil {
		return nil
	}
	m, _ := doc.(map[string]any)
	if m == nil {
		return nil
	}
	topArm, _ := m["arm"].(string)
	topExp, _ := m["experiment"].(string)
	topArm, topExp = strings.TrimSpace(topArm), strings.TrimSpace(topExp)
	foreign := func(exp, arm string) bool { return exp != "" && exp != expID && exp != arm }

	if topArm != "" {
		if foreign(topExp, topArm) {
			return nil
		}
		if v, _ := metricFromDocPath(m, metricName); v != nil {
			return []expRunPoint{{runTs: r.RunTs, arm: topArm, v: *v, named: topExp == expID}}
		}
		return nil
	}

	// Per-result arms (command_engine.results[]). Each entry's value is read
	// from INSIDE that entry: the run-level blob holds one number for N arms.
	ce, _ := m["command_engine"].(map[string]any)
	results, _ := ce["results"].([]any)
	var pts []expRunPoint
	armedHere := false
	for _, it := range results {
		rm, _ := it.(map[string]any)
		arm, _ := rm["arm"].(string)
		arm = strings.TrimSpace(arm)
		if arm == "" {
			continue
		}
		exp, _ := rm["experiment"].(string)
		if foreign(strings.TrimSpace(exp), arm) {
			continue
		}
		armedHere = true
		if v, _ := metricFromDocPath(rm, metricName); v != nil {
			pts = append(pts, expRunPoint{runTs: r.RunTs, arm: arm, v: *v, named: strings.TrimSpace(exp) == expID})
		}
	}
	if armedHere {
		// This run reported its arms for this experiment; never also file its
		// run-level number under an inferred label.
		return pts
	}

	// A run that names no arm is NOT filed under a guessed one. It used to go
	// under "current" with the run-level number, and that number is not what
	// the ledger records: on quant-research kol_alpha (2026-11-24) the guessed
	// "current" averaged ~13M ticks against evaluate()'s own 122k for that arm,
	// because the run blob holds per-result TOTALS. A missing point is honest;
	// a wrong one is drawn as fact. The scheduler's own per-arm history
	// (state.history) is the source that knows the arm.
	return nil
}

// expSeriesFromRuns groups run-store observations into the detail's series
// shape. `runs` may arrive in any order; points come out oldest-first per arm,
// arms sorted by id (as the disk path sorts them). Keeps the newest capN points.
//
// `declared` is the experiment's own arm ids. When it is non-empty, a point
// under any OTHER arm is dropped: one loop feeds several experiments and many
// runs name their arm but not their experiment (mlsys-research `simulate`
// feeds five; on 2026-11-25 "SLA concurrency" charted sla_model_size's
// llm_1_7b as its best while none of its own arms had run). The `foreign`
// check in expRunPoints can only catch runs that name another experiment.
//
// `rivals` is the arm ids declared by OTHER experiments fed by the same loops.
// Version names are only unique inside an experiment: a new experiment that
// reuses "concurrency 4" would otherwise chart every older run of that arm in
// the workflow (round 16: a never-run experiment beside a 136-result chart).
// A run that does not name its experiment is therefore this one's only when no
// rival declares its arm — the scheduler's own rule (`_gate_ledger_target`: the
// one experiment that declares the version). Ambiguous runs are left out: a
// missing point is honest, a borrowed one is drawn as fact.
func expSeriesFromRuns(runs []models.MeAppRun, expID, metricName string, capN int, declared, rivals []string) ([]gin.H, int) {
	own := map[string]bool{}
	for _, a := range declared {
		if a = strings.TrimSpace(a); a != "" {
			own[a] = true
		}
	}
	shared := map[string]bool{}
	for _, a := range rivals {
		if a = strings.TrimSpace(a); a != "" {
			shared[a] = true
		}
	}
	var all []expRunPoint
	for _, r := range runs {
		for _, p := range expRunPoints(r, expID, metricName) {
			if len(own) > 0 && !own[p.arm] {
				continue
			}
			if !p.named && shared[p.arm] {
				continue
			}
			all = append(all, p)
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].runTs < all[j].runTs })
	total := len(all)
	if capN > 0 && len(all) > capN {
		all = all[len(all)-capN:]
	}
	by := map[string][]gin.H{}
	for _, p := range all {
		pt := gin.H{"ts": time.Unix(p.runTs, 0).UTC().Format(time.RFC3339), "v": p.v}
		by[p.arm] = append(by[p.arm], pt)
	}
	series := make([]gin.H, 0, len(by))
	for arm, pts := range by {
		series = append(series, gin.H{"variant_id": arm, "points": pts})
	}
	sort.Slice(series, func(i, j int) bool {
		return series[i]["variant_id"].(string) < series[j]["variant_id"].(string)
	})
	return series, total
}

// expRunStoreSeries reads the newest runs of the experiment's feeding loops for
// this tenant — one query on uq_apprun (user_sub, app, loop, run_ts) — and
// builds the series. `total` is the points found in the runs read; `truncated`
// is true when either cap (runs read, points kept) cut something off. (nil, 0,
// false) when there is nothing to read or no DB.
func expRunStoreSeries(userSub, app, expID, metricName string, loops, declared, rivals []string) ([]gin.H, int, bool) {
	if userSub == "" || app == "" || metricName == "" || len(loops) == 0 || common.DB == nil {
		return nil, 0, false
	}
	var runs []models.MeAppRun
	// `loop` is a MySQL reserved word — backtick-quote. Alias-aware like
	// appRunsFor: a renamed app must not lose its history.
	if err := expRunStoreQuery(userSub, app, loops).Find(&runs).Error; err != nil {
		return nil, 0, false
	}
	series, total := expSeriesFromRuns(runs, expID, metricName, expRunSeriesCap, declared, rivals)
	return series, total, len(runs) >= expRunSeriesCap || total > expRunSeriesCap
}

// expRunStoreQuery is the run-store read behind an experiment's series, shared
// by the detail and the list: the newest runs of these loops for this tenant,
// and only this install's. A reinstall starts a fresh ledger (the scheduler
// archives the old one), so counting older runs made the list say "6 results"
// while the verdict said "0 of 3" (2026-12-21, onboarding).
func expRunStoreQuery(userSub, app string, loops []string) *gorm.DB {
	q := common.DB.Select("`loop`", "run_ts", "metrics").
		Where("user_sub = ? AND app IN ? AND `loop` IN ?", userSub, appAliases(app), loops)
	if t, ok := installedAtFromIntents(installIntentRows(userSub))[app]; ok {
		q = q.Where("run_ts >= ?", t.Unix())
	}
	return q.Order("run_ts DESC").Limit(expRunSeriesCap)
}

// expSeriesFromStateHistory turns the scheduler's own per-arm history
// (state.history, written by evaluate() from the fenced ledger rows:
// {arm: [{ts, mean, n}]}) into the detail's series shape. The points are
// RUNNING MEANS, not raw results — the caller marks series_kind so a client
// does not average them again. Points without a timestamp are skipped.
func expSeriesFromStateHistory(st map[string]any) []gin.H {
	h, _ := st["history"].(map[string]any)
	if len(h) == 0 {
		return nil
	}
	arms := make([]string, 0, len(h))
	for a := range h {
		arms = append(arms, a)
	}
	sort.Strings(arms)
	out := make([]gin.H, 0, len(arms))
	for _, arm := range arms {
		raw, _ := h[arm].([]any)
		pts := make([]gin.H, 0, len(raw))
		for _, it := range raw {
			p, _ := it.(map[string]any)
			ts, _ := p["ts"].(string)
			mean, ok := p["mean"].(float64)
			if ts == "" || !ok {
				continue
			}
			pt := gin.H{"ts": ts, "v": mean}
			if n, ok := p["n"].(float64); ok {
				pt["n"] = int(n)
			}
			pts = append(pts, pt)
		}
		if len(pts) > 0 {
			out = append(out, gin.H{"variant_id": arm, "points": pts})
		}
	}
	return out
}
