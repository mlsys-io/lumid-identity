package handler

// The experiment LIST's counts, from the same source as the DETAIL.
//
// GET /me/apps/:app/experiments served n_results/variants from evaluate()'s
// stored state only. When evaluate() counted nothing, the list said 0 while
// GET /me/apps/:app/experiments/:id drew the experiment's curve from the ledger
// tail or the run store (onboarding evolve_case, 2026-12-20: list 0, detail
// 3 + 3), and lumid-ui had to read every detail to say it right
// (experiment-verdict servedExperiment / needsDetailRead).
//
// Which rows are recounted: only those whose state counts nothing (no
// n_results, no variants). Where the state counts something, the list and the
// detail already serve the SAME state object (readExpStateFor +
// sharedExpState on both), and the UI prefers that state over the curve, so a
// recount there would cost queries and change no answer. That is also the
// UI's rule (servedExperiment), now made once, on the server. Excluded: shared
// experiments (the operator's, said as served) and a state computed under an
// older metric (markStaleState says that in words).
//
// Cost: per recounted experiment one ledger file read (as the detail does),
// then at most ONE query for every bridged tail and ONE for the run store of all
// their feeding loops together. Only when that run query fills its cap (an app
// with >= expRunSeriesCap runs in those loops) does an experiment fall back to
// the detail's own per-experiment query, so the result stays exact.

import (
	"math"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// expSeriesPick is the detail's `series` and where it came from.
type expSeriesPick struct {
	series    []gin.H
	source    string // results_ledger | state_history | run_store
	kind      string // raw | running_mean
	total     int    // run_store only
	truncated bool   // run_store only
}

// expSeriesFromRows: per-variant series over metricName from ledger rows (same
// point shape as MeMetricSeries so the UI reuses sparkline/curve code).
func expSeriesFromRows(rows []expRow, metricName string) []gin.H {
	seriesBy := map[string][]gin.H{}
	for _, r := range rows {
		v, ok := r.Metrics[metricName]
		if !ok {
			continue
		}
		// case/q rows are grouped under cases; the variant series uses
		// run-level rows (no dims) when any exist, else everything.
		seriesBy[r.VariantID] = append(seriesBy[r.VariantID], gin.H{"ts": r.TS, "v": v})
	}
	series := make([]gin.H, 0, len(seriesBy))
	for vid, pts := range seriesBy {
		series = append(series, gin.H{"variant_id": vid, "points": pts})
	}
	sort.Slice(series, func(i, j int) bool {
		return series[i]["variant_id"].(string) < series[j]["variant_id"].(string)
	})
	return series
}

// expPickSeries is where the detail's curve comes from, best first:
//  1. the ledger rows (identity's disk, else the bridged tail) — but only if
//     they produced points. A ledger whose rows carry no value for the declared
//     metric (doc-readability) used to end the search with an empty curve;
//  2. the scheduler's own per-arm history (state.history) — RUNNING MEANS from
//     the same fenced rows as the means beside it;
//  3. a rebuild from the run store (runStore), which knows an arm only when
//     the run named one. Only when the ledger gave nothing: a ledger whose rows
//     lack the metric is authoritative about that (me_experiment_run_series.go).
func expPickSeries(rows []expRow, metricName string, st map[string]any, runStore func() ([]gin.H, int, bool)) expSeriesPick {
	p := expSeriesPick{series: expSeriesFromRows(rows, metricName), source: "results_ledger", kind: "raw"}
	if len(p.series) > 0 {
		return p
	}
	if hs := expSeriesFromStateHistory(st); len(hs) > 0 {
		p.series, p.source, p.kind = hs, "state_history", "running_mean"
		return p
	}
	if runStore != nil {
		if s, n, tr := runStore(); len(s) > 0 {
			p.series, p.total, p.truncated, p.source = s, n, tr, "run_store"
		}
	}
	return p
}

// declaredArmIDs is the experiment's own arm ids, in declaration order.
func declaredArmIDs(d *expDecl) []string {
	if d == nil {
		return nil
	}
	out := make([]string, 0, len(d.Arms))
	for _, a := range d.Arms {
		if id, _ := a["id"].(string); id != "" {
			out = append(out, id)
		}
	}
	return out
}

func pointValue(pt gin.H) (float64, bool) {
	switch v := pt["v"].(type) {
	case float64:
		return v, !math.IsNaN(v) && !math.IsInf(v, 0)
	case int:
		return float64(v), true
	}
	return 0, false
}

// expCountsFromSeries counts each version from the curve, exactly as lumid-ui's
// variantsFromSeries does with the detail: raw points are one result each
// (n, mean, sample stdev, last); a running-mean point carries its count `n`
// (else the number of points) and the last point is the mean so far. Versions
// the experiment does not declare are left out when it declares any, as are
// series the server only guessed a version for (arm_inferred).
func expCountsFromSeries(series []gin.H, runningMean bool, declared []string) (int, map[string]any) {
	only := map[string]bool{}
	for _, a := range declared {
		only[a] = true
	}
	total := 0
	out := map[string]any{}
	for _, s := range series {
		vid, _ := s["variant_id"].(string)
		if inferred, _ := s["arm_inferred"].(bool); inferred || vid == "" || (len(only) > 0 && !only[vid]) {
			continue
		}
		pts, _ := s["points"].([]gin.H)
		var vals []float64
		for _, pt := range pts {
			if v, ok := pointValue(pt); ok {
				vals = append(vals, v)
			}
		}
		if len(vals) == 0 {
			continue
		}
		last := vals[len(vals)-1]
		if runningMean {
			n := len(vals)
			if c, ok := pts[len(pts)-1]["n"].(int); ok {
				n = c
			}
			out[vid] = gin.H{"n": n, "mean": last, "last": last}
			total += n
			continue
		}
		sum := 0.0
		for _, v := range vals {
			sum += v
		}
		mean := sum / float64(len(vals))
		var sd any
		if len(vals) > 1 {
			ss := 0.0
			for _, v := range vals {
				ss += (v - mean) * (v - mean)
			}
			sd = math.Sqrt(ss / float64(len(vals)-1))
		}
		out[vid] = gin.H{"n": len(vals), "mean": mean, "stdev": sd, "last": last}
		total += len(vals)
	}
	return total, out
}

// expRowCountsNothing: the row's state counts no result and no version.
func expRowCountsNothing(row gin.H) bool {
	if rowNResults(row) != 0 {
		return false
	}
	switch v := row["variants"].(type) {
	case nil:
		return true
	case map[string]any:
		return len(v) == 0
	case gin.H:
		return len(v) == 0
	}
	return false
}

// expListCand is one list row to recount.
type expListCand struct {
	row    gin.H
	decl   *expDecl
	st     map[string]any
	metric string
	rows   []expRow
}

// expListMetric is the metric the detail plots: the spec's, else the state's.
func expListMetric(d *expDecl, st map[string]any) string {
	if spec := specMetricName(d); spec != "" {
		return spec
	}
	m, _ := st["metric"].(string)
	return m
}

// countListFromDetailSeries recounts, from the detail's own series, every row
// of a listing whose state counts nothing. See the file comment for which rows
// and what it costs.
func countListFromDetailSeries(userSub, app, appDir string, m expManifest, cands []expListCand) {
	if len(cands) == 0 {
		return
	}
	// 1. Ledger rows: identity's disk (as the detail reads it), else the
	// bridged tails, all in one query.
	var needTail []string
	for i := range cands {
		cands[i].rows, _ = readExpRowsCounted(appDir, cands[i].decl.ID, expResultsTailCap)
		if len(cands[i].rows) == 0 {
			needTail = append(needTail, cands[i].decl.ID)
		}
	}
	if len(needTail) > 0 && userSub != "" && app != "" {
		tails := bridgedExpTails(userSub, app, needTail)
		for i := range cands {
			if len(cands[i].rows) == 0 {
				cands[i].rows = expRowsFromTail(tails[cands[i].decl.ID], expResultsTailCap)
			}
		}
	}
	// 3. The run store, read once for every candidate that gets that far.
	loopsOf := expLoops(m)
	var batch []models.MeAppRun
	batchFull, batchRead := false, false
	readBatch := func() {
		if batchRead {
			return
		}
		batchRead = true
		if userSub == "" || app == "" || common.DB == nil {
			return
		}
		set := map[string]bool{}
		var loops []string
		for i := range cands {
			for _, l := range feederLoops(cands[i].decl, loopsOf[cands[i].decl.ID]) {
				if !set[l] {
					set[l] = true
					loops = append(loops, l)
				}
			}
		}
		if len(loops) == 0 {
			return
		}
		if common.DB.Select("`loop`", "run_ts", "metrics").
			Where("user_sub = ? AND app IN ? AND `loop` IN ?", userSub, appAliases(app), loops).
			Order("run_ts DESC").Limit(expRunSeriesCap).Find(&batch).Error != nil {
			batch = nil
			batchFull = true // unknown: let each experiment ask as the detail does
			return
		}
		batchFull = len(batch) >= expRunSeriesCap
	}
	for i := range cands {
		c := &cands[i]
		feeding := feederLoops(c.decl, loopsOf[c.decl.ID])
		declared := declaredArmIDs(c.decl)
		pick := expPickSeries(c.rows, c.metric, c.st, func() ([]gin.H, int, bool) {
			if c.metric == "" || len(feeding) == 0 {
				return nil, 0, false
			}
			readBatch()
			rivals := rivalArms(m, c.decl, feeding)
			if batchFull {
				// The shared read may have cut this experiment's runs short.
				return expRunStoreSeries(userSub, app, c.decl.ID, c.metric, feeding, declared, rivals)
			}
			// The batch holds EVERY run of these loops, so this experiment's
			// share is exactly what its own query would have read.
			in := map[string]bool{}
			for _, l := range feeding {
				in[l] = true
			}
			mine := make([]models.MeAppRun, 0, len(batch))
			for _, r := range batch {
				if in[r.Loop] {
					mine = append(mine, r)
				}
			}
			s, total := expSeriesFromRuns(mine, c.decl.ID, c.metric, expRunSeriesCap, declared, rivals)
			return s, total, total > expRunSeriesCap
		})
		n, variants := expCountsFromSeries(pick.series, pick.kind == "running_mean", declared)
		if n == 0 {
			continue
		}
		c.row["n_results"] = n
		c.row["variants"] = variants
		// lumid-ui's own words for counts read off the curve ("counted from its
		// runs"); no winner is named, that stays evaluate()'s call.
		c.row["counted_from_runs"] = true
		c.row["counts_source"] = pick.source
	}
}

// bridgedExpTails is the bridged ledger tail of each named experiment, one query.
func bridgedExpTails(userSub, app string, ids []string) map[string]string {
	out := map[string]string{}
	if common.DB == nil || len(ids) == 0 {
		return out
	}
	var rows []models.MeAppExperiment
	if common.DB.Select("experiment_id", "rows_tail").
		Where("user_sub = ? AND app = ? AND experiment_id IN ?", userSub, app, ids).
		Find(&rows).Error != nil {
		return out
	}
	for _, r := range rows {
		if strings.TrimSpace(r.RowsTail) != "" {
			out[r.ExperimentID] = r.RowsTail
		}
	}
	return out
}
