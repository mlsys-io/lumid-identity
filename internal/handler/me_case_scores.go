package handler

// Cross-node PER-CASE casebook scores — the last cross-node gap (WS-4c).
//
// The metric-level trajectory already reconstructs cross-node from the run
// store (me_app_runs). But the PER-CASE scores — the sparkline + latest_score
// on each case in the casebook — are mined by casebookScoresFromExperiments
// from data/experiments/<id>/results.jsonl on the SCHEDULER PVC. Identity pods
// have no PVC mount, so ResolveRuntimeReadPath returns empty and the casebook
// shows 0 scored despite (e.g.) 129 scored rows on disk.
//
// The fix mirrors the me_app_specs pattern (v0.3.24): the scheduler
// materializes the LATEST per-case score map into ONE overwritten DB doc per
// (user_sub, app, loop) at cycle end, and identity reads it as a fallback when
// the local PVC read comes back empty. BOUNDED — one row per (user,app,loop),
// replaced each cycle (never an unbounded per-cycle append).
//
//	POST /api/v1/internal/app-case-scores  (X-Bridge-Secret) — scheduler upsert
//
// Read side: casebookScoresFromDoc(user, app, loop) returns the same
// map[caseID][]casebookScorePoint + metric-evolution shape the on-disk builder
// produces, so the casebook handler can merge it onto the case roster when the
// local read is empty.

import (
	"encoding/json"
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"
)

// me_docs kind for the materialized per-case score doc. doc_id = "<app>/<loop>".
const meDocKindCaseScores = "app_case_scores"

// Bounds — keep the doc small (it's a single overwritten row, but a runaway
// casebook shouldn't bloat it). Latest N points per case + a case cap.
const (
	caseScoresMaxPointsPerCase = 20
	caseScoresMaxCases         = 2000
	caseScoresMaxMetricPoints  = 200
)

// caseScoresDoc is the JSON body persisted under me_docs kind app_case_scores.
// It's produced by the scheduler (results.jsonl → this shape) and consumed by
// casebookScoresFromDoc on the identity read path.
type caseScoresDoc struct {
	ScoredVia string `json:"scored_via"` // provenance the scheduler attributed (e.g. "loop_experiment")
	Metric    string `json:"metric"`     // the primary metric name (informational)
	Cases     []struct {
		CaseID      string               `json:"case_id"`
		LatestScore *float64             `json:"latest_score"`
		Points      []casebookScorePoint `json:"points"`
	} `json:"cases"`
	MetricEvolution []struct {
		Ts     string  `json:"ts"`
		Metric string  `json:"metric"`
		Value  float64 `json:"value"`
	} `json:"metric_evolution"`
	Truncated bool `json:"truncated,omitempty"`
}

// caseScoresUpsertReq is the scheduler's POST body. `doc` is the pre-built
// caseScoresDoc (already size-capped on the scheduler side; we cap again
// defensively here so a bad caller can't bloat the row).
type caseScoresUpsertReq struct {
	UserSub string        `json:"user_sub" binding:"required"`
	App     string        `json:"app"      binding:"required"`
	Loop    string        `json:"loop"     binding:"required"`
	Doc     caseScoresDoc `json:"doc"`
}

// InternalAppCaseScoresUpsert — POST /api/v1/internal/app-case-scores
// (X-Bridge-Secret). Idempotent overwrite on (user_sub, app_case_scores,
// "<app>/<loop>"). Mirrors InternalAppSpecUpsert.
func InternalAppCaseScoresUpsert(c *gin.Context) {
	var body caseScoresUpsertReq
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if !slugRe.MatchString(body.App) || !slugRe.MatchString(body.Loop) {
		fail(c, http.StatusBadRequest, 1400, "invalid app or loop")
		return
	}

	// Defensive re-cap: trim each case's history to the latest N points, cap
	// the case count, and cap the metric series — a well-behaved scheduler
	// already did this, but the row must never grow without bound.
	doc := body.Doc
	if len(doc.Cases) > caseScoresMaxCases {
		doc.Cases = doc.Cases[:caseScoresMaxCases]
		doc.Truncated = true
	}
	for i := range doc.Cases {
		pts := doc.Cases[i].Points
		if len(pts) > caseScoresMaxPointsPerCase {
			pts = pts[len(pts)-caseScoresMaxPointsPerCase:]
			doc.Cases[i].Points = pts
		}
		// Keep latest_score coherent with the (possibly trimmed) tail.
		if len(pts) > 0 {
			last := pts[len(pts)-1].Score
			doc.Cases[i].LatestScore = &last
		}
	}
	if len(doc.MetricEvolution) > caseScoresMaxMetricPoints {
		doc.MetricEvolution = doc.MetricEvolution[len(doc.MetricEvolution)-caseScoresMaxMetricPoints:]
		doc.Truncated = true
	}

	raw, err := json.Marshal(doc)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "marshal: "+err.Error())
		return
	}
	docID := body.App + "/" + body.Loop
	if err := meDocSave(body.UserSub, meDocKindCaseScores, docID, string(raw)); err != nil {
		fail(c, http.StatusInternalServerError, 1500, "save: "+err.Error())
		return
	}
	ok(c, "ok", gin.H{"app": body.App, "loop": body.Loop, "cases": len(doc.Cases)})
}

// casebookScoresFromDoc reads the materialized per-case score doc for
// (user, app, loop) from me_docs and returns the same
// (scores, metricEvolution, scoredVia) triple casebookScoresFromExperiments
// produces — so the caller can merge/attach identically. Empty triple when no
// doc exists (single-node path, or a loop the scheduler hasn't reported yet).
//
// scoredVia is tagged "db_case_scores" (or "db_" + the scheduler's own
// attribution when present) so the UI/probe can see the cross-node provenance.
func casebookScoresFromDoc(userSub, app, loop string) (map[string][]casebookScorePoint, []casebookMetricEvolution, string) {
	if loop == "" {
		return nil, nil, ""
	}
	raw, has, err := meDocGet(userSub, meDocKindCaseScores, app+"/"+loop)
	if err != nil || !has || raw == "" {
		return nil, nil, ""
	}
	var doc caseScoresDoc
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return nil, nil, ""
	}

	scores := map[string][]casebookScorePoint{}
	for _, cs := range doc.Cases {
		if cs.CaseID == "" {
			continue
		}
		pts := cs.Points
		// Ensure oldest→newest (attachScores picks the last as latest).
		sort.Slice(pts, func(i, j int) bool { return pts[i].Ts < pts[j].Ts })
		scores[cs.CaseID] = pts
	}

	// Metric evolution: group the flat {ts, metric, value} rows into per-metric
	// series (same casebookMetricEvolution shape the on-disk builder returns).
	byMetric := map[string][]casebookMetricPoint{}
	order := []string{}
	for _, mp := range doc.MetricEvolution {
		if mp.Metric == "" || mp.Ts == "" {
			continue
		}
		if _, seen := byMetric[mp.Metric]; !seen {
			order = append(order, mp.Metric)
		}
		byMetric[mp.Metric] = append(byMetric[mp.Metric], casebookMetricPoint{Ts: mp.Ts, V: mp.Value})
	}
	sort.Strings(order)
	evo := []casebookMetricEvolution{}
	for _, m := range order {
		pts := byMetric[m]
		sort.Slice(pts, func(i, j int) bool { return pts[i].Ts < pts[j].Ts })
		if len(pts) >= 2 { // a trajectory needs at least two points (local rule)
			evo = append(evo, casebookMetricEvolution{Metric: m, Points: pts})
		}
	}

	if len(scores) == 0 {
		return nil, nil, ""
	}
	via := "db_case_scores"
	if doc.ScoredVia != "" {
		via = "db_" + doc.ScoredVia
	}
	return scores, evo, via
}
