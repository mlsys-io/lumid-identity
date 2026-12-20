package handler

// A run's measurements, and the log of one (2026-12-11, operator on the run page: "is there a way to view
// running details (during and after the run)" → "it must be as detailed as possible. see what
// logs/results/resource usage can be shown").
//
//	GET /me/runs/measurements?run_id=scheduled:<app>:<workflow>:<ts>
//	GET /me/runs/measurements?app=&workflow=&ts=<ts>      (a run still in flight)
//	GET /me/runs/measurements/logs?key=<measurement>&limit=
//
// Every measurement a run asked for carries the run's id (LumidOS sets LUMID_RUN_ID =
// scheduled:<app>:<workflow>:<cycle dir>), so this is the one live view of a running run's service
// steps: each appears as it is asked for, then admitted, then settled, with what it used.
//
// A run pressed in Studio is listed (identity's in-flight row) under the moment it was pressed, a
// second or two before the scheduler names its cycle dir — so the in-flight form takes the pressed
// ts and answers the run of that workflow whose own ts is the nearest at or after it (within
// runMatchWindow).
//
// The log is the measurement's FlowMesh job log, read with the executor's credential (the job runs
// as the service's owner), for anyone who asked for that measurement. Entries are cut down to
// time, level, source and message: no owner or node ids.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"

	"github.com/gin-gonic/gin"
)

// runMatchWindow: how far after the pressed moment a run's own ts may be.
const runMatchWindow = 10 * time.Minute

// runTS parses a cycle dir id ("20261211T074643Z").
func runTS(ts string) (time.Time, bool) {
	t, err := time.Parse("20060102T150405Z", ts)
	return t, err == nil
}

// nearestRunID: among run ids of one workflow, the one whose ts is the nearest at or after `pressed`
// (within runMatchWindow); "" when none.
func nearestRunID(runIDs []string, pressed time.Time) string {
	best, bestAt := "", time.Time{}
	for _, id := range runIDs {
		parts := strings.SplitN(id, ":", 4)
		if len(parts) != 4 {
			continue
		}
		at, valid := runTS(parts[3])
		if !valid || at.Before(pressed) || at.Sub(pressed) > runMatchWindow {
			continue
		}
		if best == "" || at.Before(bestAt) {
			best, bestAt = id, at
		}
	}
	return best
}

// runLogKeep: the fields of a FlowMesh log event a run page shows.
var runLogKeep = []string{"ts", "level", "logger", "message", "stream", "type", "task_id", "source"}

// trimRunLog cuts FlowMesh's {entries:[{cursor, event:{…}}], next_cursor, prev_cursor} (or the
// archived form of it) down to [{cursor, ts, level, logger, message, …}], in the order given
// (oldest first, as FlowMesh and the archive both answer).
func trimRunLog(raw any) []gin.H {
	var m map[string]any
	if b, err := json.Marshal(raw); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	entries, _ := m["entries"].([]any)
	out := make([]gin.H, 0, len(entries))
	for _, e := range entries {
		em, _ := e.(map[string]any)
		ev, _ := em["event"].(map[string]any)
		if ev == nil {
			continue
		}
		row := gin.H{"cursor": em["cursor"]}
		for _, k := range runLogKeep {
			if v, found := ev[k]; found && v != nil && v != "" {
				row[k] = v
			}
		}
		out = append(out, row)
	}
	return out
}

func timeOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UTC().Format(time.RFC3339)
}

// measurementWhere: where a measurement ran, in words, for every executor (2026-12-13, operator on a
// Quant Lab Backtest row showing only dashes: "why no those metrics?"). A fleet job names its site; the
// other executors are one known place each.
func measurementWhere(row models.MeasureResult) string {
	if id, valid := parseFleetJobID(row.ExecutorRef); valid {
		if id.Kind == fleetKindFM {
			return "GPU fleet · " + id.Site
		}
		return "Lumilake · " + id.Site
	}
	switch row.Executor {
	case "lqt":
		return "LQT backtest worker · cloud"
	case "llm":
		if m := strings.TrimPrefix(row.ExecutorRef, "llm:"); m != "" && m != row.ExecutorRef {
			return "LLM pool · " + m
		}
		return "LLM pool"
	case appCommandExecutor:
		app, _ := splitOfferID(row.Instrument)
		return "Command service · " + app + " (home scheduler, model calls on the LLM line)"
	}
	return ""
}

// measurementFree: an executor that charges nothing and runs on no GPU (the backtest worker replays
// tape on CPU). Its cost is a real 0, not "unknown".
func measurementFree(row models.MeasureResult) bool { return row.Executor == "lqt" }

// secondsBetween: whole-ms seconds from a to b, or nil when either is unknown or b is before a.
func secondsBetween(a, b *time.Time) any {
	if a == nil || b == nil || b.Before(*a) {
		return nil
	}
	return float64(b.Sub(*a).Milliseconds()) / 1000
}

// measurementTimes: when it was asked, started and ended, and how long it waited and ran. A REUSED
// measurement (served from an earlier identical one, or joined to one already running) did not run
// for this request: it keeps the original run's started/ended, ran_s and place, says reused, and
// says when it was measured (measured_at), so the page can say "reused · ran 9 s at 16:57".
func measurementTimes(e gin.H, req models.MeasureRequest, row models.MeasureResult) {
	asked := req.CreatedAt
	started := row.AdmittedAt
	if started == nil && row.Status != "queued" && !row.ClaimedAt.IsZero() {
		c := row.ClaimedAt
		started = &c
	}
	e["started_at"] = timeOrNil(started)
	e["ran_s"] = secondsBetween(started, row.SettledAt)
	reused := row.ChargedRequestID != 0 && req.ID != row.ChargedRequestID &&
		(req.Outcome == "cached" || req.Outcome == "joined")
	if !reused && req.Outcome == "cached" {
		reused = true // a cached answer with no charged request on record is still not this request's run
	}
	e["reused"] = reused
	if reused {
		e["measured_at"] = timeOrNil(row.SettledAt)
		e["waited_s"] = 0.0
		return
	}
	e["waited_s"] = secondsBetween(&asked, started)
}

// measurementRow: one of a run's measurements, in the run page's terms.
func measurementRow(req models.MeasureRequest, row models.MeasureResult) gin.H {
	e := gin.H{"key": row.Key, "instrument": row.Instrument, "version": row.Version, "service": row.Service,
		"status": row.Status, "outcome": req.Outcome, "asked_at": req.CreatedAt.UTC().Format(time.RFC3339),
		"admitted_at": timeOrNil(row.AdmittedAt), "settled_at": timeOrNil(row.SettledAt),
		"gpu_s": row.GPUS, "cpu_s": row.CPUS, "gpu_type": row.GPUType, "metered": row.Metered,
		"cost_usd": row.CostUSD, "tokens_in": row.TokensIn, "tokens_out": row.TokensOut}
	if row.Error != "" {
		e["error"] = row.Error
	}
	measurementTimes(e, req, row)
	if w := measurementWhere(row); w != "" {
		e["where"] = w
	}
	if measurementFree(row) {
		if row.CostUSD == nil {
			e["cost_usd"] = 0.0
		}
		if row.GPUS == nil {
			e["gpu_s"] = 0.0
		}
	}
	if reused, _ := e["reused"].(bool); reused {
		// The run that measured it paid; this request reused it and costs nothing.
		if c, isNum := e["cost_usd"].(*float64); isNum && c != nil {
			e["saved_usd"] = *c
		} else if c, isNum := e["cost_usd"].(float64); isNum {
			e["saved_usd"] = c
		}
		e["cost_usd"] = 0.0
	}
	if s, found := serviceByID(row.Service); found {
		e["title"] = s.Title
	}
	if row.Executor == appCommandExecutor && (row.Status == "queued" || row.Status == "running") &&
		row.AdmittedAt != nil {
		// While it runs: the model calls it has made as the caller so far, and
		// the command's own progress ("14 of 36 questions") when it posts one.
		u := commandInnerUsage(&row)
		e["llm_so_far"] = gin.H{"calls": u.Calls, "running": u.Running, "reused": u.Reused,
			"cost_usd": u.CostUSD, "tokens_in": u.TokensIn, "tokens_out": u.TokensOut}
		if p := commandProgressOf(context.Background(), row.Key); p != nil {
			e["progress"] = p
		}
	}
	if line := serviceLineFor(&row); line != nil && !line.Admitted {
		words := serviceLineWords(*line)
		if row.HeldReason != "" && line.Held != "paused" {
			words += " · " + row.HeldReason
		}
		e["words"] = words
	}
	if id, valid := parseFleetJobID(row.ExecutorRef); valid {
		e["job_site"] = id.Site
		e["has_log"] = id.Kind == fleetKindFM
	}
	return e
}

// measureNestDepth: how deep a run's measurements are followed (the run's own,
// then what a command service among them asked for).
const measureNestDepth = 3

// MeRunMeasurements: GET /me/runs/measurements — a run's measurements, oldest first.
func MeRunMeasurements(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	runID := strings.TrimSpace(c.Query("run_id"))
	if runID == "" {
		app, wf, ts := c.Query("app"), c.Query("workflow"), c.Query("ts")
		pressed, valid := runTS(ts)
		if !slugRe.MatchString(app) || !slugRe.MatchString(wf) || !valid {
			fail(c, http.StatusBadRequest, 1400, "give run_id, or app, workflow and ts")
			return
		}
		runID = "scheduled:" + app + ":" + wf + ":" + ts
		var n int64
		common.DB.Model(&models.MeasureRequest{}).Where("user_sub = ? AND run_id = ?", sub, runID).Count(&n)
		if n == 0 && runProgressOf(c.Request.Context(), sub, runID) == nil {
			var ids []string
			common.DB.Model(&models.MeasureRequest{}).Distinct("run_id").
				Where("user_sub = ? AND run_id LIKE ? AND created_at >= ?", sub,
					"scheduled:"+escapeLike(app)+":"+escapeLike(wf)+":%", pressed.Add(-time.Minute)).
				Limit(50).Pluck("run_id", &ids)
			// A run the runner reports steps for is found even before it asks for a measurement.
			ids = append(ids, runProgressRunIDs(c.Request.Context(), sub, app, wf)...)
			if near := nearestRunID(ids, pressed); near != "" {
				runID = near
			}
		}
	} else if _, _, valid := runOf(runID); !valid {
		fail(c, http.StatusBadRequest, 1400, "run_id must be scheduled:<app>:<workflow>:<ts>")
		return
	}
	var reqs []models.MeasureRequest
	common.DB.Where("user_sub = ? AND run_id = ?", sub, runID).Order("id").Limit(200).Find(&reqs)
	items := []gin.H{}
	seen := map[string]bool{}
	admin := isAdminRole(currentUserRole(c))
	placed := 0 // at most a few FlowMesh reads per call
	// A command service that measures with another service (grade_tweets asks
	// quant-research.backtest) files that request under its own run id,
	// "cmd:<its key>". Those are part of this run too: listed after the one that
	// asked, marked with it (via), two levels deep at most.
	via := map[string]string{}
	for depth, level := 0, reqs; len(level) > 0 && depth < measureNestDepth; depth++ {
		var parents []string
		for _, r := range level {
			if !seen[r.Key] {
				parents = append(parents, appCommandRunPrefix+r.Key)
			}
		}
		var next []models.MeasureRequest
		for _, r := range level {
			if seen[r.Key] {
				continue
			}
			seen[r.Key] = true
			var row models.MeasureResult
			if common.DB.First(&row, "mkey = ?", r.Key).Error != nil {
				continue
			}
			// A command's own model calls are its cost, already summed on its row
			// (llm_so_far, cost), not a service it used: one row per call would bury the list.
			if depth > 0 && row.Instrument == llmInstrument {
				continue
			}
			e := measurementRow(r, row)
			if v := via[r.RunID]; v != "" {
				e["via"] = v
			}
			if placed < 3 {
				if p := runningPlacement(c, row, admin); p != nil {
					e["placement"] = p
					placed++
				}
			}
			items = append(items, e)
			via[appCommandRunPrefix+r.Key] = fmt.Sprint(e["instrument"])
		}
		if len(parents) > 0 {
			common.DB.Where("user_sub = ? AND run_id IN ?", sub, parents).Order("id").Limit(200).Find(&next)
		}
		level = next
	}
	out := gin.H{"run_id": runID, "items": items}
	// The run's steps as they go (LumidOS pushes them; see run_progress.go).
	if p := runProgressOf(c.Request.Context(), sub, runID); p != nil {
		// A command service's own progress shows on the step that measures with it.
		live := map[string]map[string]any{}
		for _, e := range items {
			if pr, isMap := e["progress"].(map[string]any); isMap {
				live[fmt.Sprint(e["instrument"])] = pr
			}
		}
		foldCommandProgress(p["steps"], live)
		out["steps"] = p["steps"]
		out["current"] = p["current"]
		out["steps_at"] = p["at"]
	}
	ok(c, "", out)
}

// MeRunMeasurementLogs: GET /me/runs/measurements/logs?key=&limit= — the FlowMesh job log of a
// measurement the caller asked for.
func MeRunMeasurementLogs(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	key := strings.TrimSpace(c.Query("key"))
	var n int64
	common.DB.Model(&models.MeasureRequest{}).Where("user_sub = ? AND mkey = ?", sub, key).Count(&n)
	if key == "" || n == 0 {
		fail(c, http.StatusNotFound, 1404, "no such measurement of yours")
		return
	}
	var row models.MeasureResult
	if common.DB.First(&row, "mkey = ?", key).Error != nil {
		fail(c, http.StatusNotFound, 1404, "no such measurement of yours")
		return
	}
	id, valid := parseFleetJobID(row.ExecutorRef)
	if !valid || id.Kind != fleetKindFM {
		fail(c, http.StatusConflict, 1409, "this measurement has no job log (it was answered without a fleet job)")
		return
	}
	bearer, err := fleetReadBearer(row.ExecutorSub, id.Kind)
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, err.Error())
		return
	}
	limit := 300
	if v, err := strconv.Atoi(c.Query("limit")); err == nil && v > 0 {
		limit = min(v, 1000)
	}
	url := fleetSiteBase(id.Kind, id.Site) + "/api/v1/workflows/" + id.Native + "/logs?limit=" + strconv.Itoa(limit)
	b, code := fleetDo(c.Request.Context(), fleetCall{method: http.MethodGet, url: url, bearer: bearer})
	var raw any
	archived := false
	if code == http.StatusNotFound {
		if a, found := fleetArchivedLogs(c, id, bearer, limit); found {
			raw, archived = map[string]any(a), true
		}
	}
	if raw == nil {
		if code < 200 || code >= 300 {
			failUpstream(c, code, b)
			return
		}
		raw = fleetJSON(b)
	}
	ok(c, "", gin.H{"key": key, "site": id.Site, "status": row.Status, "archived": archived,
		"terminal": row.Status != "queued" && row.Status != "running", "entries": trimRunLog(raw)})
}
