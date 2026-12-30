package handler

// Live step progress (2026-12-11, operator: "yes, add live step progress in LumidOS").
//
//	POST /internal/app-run-progress   (bridge secret or the run's own credential)
//	     {user_sub, app, loop, run_ts, steps: [{id, status, started_at?, ended_at?, …}], current, at}
//
// LumidOS's runner (sdk/apps/run_progress.py) pushes a compact snapshot of ALL the run's steps as each step
// starts and ends. The run record (/internal/app-runs) only lands when the run ends, so this is what lets
// Studio's run page follow a run in flight step by step. Only the newest snapshot per run is kept, in Redis
// (shared by both replicas), for runProgressTTL; nothing here is durable — the run record is.
//
// Read back with the run's measurements (GET /me/runs/measurements → steps, current, steps_at).

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"lumid_identity/internal/common"

	"github.com/gin-gonic/gin"
)

const (
	runProgressTTL      = 6 * time.Hour
	runProgressMaxSteps = 60
	runProgressMaxBytes = 64 << 10
)

var runProgressStatuses = map[string]bool{
	"pending": true, "running": true, "done": true, "failed": true, "skipped": true,
	"filtered": true, "held": true, "reused": true,
}

// runProgressKey: one hash per person + workflow, a field per run ts.
func runProgressKey(sub, app, loop string) string {
	return "runprog:" + sub + ":" + app + ":" + loop
}

type runProgressBody struct {
	UserSub string           `json:"user_sub"`
	App     string           `json:"app"`
	Loop    string           `json:"loop"`
	RunTs   string           `json:"run_ts"`
	Steps   []map[string]any `json:"steps"`
	Current string           `json:"current"`
	At      float64          `json:"at"`
}

// cleanProgressSteps keeps what the run page shows, and nothing else, from each step.
func cleanProgressSteps(in []map[string]any) []map[string]any {
	if len(in) > runProgressMaxSteps {
		in = in[:runProgressMaxSteps]
	}
	out := make([]map[string]any, 0, len(in))
	for _, s := range in {
		id, _ := s["id"].(string)
		st, _ := s["status"].(string)
		if id == "" || !runProgressStatuses[st] {
			continue
		}
		row := map[string]any{"id": clipStr(id, 80), "status": st}
		for _, k := range []string{"started_at", "ended_at", "duration_s", "attempts"} {
			if v, ok := s[k].(float64); ok {
				row[k] = v
			}
		}
		for _, k := range []string{"kind", "service", "measured_on", "reason", "said"} {
			if v, ok := s[k].(string); ok && v != "" {
				row[k] = clipStr(v, 300)
			}
		}
		if p := cleanStepProgress(s["progress"]); p != nil {
			row["progress"] = p
		}
		if m, ok := s["metrics"].(map[string]any); ok {
			nums := map[string]any{}
			for k, v := range m {
				if f, ok := v.(float64); ok && len(nums) < 6 {
					nums[clipStr(k, 60)] = f
				}
			}
			if len(nums) > 0 {
				row["metrics"] = nums
			}
		}
		out = append(out, row)
	}
	return out
}

// cleanStepProgress keeps a running step's progress inside it ({done, total,
// unit, text, at}): non-negative numbers, a unit of at most 24 chars, a text of
// at most 300. Nil when nothing usable is left.
func cleanStepProgress(v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	if f, ok := m["done"].(float64); ok && f >= 0 && !math.IsInf(f, 0) {
		out["done"] = f
	}
	if f, ok := m["total"].(float64); ok && f > 0 && !math.IsInf(f, 0) {
		out["total"] = f
	}
	if u, ok := m["unit"].(string); ok && u != "" && len(out) > 0 {
		out["unit"] = clipStr(u, 24)
	}
	if t, ok := m["text"].(string); ok && t != "" {
		out["text"] = clipStr(t, 300)
	}
	if len(out) == 0 {
		return nil
	}
	if f, ok := m["at"].(float64); ok && f > 0 {
		out["at"] = f
	}
	return out
}

func clipStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) { // never cut a "·" in half
		n--
	}
	return s[:n]
}

// InternalAppRunProgress: POST /internal/app-run-progress.
func InternalAppRunProgress(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, runProgressMaxBytes)
	var b runProgressBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body")
		return
	}
	if b.UserSub == "" || !slugRe.MatchString(b.App) || !slugRe.MatchString(b.Loop) {
		fail(c, http.StatusBadRequest, 1400, "user_sub, app and loop required")
		return
	}
	if _, valid := runTS(b.RunTs); !valid {
		fail(c, http.StatusBadRequest, 1400, "run_ts must be a cycle id (20060102T150405Z)")
		return
	}
	if !allowRunAppWrite(c, b.UserSub, b.App) {
		return
	}
	if common.Redis == nil {
		// Live progress is a nicety: without Redis it is dropped, never an error for the run.
		ok(c, "", gin.H{"kept": false})
		return
	}
	val, _ := json.Marshal(gin.H{"steps": cleanProgressSteps(b.Steps), "current": clipStr(b.Current, 80), "at": b.At})
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	key := runProgressKey(b.UserSub, b.App, b.Loop)
	pipe := common.Redis.TxPipeline()
	pipe.HSet(ctx, key, b.RunTs, val)
	pipe.Expire(ctx, key, runProgressTTL)
	if _, err := pipe.Exec(ctx); err != nil {
		ok(c, "", gin.H{"kept": false})
		return
	}
	ok(c, "", gin.H{"kept": true})
}

// runProgressOf: the newest snapshot of a run's steps, if the runner pushed one (nil otherwise).
func runProgressOf(ctx context.Context, sub, runID string) gin.H {
	app, loop, valid := runOf(runID)
	if !valid || common.Redis == nil {
		return nil
	}
	ts := runID[strings.LastIndex(runID, ":")+1:]
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, err := common.Redis.HGet(ctx, runProgressKey(sub, app, loop), ts).Result()
	if err != nil || raw == "" {
		return nil
	}
	var v gin.H
	if json.Unmarshal([]byte(raw), &v) != nil {
		return nil
	}
	return v
}

// runProgressRunIDs: the runs of a workflow the runner has pushed progress for (to find a run in flight
// from the moment it was pressed, before any measurement names it).
func runProgressRunIDs(ctx context.Context, sub, app, loop string) []string {
	if common.Redis == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tss, err := common.Redis.HKeys(ctx, runProgressKey(sub, app, loop)).Result()
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(tss))
	for _, ts := range tss {
		out = append(out, "scheduled:"+app+":"+loop+":"+ts)
	}
	return out
}
