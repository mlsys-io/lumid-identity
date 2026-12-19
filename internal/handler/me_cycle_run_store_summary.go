package handler

// A run's SUMMARY, rebuilt from its run-store row.
//
// When neither identity's disk nor the scheduler can read a cycle dir, the run
// page's detail used to carry only the step timeline: no `summary`, no `ok`, no
// `files`. Everything the runner self-reported about what the run FOUND — the
// command's return (metrics.command_engine), the app's metrics (flattened to the
// top of the blob), the primary metric, a chain's stages, the artifact
// (`outputs`) — sat in me_app_runs and was never served. So a succeeded run
// showed no result, no score and nothing it produced (2026-12-19: onboarding
// check_setup, "four ticks" promised, nothing shown).
//
// The shape is cycle.json's, the one the run page already reads
// (summary.metrics, summary.command_engine, summary.stages, summary.duration_s,
// summary.error), so no reader changes.

import (
	"encoding/json"
	"strings"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// runStorePlatformKeys are the keys the runner itself puts at the top of the
// metrics blob (LumidOS app_runner._self_report_run). Each is copied into the
// summary under its own name; every other top-level key is the app's own
// metric, which the runner flattened there from summary["metrics"].
var runStorePlatformKeys = map[string]bool{
	"command_engine": true, "compute_engine": true, "primary_metric": true,
	"cost": true, "usage": true, "arm": true, "experiment": true,
	"branch_label": true, "parent_run_id": true, "args": true,
	// the run record (LUMID_RUN_RECORD)
	"git": true, "version": true, "inputs": true, "client": true,
}

// runStoreEventKeys are the `events` keys that are cycle.json summary keys too.
var runStoreEventKeys = []string{"stages", "offers", "step_errors", "outcome", "reason", "filtered_at"}

// cycleRunStoreRow is the caller's OWN run-store row for one cycle, or nil.
// Owner-scoped by user_sub, same predicate as cycleComputeJobs.
func cycleRunStoreRow(userID, app, loop, ts string) *models.MeAppRun {
	runTs, ok := cycleIDToRunTs(ts)
	if !ok || userID == "" || common.DB == nil {
		return nil
	}
	var row models.MeAppRun
	if err := common.DB.
		Where("user_sub = ? AND app IN ? AND `loop` = ? AND run_ts = ?", // loop is reserved
			userID, appAliases(app), loop, runTs).
		Take(&row).Error; err != nil {
		return nil
	}
	return &row
}

// runStoreSummary is a cycle.json-shaped summary of one stored run.
func runStoreSummary(r *models.MeAppRun) map[string]any {
	s := map[string]any{"ok": r.Ok}
	if r.DurationS != nil {
		s["duration_s"] = *r.DurationS
	}
	var m map[string]any
	if r.Metrics != "" && json.Unmarshal([]byte(r.Metrics), &m) == nil {
		app := map[string]any{}
		for k, v := range m {
			if runStorePlatformKeys[k] {
				s[k] = v
			} else {
				app[k] = v
			}
		}
		if len(app) > 0 {
			s["metrics"] = app
		}
	}
	if r.Events != nil && *r.Events != "" {
		var ev map[string]any
		if json.Unmarshal([]byte(*r.Events), &ev) == nil {
			for _, k := range runStoreEventKeys {
				if v, has := ev[k]; has && v != nil {
					s[k] = v
				}
			}
		}
	}
	// A failed run's error, by the run list's own rule, so the run page and
	// the list say the same thing.
	if !r.Ok {
		if row, ok := runRowFromStore(*r); ok && row.Reason != "" {
			s["error"] = row.Reason
		}
	}
	return s
}

// runStoreFiles is the run's stored artifact (`outputs`) as the detail's
// `files` map, or nil (none, unreadable, or the truncation marker).
func runStoreFiles(r *models.MeAppRun) map[string]any {
	if r.Outputs == "" {
		return nil
	}
	var o map[string]any
	if json.Unmarshal([]byte(r.Outputs), &o) != nil || len(o) == 0 {
		return nil
	}
	if t, _ := o["_truncated"].(bool); t {
		return nil
	}
	return o
}

// fillFromRunStore adds the stored summary, ok and files to a detail that has
// no summary of its own (no cycle dir was read), and hands the command step
// the command's return as its output — the run page reads a step's
// `output.out` for what the run returned. A detail read from a cycle dir is
// left alone: cycle.json is the richer record of the same run.
func fillFromRunStore(data map[string]any, r *models.MeAppRun) {
	if r == nil || data == nil {
		return
	}
	if _, has := data["summary"]; has {
		return
	}
	s := runStoreSummary(r)
	data["summary"] = s
	data["ok"] = r.Ok
	if f := runStoreFiles(r); f != nil {
		data["files"] = f
	}
	ce, _ := s["command_engine"].(map[string]any)
	if len(ce) == 0 {
		return
	}
	if steps, ok := data["steps"].([]cycleStep); ok {
		for i := range steps {
			if steps[i].StepID == "engine_command" && steps[i].Output == nil {
				steps[i].Output = map[string]any{"out": ce}
				// An older runner's line was just "commands/<module>".
				if steps[i].OK && (steps[i].OutputSummary == "" ||
					strings.HasPrefix(steps[i].OutputSummary, "commands/")) {
					if said := summarizeOutput(ce); said != "" && said != "ok" {
						steps[i].OutputSummary = said
					}
				}
			}
		}
	}
}
