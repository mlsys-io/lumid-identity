package handler

// Loop patches a cloud install applied, read back for /me/workflows.
//
// Pause / resume / reschedule queue a patch_loop intent; the scheduler writes
// the tenant's .user-overrides.yaml on ITS disk, which identity does not mount.
// So a cloud install's workflow row kept the spec's values — enabled: true and
// the declared cron — after the scheduler had removed the job: the page kept
// offering "Pause schedule" and a next run that would never come (round 11,
// 2026-11-29: kol_backtests paused, scheduler logged "Removed job", row said
// enabled). Same remedy as appFileOverlays: the applied intents ARE the record.

import (
	"encoding/json"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

type loopPatch struct {
	Enabled  *bool
	Schedule *string
}

const loopPatchScan = 400

// loopPatches: per loop, the latest applied value of each field (enabled,
// schedule) from the user's done patch_loop intents for the app. A fresh
// install after a patch starts from the spec again.
func loopPatches(userSub, app string) map[string]loopPatch {
	if common.DB == nil || userSub == "" || app == "" {
		return nil
	}
	appJSON, _ := json.Marshal(app)
	var rows []models.MeAppIntent
	if err := common.DB.
		Where("user_sub = ? AND action = ? AND status = ? AND payload LIKE ?",
			userSub, "patch_loop", "done", `%"app":`+string(appJSON)+`%`).
		Order("completed_at desc").Limit(loopPatchScan).
		Find(&rows).Error; err != nil || len(rows) == 0 {
		return nil
	}
	var installs []models.MeAppIntent
	_ = common.DB.
		Where("user_sub = ? AND action = ? AND status = ? AND payload LIKE ?",
			userSub, "install", "done", `%`+string(appJSON)+`%`).
		Order("completed_at desc").Limit(1).
		Find(&installs).Error
	return loopPatchesFrom(rows, installs, app)
}

// loopPatchesFrom is loopPatches over already-read rows (newest first), for tests.
func loopPatchesFrom(rows, installs []models.MeAppIntent, app string) map[string]loopPatch {
	out := map[string]loopPatch{}
	for _, r := range rows {
		if len(installs) > 0 && installs[0].CompletedAt != nil && r.CompletedAt != nil && r.CompletedAt.Before(*installs[0].CompletedAt) {
			continue // a reinstall since: the spec's values again
		}
		if !intentApplied(r.Result) {
			continue
		}
		var p struct {
			App      string  `json:"app"`
			Loop     string  `json:"loop"`
			Enabled  *bool   `json:"enabled"`
			Schedule *string `json:"schedule"`
		}
		if json.Unmarshal([]byte(r.Payload), &p) != nil || p.App != app || p.Loop == "" {
			continue
		}
		cur := out[p.Loop]
		if cur.Enabled == nil && p.Enabled != nil {
			cur.Enabled = p.Enabled
		}
		if cur.Schedule == nil && p.Schedule != nil {
			cur.Schedule = p.Schedule
		}
		out[p.Loop] = cur
	}
	return out
}

// intentApplied: a done intent whose result doesn't say it failed.
func intentApplied(result string) bool {
	if result == "" {
		return true
	}
	var r struct {
		OK    *bool  `json:"ok"`
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(result), &r) != nil {
		return true
	}
	return r.Error == "" && (r.OK == nil || *r.OK)
}
