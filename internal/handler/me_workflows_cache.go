package handler

import (
	"fmt"
	"time"

	"lumid_identity/internal/common"
)

// scheduledWorkflows rebuilds every installed app's rows on each call (spec decodes, a query per loop, the run
// records). The UI polls /me/workflows every ~20 s per open tab, so the rebuild is kept per user, for at most
// wfCacheTTL and only while nothing that feeds it has changed: a new install / patch / run intent, a recorded run, or
// a spec save moves the version, and the next call rebuilds at once. What changes without a row (a run still in
// flight) is applied fresh after, in MeWorkflows.
const wfCacheTTL = 30 * time.Second

// wfStaleMax: how long an unchanged entry may be answered from while it refreshes behind the request.
const wfStaleMax = 15 * time.Minute

var wfCache = newMemoCache(wfCacheTTL, 512)

// workflowsVersion is a token for "has anything the rows are built from changed": how many intents the user has (one is
// added for every install, patch and run) and how many are still pending or claimed (one finishing, e.g. an install
// completing, moves that), the newest recorded run, and the newest spec save. Index reads only (~20 ms together on
// the real tables; an intent's id is a UUID, so MAX(id) says nothing). ok=false (no database, or a dialect without
// these functions) means: do not cache.
func workflowsVersion(userSub string) (string, bool) {
	if common.DB == nil || userSub == "" {
		return "", false
	}
	var intents, open, runs int64
	var specAt string
	if err := common.DB.Raw("SELECT COUNT(*) FROM me_app_intents WHERE user_sub = ?", userSub).Scan(&intents).Error; err != nil {
		return "", false
	}
	if err := common.DB.Raw("SELECT COUNT(*) FROM me_app_intents WHERE user_sub = ? AND status IN ('pending','claimed')", userSub).Scan(&open).Error; err != nil {
		return "", false
	}
	if err := common.DB.Raw("SELECT COALESCE(MAX(id),0) FROM me_app_runs WHERE user_sub = ?", userSub).Scan(&runs).Error; err != nil {
		return "", false
	}
	if err := common.DB.Raw("SELECT COALESCE(CAST(MAX(updated_at) AS CHAR),'') FROM me_app_specs WHERE user_sub = ?", userSub).Scan(&specAt).Error; err != nil {
		return "", false
	}
	return fmt.Sprintf("%d/%d/%d/%s", intents, open, runs, specAt), true
}

func scheduledWorkflowsCached(userSub string) []WorkflowRow {
	ver, ok := workflowsVersion(userSub)
	if !ok {
		return scheduledWorkflows(userSub)
	}
	// Nothing that feeds it changed (same ver) but the entry is past its ttl: answer with it now and rebuild behind
	// the request. A change moves ver, and that always rebuilds before answering.
	if v, fresh, ok := wfCache.getAny(userSub, ver, wfStaleMax); ok {
		if !fresh {
			wfCache.refresh(userSub, ver, func() any { return scheduledWorkflows(userSub) })
		}
		return append([]WorkflowRow(nil), v.([]WorkflowRow)...)
	}
	defer wfCache.lock(userSub)() // one rebuild; parallel callers wait for it
	if v, hit := wfCache.get(userSub, ver); hit {
		return append([]WorkflowRow(nil), v.([]WorkflowRow)...)
	}
	rows := scheduledWorkflows(userSub)
	wfCache.put(userSub, ver, rows)
	return append([]WorkflowRow(nil), rows...)
}
