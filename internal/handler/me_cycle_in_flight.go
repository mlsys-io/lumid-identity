package handler

// Runs still in flight, in the run list (2026-11-30).
//
// The list was built from cycle dirs (a cloud pod has none) and the run store,
// which a run reaches only when it ends — so a run was invisible from the
// moment Run was pressed until it finished: 220 s for a scratch umbrella run,
// with Runs, the graph and the run page all saying nothing. The queue the
// press creates (a run_loop intent: pending → claimed → done) IS the in-flight
// record; each pending or claimed one becomes a row, and the fleet job the run
// submitted (named <app>:<workflow>:<run> by the runner, LumidOS #203) rides on
// it so Studio can show the run's live step progress.

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// inFlightWindow bounds how old a still-open run intent may be and still be
// shown as running: a scheduler that died mid-run leaves its claim behind.
const inFlightWindow = 6 * time.Hour

// cycleLiveJob is the fleet job a running run submitted.
type cycleLiveJob struct {
	ID     string `json:"id"`
	Site   string `json:"site"`
	Status string `json:"status"`
}

// inFlightCycleRows are the caller's queued and running runs, newest first,
// minus any that already have a real row in `have`.
func inFlightCycleRows(userSub, appFilter, loopFilter string, have []cycleListItem, now time.Time) []cycleListItem {
	if common.DB == nil || userSub == "" {
		return nil
	}
	q := common.DB.Where("user_sub = ? AND action = ? AND status IN ? AND created_at > ?",
		userSub, "run_loop", []string{"pending", "claimed"}, now.Add(-inFlightWindow))
	if appFilter != "" {
		appJSON, _ := json.Marshal(appFilter)
		q = q.Where("payload LIKE ?", `%"app":`+string(appJSON)+`%`)
	}
	var intents []models.MeAppIntent
	if q.Order("created_at desc").Limit(20).Find(&intents).Error != nil {
		return nil
	}
	out := []cycleListItem{}
	seen := map[string]int{}
	for _, it := range intents {
		app, loop := runIntentTarget(it.Payload)
		if app == "" || loop == "" || (appFilter != "" && app != appFilter) || (loopFilter != "" && loop != loopFilter) {
			continue
		}
		row := inFlightRow(it, app, loop)
		row.Ts = uniqueInFlightTs(seen, app, loop, row.Ts)
		if hasRealRunSince(have, app, loop, it.CreatedAt) {
			continue
		}
		if j := runFleetJob(userSub, app, loop, it.CreatedAt); j != nil {
			row.Job = j
		}
		out = append(out, row)
	}
	return out
}

// inFlightRow is one open run intent as a list row: not a cycle yet, so it
// cannot be opened, only watched.
func inFlightRow(it models.MeAppIntent, app, loop string) cycleListItem {
	return cycleListItem{
		App: app, Loop: loop, Ts: it.CreatedAt.UTC().Format("20060102T150405Z"),
		IntentID: it.ID, Running: true, InFlight: true, Queued: it.Status == "pending",
	}
}

// uniqueInFlightTs keeps two open runs of one workflow from sharing an id.
// Runs pressed together (a version per GPU, a parallel queue) land in the same
// second, and a card linked by that second opened another run (2026-12-15:
// two GPU cards both 20261215T113235Z). The first keeps the plain cycle-id
// form; later ones get "-2", "-3" after it, which every reader that matches the
// cycle-id prefix (the UI's toCycleId / fromCycleId) still parses. seen counts
// ids already handed out for this response.
func uniqueInFlightTs(seen map[string]int, app, loop, ts string) string {
	key := app + "\x00" + loop + "\x00" + ts
	seen[key]++
	if n := seen[key]; n > 1 {
		return ts + "-" + strconv.Itoa(n)
	}
	return ts
}

// runIntentTarget reads app and loop off a run_loop payload.
func runIntentTarget(payload string) (string, string) {
	var p struct {
		App  string `json:"app"`
		Loop string `json:"loop"`
	}
	if json.Unmarshal([]byte(payload), &p) != nil {
		return "", ""
	}
	return strings.TrimSpace(p.App), strings.TrimSpace(p.Loop)
}

// hasRealRunSince: a cycle of app/loop started at or after the press (the
// runner's own ts trails the press by seconds) — the run is listed already.
func hasRealRunSince(have []cycleListItem, app, loop string, pressed time.Time) bool {
	since := pressed.UTC().Add(-5 * time.Second).Format("20060102T150405Z")
	for _, r := range have {
		if r.App == app && r.Loop == loop && !r.InFlight && r.Ts >= since {
			return true
		}
	}
	return false
}

// runFleetJob is the newest fleet job this run submitted: named after its
// app and workflow, created after the press.
func runFleetJob(userSub, app, loop string, pressed time.Time) *cycleLiveJob {
	var row models.MeFleetJob
	err := common.DB.Where("user_sub = ? AND name LIKE ? AND created_at >= ?",
		userSub, likePrefix(app+":"+loop+":"), pressed.Add(-5*time.Second)).
		Order("created_at desc").Take(&row).Error
	if err != nil {
		return nil
	}
	id := fleetJobID{Site: row.Site, Kind: row.Kind, Native: row.NativeID}
	return &cycleLiveJob{ID: id.String(), Site: row.Site, Status: row.Status}
}

// likePrefix escapes LIKE's wildcards in s and appends %.
func likePrefix(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s) + "%"
}

// inFlightWorkflows is the set of "<app>:<loop>" with a run pressed and not
// finished — what makes a workflow's row (and its node on the research map)
// say "Running now" from the press, not only once a cycle dir exists.
func inFlightWorkflows(userSub string, now time.Time) map[string]bool {
	out := map[string]bool{}
	if common.DB == nil || userSub == "" {
		return out
	}
	var intents []models.MeAppIntent
	if common.DB.Select("payload").
		Where("user_sub = ? AND action = ? AND status IN ? AND created_at > ?",
			userSub, "run_loop", []string{"pending", "claimed"}, now.Add(-inFlightWindow)).
		Limit(50).Find(&intents).Error != nil {
		return out
	}
	for _, it := range intents {
		if app, loop := runIntentTarget(it.Payload); app != "" && loop != "" {
			out[app+":"+loop] = true
		}
	}
	return out
}

// MeRunsInFlight — GET /api/v1/me/runs/in-flight[?app=] (2026-12-12).
//
// Operator: "the running job box not appearing" after pressing Run. /me/runs
// (and its stream) list a run only once the run store has it, at the END; a
// run that takes seconds was never "running" there, and a long one only showed
// on its workflow's own Runs list (/me/cycles?loop=, which adds these rows).
// The chat rail's Running box polls this instead: the caller's pressed runs
// still queued or running, one cheap query, no cycle scan.
func MeRunsInFlight(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	rows := inFlightCycleRows(userID, strings.TrimSpace(c.Query("app")), "", nil, time.Now())
	if rows == nil {
		rows = []cycleListItem{}
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{"runs": rows, "count": len(rows)},
	})
}
