package handler

// /me/services — the shared services and their lines (2026-12-10; the rule is
// in service_line.go).
//
//   GET   /me/services                 both tiers: each app service's supply, how busy
//                                      it is, its line and YOUR quota; the platform ones
//   GET   /me/services/detail?id=      one service: its line (yours named, others
//                                      "another person"), default setup, recent durations
//   GET   /me/services/mine?app=&run_id=  your waiting and running items (the in-app line)
//   POST  /me/services/cancel {key}    the operator or the service's owner: any item;
//                                      you: your own, if nobody else joined it
//   PATCH /me/services?id=             capacity, per-user limits, pause, default setup
//                                      (the operator or the service's owner)

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// ── Words ───────────────────────────────────────────────────────────────

// serviceLineWords: where a waiting item stands, in words.
func serviceLineWords(l lineInfo) string {
	switch l.Held {
	case "paused":
		if l.PausedReason != "" {
			return l.Title + " is paused: " + l.PausedReason
		}
		return l.Title + " is paused by its owner"
	case "your_quota":
		if strings.HasPrefix(l.Service, fleetLineIDPrefix) {
			return fmt.Sprintf("waiting for your earlier GPU job to finish (#%d in line for %s)", l.Position, l.Title)
		}
		if strings.HasPrefix(l.Service, sandboxLineIDPrefix) {
			return fmt.Sprintf("waiting until one of your GPU sandboxes is deleted (#%d in line for %s)", l.Position, l.Title)
		}
		if strings.HasPrefix(l.Service, warehouseLineIDPrefix) {
			return warehouseQuotaWords(l)
		}
		return fmt.Sprintf("waiting for your earlier %s run to finish (#%d in line)", l.Title, l.Position)
	}
	w := fmt.Sprintf("#%d in line for %s", l.Position, l.Title)
	if l.ETAS != nil {
		w += " · " + aboutDuration(*l.ETAS)
	}
	return w
}

func aboutDuration(s int) string {
	switch {
	case s < 90:
		return "about a minute"
	case s < 3600:
		return fmt.Sprintf("about %d min", int(math.Round(float64(s)/60)))
	default:
		return fmt.Sprintf("about %.1f h", float64(s)/3600)
	}
}

// cancelledByWords: who cancelled an item, as the viewer reads it.
func cancelledByWords(row *models.MeasureResult, viewer string) string {
	switch {
	case row.CancelledBy == viewer:
		return "you cancelled it"
	case row.CancelledBy == row.ExecutorSub:
		return "the person who asked for it cancelled it"
	case measureIsAdmin(row.CancelledBy):
		return "the operator cancelled it"
	}
	if s, ok := serviceByID(row.Service); ok && s.OwnerApp != "" {
		return "the owner of " + s.OwnerApp + " cancelled it"
	}
	return "the service's owner cancelled it"
}

// ── Views ───────────────────────────────────────────────────────────────

func serviceSetup(s models.ServiceCatalog) any {
	if strings.TrimSpace(s.DefaultSetup) == "" {
		return nil
	}
	var v any
	if json.Unmarshal([]byte(s.DefaultSetup), &v) != nil {
		return nil
	}
	return v
}

func serviceUsedToday(id, sub string) int64 {
	var n int64
	if strings.HasPrefix(id, fleetLineIDPrefix) {
		// Jobs that joined the line in the last 24 h, except ones cancelled before they started.
		common.DB.Model(&models.MeFleetJob{}).
			Where("line_service = ? AND user_sub = ? AND created_at > ? AND NOT (status = ? AND admitted_at IS NULL)",
				id, sub, time.Now().Add(-24*time.Hour), "canceled").Count(&n)
		return n
	}
	common.DB.Model(&models.MeasureResult{}).
		Where("service = ? AND executor_sub = ? AND claimed_at > ? AND status <> ? AND cancelled_by = ''",
			id, sub, time.Now().Add(-24*time.Hour), "not_measured").Count(&n)
	return n
}

// serviceView: one service as the list and the detail show it to `sub`.
func serviceView(s models.ServiceCatalog, sub string, rows []models.MeasureResult) gin.H {
	item := gin.H{"id": s.ID, "tier": s.Tier, "title": s.Title, "about": s.About}
	if !hasLine(s) {
		return item
	}
	busy, waiting, youRunning, youWaiting := 0, 0, 0, 0
	for _, r := range rows {
		mine := r.ExecutorSub == sub
		if r.AdmittedAt != nil {
			busy++
			if mine {
				youRunning++
			}
		} else {
			waiting++
			if mine {
				youWaiting++
			}
		}
	}
	item["owner_app"] = s.OwnerApp
	item["executor"] = s.Executor
	if s.OwnerSub != "" {
		// Which published app offers it ("<owner_sub>/<app>", the marketplace slug).
		item["offered_by"] = s.OwnerSub + "/" + s.OwnerApp
	}
	// The names its measurements go by (an old instrument name, a public
	// module "<owner>/<alias>"), so a client can match a service it shows.
	aliases := []string{}
	for _, a := range strings.Split(s.Aliases, ",") {
		if a = strings.TrimSpace(a); a != "" {
			aliases = append(aliases, a)
		}
	}
	item["aliases"] = aliases
	capacity := s.Capacity
	if isSandboxLine(s) {
		capacity = sandboxSupply(s).Capacity // no more than the site's GPUs
	}
	item["capacity"], item["busy"], item["waiting"] = capacity, busy, waiting
	item["paused"] = s.Paused
	if s.Paused && s.PausedReason != "" {
		item["paused_reason"] = s.PausedReason
	}
	item["limits"] = gin.H{"per_user_running": s.PerUserRunning, "per_user_daily": s.PerUserDaily,
		"per_user_line": s.PerUserLine}
	if setup := serviceSetup(s); setup != nil {
		item["default_setup"] = setup
	}
	// How long a new arrival would wait: behind everyone waiting now.
	if m := serviceMedianSeconds(s.ID); m != nil && s.Capacity > 0 {
		item["typical_s"] = int(math.Round(*m))
		if !s.Paused {
			item["eta_s"] = int(math.Ceil(float64(waiting+1)/float64(s.Capacity)) * *m)
		}
	}
	// Your own quotas: scaled by role (super_admin 0 = no limit, admin 2x).
	you := gin.H{"running": youRunning, "waiting": youWaiting, "running_quota": personLimit(sub, s.PerUserRunning)}
	if daily := personLimit(sub, s.PerUserDaily); daily > 0 {
		you["today"], you["daily_quota"] = serviceUsedToday(s.ID, sub), daily
	}
	item["you"] = you
	item["can_manage"] = serviceCanManage(sub, s)
	return item
}

// MeServices: GET /me/services.
func MeServices(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	apps, platform := []gin.H{}, []gin.H{}
	for _, s := range serviceCatalog() {
		switch {
		case s.Tier == "app":
			apps = append(apps, serviceView(s, sub, activeRowsFor(s)))
		case hasLine(s):
			// A platform service with a line (Fleet GPUs per site).
			platform = append(platform, serviceView(s, sub, activeRowsFor(s)))
		default:
			item := serviceView(s, sub, nil)
			if s.Executor == llmPlatformExecutor {
				withLLMLine(c.Request.Context(), item) // the SoC relay's line (llm_line.go)
			}
			platform = append(platform, item)
		}
	}
	ok(c, "", gin.H{"apps": apps, "platform": platform, "line_on": serviceLineOn()})
}

// requestLabels: the newest labels `sub` asked for `key` under.
func requestLabels(sub, key string) (app, workflow, runID string) {
	if fleetLineKeyRe.MatchString(key) {
		return fleetLineLabels(key)
	}
	if sandboxLineKeyRe.MatchString(key) {
		return sandboxLineLabels(sub, key)
	}
	if warehouseLineKeyRe.MatchString(key) {
		return warehouseLineLabels(key)
	}
	var r models.MeasureRequest
	if common.DB.Where("user_sub = ? AND mkey = ?", sub, key).Order("id DESC").First(&r).Error == nil {
		if a, wf, ok := runOf(r.RunID); ok {
			// The run that asked names the app and workflow it belongs to; the
			// caller's own labels may name the service's app instead (a step of
			// My Serving Lab calling MLSys Research's helper sends app=mlsys-research).
			return a, wf, r.RunID
		}
		return r.App, r.Workflow, r.RunID
	}
	return "", "", ""
}

// runOf: the app and workflow of a run id "scheduled:<app>:<workflow>:<ts>".
func runOf(runID string) (app, workflow string, ok bool) {
	parts := strings.SplitN(runID, ":", 4)
	if len(parts) != 4 || parts[0] != "scheduled" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// MeServiceDetail: GET /me/services/detail?id=.
func MeServiceDetail(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	s, found := serviceByID(strings.TrimSpace(c.Query("id")))
	if !found {
		fail(c, http.StatusNotFound, 1404, "no such service")
		return
	}
	rows := activeRowsFor(s)
	item := serviceView(s, sub, rows)
	if !hasLine(s) {
		ok(c, "", item)
		return
	}
	manage := serviceCanManage(sub, s)
	lines := lineRowsOf(rows)
	sortLine(lines)
	pos := 0
	line := []gin.H{}
	for _, lr := range lines {
		e := gin.H{"admitted": lr.Admitted, "arrived_at": lr.Arrived.UTC().Format(time.RFC3339)}
		if !lr.Admitted {
			pos++
			e["position"] = pos
		}
		if lr.Sub == sub {
			e["yours"] = true
			e["app"], e["workflow"], e["run_id"] = requestLabels(sub, lr.Key)
		} else {
			e["who"] = "another person"
		}
		if lr.Sub == sub || manage {
			e["key"] = lr.Key
		}
		line = append(line, e)
	}
	item["line"] = line
	if inst, known := measureRegistry[s.Executor]; known {
		item["inputs"] = inst.Inputs
	}
	// Recent durations once admitted, newest first (what the ETA is made of).
	var done []models.MeasureResult
	common.DB.Select("admitted_at, settled_at, status").
		Where("service = ? AND admitted_at IS NOT NULL AND settled_at IS NOT NULL", s.ID).
		Order("settled_at DESC").Limit(serviceETASamples).Find(&done)
	recent := []gin.H{}
	for _, r := range done {
		recent = append(recent, gin.H{"status": r.Status, "seconds": math.Round(r.SettledAt.Sub(*r.AdmittedAt).Seconds()),
			"settled_at": r.SettledAt.UTC().Format(time.RFC3339)})
	}
	item["recent"] = recent
	ok(c, "", item)
}

// MeServicesMine: GET /me/services/mine?app=&run_id= — the caller's waiting and
// running items in any service line, optionally of one app or one run.
func MeServicesMine(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app, runID := strings.TrimSpace(c.Query("app")), strings.TrimSpace(c.Query("run_id"))
	q := common.DB.Model(&models.MeasureRequest{}).Select("DISTINCT measure_requests.mkey").
		Joins("JOIN measure_results ON measure_results.mkey = measure_requests.mkey").
		Where("measure_requests.user_sub = ? AND measure_results.service <> '' AND measure_results.status IN ?",
			sub, []string{"queued", "running"})
	if app != "" {
		// Its own label, or a run of that app (whose step may label the item with the service's app).
		q = q.Where("measure_requests.app = ? OR measure_requests.run_id LIKE ?", app, "scheduled:"+escapeLike(app)+":%")
	}
	if runID != "" {
		q = q.Where("measure_requests.run_id = ?", runID)
	}
	var keys []string
	q.Limit(200).Pluck("measure_requests.mkey", &keys)
	items := []gin.H{}
	for _, key := range keys {
		var row models.MeasureResult
		if common.DB.First(&row, "mkey = ?", key).Error != nil {
			continue
		}
		line := serviceLineFor(&row)
		if line == nil {
			continue
		}
		a, wf, rid := requestLabels(sub, key)
		e := gin.H{"key": key, "service": row.Service, "title": line.Title, "status": row.Status,
			"app": a, "workflow": wf, "run_id": rid, "line": line,
			"arrived_at": row.ClaimedAt.UTC().Format(time.RFC3339)}
		if !line.Admitted {
			// The same words a measure read gives: the line, then why it is
			// held, e.g. "#2 in line · waiting for your earlier backtest".
			words := serviceLineWords(*line)
			if row.HeldReason != "" && line.Held != "paused" {
				words += " · " + row.HeldReason
			}
			e["words"] = words
		}
		items = append(items, e)
	}
	if runID == "" {
		items = append(items, fleetMineItems(sub, app)...)
		if app == "" {
			items = append(items, sandboxMineItems(sub)...)
		}
		items = append(items, warehouseMineItems(sub, app)...)
	}
	ok(c, "", gin.H{"items": items})
}

// MeServicesCancel: POST /me/services/cancel {key}.
func MeServicesCancel(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var b struct {
		Key string `json:"key"`
	}
	if c.ShouldBindJSON(&b) != nil ||
		!(measureKeyRe.MatchString(b.Key) || fleetLineKeyRe.MatchString(b.Key) || sandboxLineKeyRe.MatchString(b.Key) ||
			warehouseLineKeyRe.MatchString(b.Key)) {
		fail(c, http.StatusBadRequest, 1400, "key is required")
		return
	}
	if sandboxLineKeyRe.MatchString(b.Key) {
		serviceCancelSandbox(c, sub, b.Key)
		return
	}
	if warehouseLineKeyRe.MatchString(b.Key) {
		serviceCancelWarehouse(c, sub, b.Key)
		return
	}
	if fleetLineKeyRe.MatchString(b.Key) {
		serviceCancelFleet(c, sub, b.Key)
		return
	}
	var row models.MeasureResult
	if common.DB.First(&row, "mkey = ?", b.Key).Error != nil || row.Service == "" {
		fail(c, http.StatusNotFound, 1404, "no such item in a service line")
		return
	}
	s, _ := serviceByID(row.Service)
	if why := serviceCancelRefusal(sub, s, &row); why != "" {
		fail(c, http.StatusForbidden, 1403, why)
		return
	}
	if row.Status != "queued" && row.Status != "running" {
		fail(c, http.StatusConflict, 1409, "it already finished ("+row.Status+")")
		return
	}
	upstream := serviceCancelUpstream(c, &row)
	now := time.Now()
	res := common.DB.Model(&models.MeasureResult{}).
		Where("mkey = ? AND status IN ?", row.Key, []string{"queued", "running"}).
		Updates(map[string]any{"status": "failed", "error": "cancelled", "cancelled_by": sub, "settled_at": now})
	if res.Error != nil || res.RowsAffected == 0 {
		fail(c, http.StatusConflict, 1409, "it finished while you were cancelling it")
		return
	}
	row.Status, row.Error, row.CancelledBy, row.SettledAt = "failed", "cancelled", sub, &now
	// Its slot (or its place) frees: the next person's turn comes now.
	withServiceLock(s.ID, 2, func() { serviceAdmit(c, s) })
	ok(c, "", gin.H{"key": row.Key, "status": row.Status, "cancelled_by": cancelledByWords(&row, sub),
		"upstream": upstream})
}

// serviceCancelRefusal: "" when `sub` may cancel `row`.
func serviceCancelRefusal(sub string, s models.ServiceCatalog, row *models.MeasureResult) string {
	if serviceCanManage(sub, s) {
		return ""
	}
	if row.ExecutorSub != sub {
		return "only the person who asked for it, the owner of " + s.Title + " or the operator can cancel it"
	}
	var others int64
	common.DB.Model(&models.MeasureRequest{}).Where("mkey = ? AND user_sub <> ?", row.Key, sub).Count(&others)
	if others > 0 {
		return "someone else is waiting for this same measurement, so only the owner of " + s.Title +
			" or the operator can cancel it"
	}
	return ""
}

// serviceCancelUpstream stops an admitted fleet job (best effort) and says
// what happened to it, in words. A backtest claim cannot be withdrawn: it
// finishes upstream, and its result is not used.
func serviceCancelUpstream(c *gin.Context, row *models.MeasureResult) string {
	if row.AdmittedAt == nil || row.ExecutorRef == "" {
		return "it had not started"
	}
	if row.Executor == "lqt" {
		return "the backtest had started; it finishes on its own and its result is not used"
	}
	if row.Executor == appCommandExecutor {
		return appCommandCancel(row)
	}
	if isDispatchRef(row.ExecutorRef) {
		return dispatchCancel(row)
	}
	id, valid := parseFleetJobID(row.ExecutorRef)
	if !valid {
		return "its job could not be read"
	}
	bearer, err := fleetWriteBearer(row.ExecutorSub, id.Kind)
	if err != nil {
		return "its job could not be stopped: " + err.Error()
	}
	_, code := fleetDo(c.Request.Context(), fleetCall{method: http.MethodPost, bearer: bearer,
		url: fleetSiteBase(id.Kind, id.Site) + "/api/v1/workflows/" + id.Native + "/cancel"})
	if code >= 200 && code < 300 {
		return "its job was stopped"
	}
	return fmt.Sprintf("its job could not be stopped (HTTP %d)", code)
}

// MePatchService: PATCH /me/services?id= — supply, pause and default setup.
func MePatchService(c *gin.Context) {
	sub, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	s, found := serviceByID(strings.TrimSpace(c.Query("id")))
	if !found {
		fail(c, http.StatusNotFound, 1404, "no such service")
		return
	}
	if !hasLine(s) {
		fail(c, http.StatusBadRequest, 1400, s.Title+" is a Lumid platform service; its limits are set where it runs")
		return
	}
	if !serviceCanManage(sub, s) {
		fail(c, http.StatusForbidden, 1403, "only the owner of "+s.Title+" or the operator can change it")
		return
	}
	var b struct {
		Capacity       *int            `json:"capacity"`
		PerUserRunning *int            `json:"per_user_running"`
		PerUserDaily   *int            `json:"per_user_daily"`
		PerUserLine    *int            `json:"per_user_line"`
		Paused         *bool           `json:"paused"`
		PausedReason   *string         `json:"paused_reason"`
		DefaultSetup   json.RawMessage `json:"default_setup"`
	}
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	upd, why := servicePatch(s, b.Capacity, b.PerUserRunning, b.PerUserDaily, b.PerUserLine, b.Paused,
		b.PausedReason, b.DefaultSetup)
	if why != "" {
		fail(c, http.StatusBadRequest, 1400, why)
		return
	}
	if len(upd) == 0 {
		fail(c, http.StatusBadRequest, 1400, "nothing to change")
		return
	}
	upd["edited"], upd["updated_by"] = true, sub
	if err := common.DB.Model(&models.ServiceCatalog{}).Where("id = ?", s.ID).Updates(upd).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not save: "+err.Error())
		return
	}
	serviceCatalogCache.drop()
	s, _ = serviceByID(s.ID)
	// More room, or resumed: whoever's turn it is starts now.
	withServiceLock(s.ID, 2, func() { lineAdmit(c, s) })
	ok(c, "", serviceView(s, sub, activeRowsFor(s)))
}

// servicePatch validates a change (pure): the columns to update, or why not.
func servicePatch(s models.ServiceCatalog, capacity, running, daily, line *int, paused *bool, reason *string,
	setup json.RawMessage) (map[string]any, string) {
	upd := map[string]any{}
	rng := func(name string, v *int, lo, hi int) string {
		if v == nil {
			return ""
		}
		if *v < lo || *v > hi {
			return fmt.Sprintf("%s must be from %d to %d", name, lo, hi)
		}
		upd[name] = *v
		return ""
	}
	for _, w := range []string{
		rng("capacity", capacity, 0, 64),
		rng("per_user_running", running, 1, 64),
		rng("per_user_daily", daily, 0, 10000),
		rng("per_user_line", line, 0, 1000),
	} {
		if w != "" {
			return nil, w
		}
	}
	if paused != nil {
		upd["paused"] = *paused
		if !*paused {
			upd["paused_reason"] = ""
		}
	}
	if reason != nil {
		r := strings.TrimSpace(*reason)
		if len(r) > 300 {
			return nil, "the reason is at most 300 characters"
		}
		if (paused != nil && *paused) || (paused == nil && s.Paused) {
			upd["paused_reason"] = r
		}
	}
	if len(setup) > 0 && string(setup) != "null" {
		if len(setup) > 8<<10 {
			return nil, "the default setup is at most 8 KiB"
		}
		var obj map[string]any
		if json.Unmarshal(setup, &obj) != nil {
			return nil, "the default setup must be a JSON object"
		}
		if why := setupProblem(s, obj); why != "" {
			return nil, why
		}
		canon, _ := canonicalJSON(obj)
		upd["default_setup"] = canon
	}
	return upd, ""
}

// escapeLike: s as a literal inside a MySQL LIKE pattern.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// serviceCancelFleet: POST /me/services/cancel for a Fleet GPU line item.
// Its owner or the operator may cancel it: a waiting one simply ends, a
// started one is cancelled at the compute service.
func serviceCancelFleet(c *gin.Context, sub, key string) {
	row, found := fleetLineRowByKey(key)
	if !found {
		fail(c, http.StatusNotFound, 1404, "no such item in a service line")
		return
	}
	s, _ := serviceByID(row.LineService)
	if row.UserSub != sub && !serviceCanManage(sub, s) {
		fail(c, http.StatusForbidden, 1403, "only the person who asked for it or the operator can cancel it")
		return
	}
	words, done := fleetLineCancel(c.Request.Context(), &row, sub)
	if !done {
		fail(c, http.StatusConflict, 1409, words)
		return
	}
	ok(c, "", gin.H{"key": key, "status": row.Status, "words": words})
}

// fleetMineItems: `sub`'s jobs in the Fleet GPU lines, as /me/services/mine
// lists them (study = app; no run id).
func fleetMineItems(sub, app string) []gin.H {
	q := common.DB.Where("user_sub = ? AND line_service <> '' AND terminal = ? AND (admitted_at IS NOT NULL OR native_id = line_id)",
		sub, false)
	if app != "" {
		q = q.Where("study = ?", app)
	}
	var rows []models.MeFleetJob
	q.Order("created_at, id").Limit(100).Find(&rows)
	items := []gin.H{}
	for _, r := range rows {
		info := fleetLineInfo(r)
		if info == nil {
			continue
		}
		key := fleetLineKey(r)
		a, wf, _ := fleetLineLabels(key)
		status := "queued"
		if info.Admitted {
			status = "running"
		}
		e := gin.H{"key": key, "service": info.Service, "title": info.Title, "status": status,
			"app": a, "workflow": wf, "run_id": "", "line": info,
			"job_id":     fleetJobID{Site: r.Site, Kind: r.Kind, Native: r.LineID}.String(),
			"arrived_at": r.CreatedAt.UTC().Format(time.RFC3339)}
		if !info.Admitted {
			words := serviceLineWords(*info)
			if r.LineReason != "" && info.Held != "paused" {
				words += " · " + r.LineReason
			}
			e["words"] = words
		}
		items = append(items, e)
	}
	return items
}
