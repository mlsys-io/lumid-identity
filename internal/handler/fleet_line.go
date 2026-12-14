package handler

// The Fleet GPU line (services Phase 5, 2026-12-10; operator: "measurement
// waiting queue is needed" → platform services on the same line).
//
// A GPU job sent to POST /me/fleet/jobs for a site that has a line
// (catalog row "fleet-gpu.<site>", executor "fleet-gpu") waits its turn in
// me_fleet_jobs instead of going straight to the compute service, where
// FlowMesh would queue it with no per-person quota. The order is the one every
// service line uses (admit, service_line.go): your running quota first, then
// first come, first served, up to the line's capacity.
//
//   - The caller gets a provisional id, <site>:<kind>:line-<32 hex>, with
//     status "queued" (so clients that poll keep polling) and `line` saying
//     where it stands. The same id finds the job after it starts.
//   - Admission is inline when a slot is free, else by the dispatcher
//     (serviceLinePass), which also re-reads admitted jobs so a finished one
//     frees its slot without anyone polling it.
//   - A job that started its submit and never recorded the result (a replica
//     died in between) is not submitted again: it ends, in words.
//   - Lines read the same way as app services: /me/services (platform group),
//     /me/services/detail, /me/services/queue, /me/services/mine and
//     /me/services/cancel all accept a fleet line's items (key fleet-<hex>).
//
// Not counted (yet): GPU jobs that do not come through /me/fleet/jobs (the
// Sandbox measurement line submits on its own; some clients reach FlowMesh
// directly). The capacity is the catalog's, set by the operator.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	fleetLineExecutor = "fleet-gpu"
	fleetLineIDPrefix = "fleet-gpu."
	// A submit that has not recorded its result after this long is taken as lost.
	fleetLineLostAfter = 3 * time.Minute
)

var (
	fleetLineNativeRe = regexp.MustCompile(`^line-[0-9a-f]{32}$`)
	fleetLineKeyRe    = regexp.MustCompile(`^fleet-[0-9a-f]{32}$`)
)

// hasLine: a service whose work waits in a line (the app services, the Fleet
// GPU lines, the GPU sandbox lines and the data job lines). The other platform services keep
// their own systems.
func hasLine(s models.ServiceCatalog) bool {
	return s.Tier == "app" || s.Executor == fleetLineExecutor || s.Executor == sandboxLineExecutor ||
		s.Executor == warehouseLineExecutor
}

func isFleetLine(s models.ServiceCatalog) bool { return s.Executor == fleetLineExecutor }

// fleetLineKey: the line item key of a fleet row ("fleet-<hex>"), "" if none.
func fleetLineKey(r models.MeFleetJob) string {
	if !fleetLineNativeRe.MatchString(r.LineID) {
		return ""
	}
	return "fleet-" + strings.TrimPrefix(r.LineID, "line-")
}

// fleetUnsubmitted: still waiting (or admitted, its submit not yet recorded).
func fleetUnsubmitted(r models.MeFleetJob) bool {
	return r.LineID != "" && r.NativeID == r.LineID
}

// fleetWantsGPU: anything in the job asks for a GPU — a FlowMesh stage's
// resources.hardware.gpu, or a Lumilake request's hardware.gpu.
func fleetWantsGPU(format, workflow string, hardware map[string]any) bool {
	if _, gpu := hardware["gpu"]; gpu {
		return true
	}
	if format != fleetFormatFlowMesh {
		return false
	}
	var doc any
	if yaml.Unmarshal([]byte(workflow), &doc) != nil {
		return false
	}
	return asksGPU(doc, 0)
}

func asksGPU(v any, depth int) bool {
	if depth > 12 {
		return false
	}
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if k == "hardware" {
				if hw, isMap := x.(map[string]any); isMap {
					if _, gpu := hw["gpu"]; gpu {
						return true
					}
				}
			}
			if asksGPU(x, depth+1) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if asksGPU(x, depth+1) {
				return true
			}
		}
	}
	return false
}

// fleetLineFor: the line a job joins, if any (the line is on, the job wants a
// GPU, and its site has a fleet-gpu row). askGPU, when set, is asked for a
// Lumilake job with no hardware.gpu — only once the site is known to have a
// line, so a site without one costs no call.
func fleetLineFor(site, format string, b fleetRunBody, askGPU func() bool) (models.ServiceCatalog, bool) {
	if !serviceLineOn() {
		return models.ServiceCatalog{}, false
	}
	static := fleetWantsGPU(format, b.Workflow, b.Hardware)
	ask := !static && format == fleetFormatLumilake && askGPU != nil
	if !static && !ask {
		return models.ServiceCatalog{}, false
	}
	s, ok := serviceByIDFresh(fleetLineIDPrefix + site)
	if !ok || !isFleetLine(s) {
		return models.ServiceCatalog{}, false
	}
	if static || askGPU() {
		return s, true
	}
	return models.ServiceCatalog{}, false
}

// fleetLineRequest is what a waiting job submits when its turn comes.
type fleetLineRequest struct {
	Body   fleetRunBody `json:"body"`
	Site   string       `json:"site"`
	Format string       `json:"format"`
	Kind   string       `json:"kind"`
}

func fleetLineNonce() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// fleetLineEnqueue records a GPU job in its site's line and admits whoever's
// turn it is (often this one, at once). Answers 202 with the job as it stands.
func fleetLineEnqueue(c *gin.Context, sub string, s models.ServiceCatalog, b fleetRunBody, site, format, kind string) {
	if s.PerUserDaily > 0 && !lineUnlimited(sub) {
		if n := serviceUsedToday(s.ID, sub); n >= int64(s.PerUserDaily) {
			fail(c, http.StatusTooManyRequests, 1429, "you have used today's "+itoaQ(s.PerUserDaily)+" jobs on "+
				s.Title+"; the count resets over the next 24 hours")
			return
		}
	}
	if s.PerUserLine > 0 && !lineUnlimited(sub) {
		var waiting int64
		common.DB.Model(&models.MeFleetJob{}).
			Where("line_service = ? AND user_sub = ? AND terminal = ? AND admitted_at IS NULL", s.ID, sub, false).
			Count(&waiting)
		if waiting >= int64(s.PerUserLine) {
			fail(c, http.StatusTooManyRequests, 1429, "you already have "+itoaQ(int(waiting))+" jobs waiting for "+
				s.Title+" (at most "+itoaQ(s.PerUserLine)+"); a new one can join when one of them starts")
			return
		}
	}
	req, _ := json.Marshal(fleetLineRequest{Body: b, Site: site, Format: format, Kind: kind})
	native := "line-" + fleetLineNonce()
	row := models.MeFleetJob{
		Site: site, Kind: kind, NativeID: native, UserSub: sub, Format: format,
		Name: fleetClip(b.Name, 128), Study: b.Labels.Study, Experiment: b.Labels.Experiment,
		App: b.App, LumidJob: b.LumidJob, Status: "queued", LineService: s.ID, LineID: native, Request: string(req),
	}
	if err := common.DB.Create(&row).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not put the job in line: "+err.Error())
		return
	}
	withServiceLock(s.ID, 2, func() { fleetLineAdmit(c.Request.Context(), s) })
	_ = common.DB.First(&row, row.ID).Error
	c.JSON(http.StatusAccepted, gin.H{"ret_code": 0, "message": "", "data": fleetJobView(row)})
}

// fleetLineActive: the line's jobs that hold a slot or wait for one.
func fleetLineActive(id string) []models.MeFleetJob {
	var rows []models.MeFleetJob
	common.DB.Where("line_service = ? AND terminal = ? AND (admitted_at IS NOT NULL OR native_id = line_id)", id, false).
		Order("created_at, id").Find(&rows)
	return rows
}

func fleetLineRows(rows []models.MeFleetJob) []lineRow {
	out := make([]lineRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, lineRow{Key: fleetLineKey(r), Sub: r.UserSub, Arrived: r.CreatedAt, Admitted: r.AdmittedAt != nil})
	}
	return out
}

// fleetLineAsMeasure presents the line's jobs in the shape the service views
// read (me_services*.go): key, owner, arrival, admission, why it waits.
func fleetLineAsMeasure(s models.ServiceCatalog) []models.MeasureResult {
	rows := fleetLineActive(s.ID)
	out := make([]models.MeasureResult, 0, len(rows))
	for _, r := range rows {
		status := "queued"
		if r.AdmittedAt != nil {
			status = "running"
		}
		out = append(out, models.MeasureResult{Key: fleetLineKey(r), ExecutorSub: r.UserSub, ClaimedAt: r.CreatedAt,
			AdmittedAt: r.AdmittedAt, HeldReason: r.LineReason, Status: status, Service: s.ID})
	}
	return out
}

// activeRowsFor: a line's items, whatever kind of service it is.
func activeRowsFor(s models.ServiceCatalog) []models.MeasureResult {
	if isFleetLine(s) {
		return fleetLineAsMeasure(s)
	}
	if isSandboxLine(s) {
		return sandboxLineAsMeasure(s)
	}
	if isWarehouseLine(s) {
		return warehouseLineAsMeasure(s)
	}
	return serviceActiveRows(s.ID)
}

// fleetLineInfo: where a fleet job stands in its line now (nil: not in one).
func fleetLineInfo(r models.MeFleetJob) *lineInfo {
	if r.LineService == "" || r.Terminal || !fleetUnsubmitted(r) && r.AdmittedAt == nil {
		return nil
	}
	s, ok := serviceByIDFresh(r.LineService)
	if !ok {
		return nil
	}
	info := lineView(fleetLineRows(fleetLineActive(s.ID)), supplyOf(s), fleetLineKey(r), nil)
	info.Service, info.Title = s.ID, s.Title
	if info.Held == "paused" {
		info.PausedReason = s.PausedReason
	}
	return &info
}

// fleetLineAdmit admits whoever's turn it is and submits them. Call it holding
// the line's lock.
func fleetLineAdmit(ctx context.Context, s models.ServiceCatalog) {
	if fresh, ok := serviceByIDFresh(s.ID); ok {
		s = fresh
	}
	rows := fleetLineActive(s.ID)
	byKey := map[string]*models.MeFleetJob{}
	for i := range rows {
		byKey[fleetLineKey(rows[i])] = &rows[i]
	}
	lines := fleetLineRows(rows)
	supply := supplyOf(s)
	passed := map[string]bool{}
	for range len(lines) {
		var open []lineRow
		for _, l := range lines {
			if !passed[l.Key] {
				open = append(open, l)
			}
		}
		next := admit(open, supply)
		if len(next) == 0 {
			return
		}
		key := next[0]
		row := byKey[key]
		now := time.Now()
		upd := common.DB.Model(&models.MeFleetJob{}).
			Where("id = ? AND admitted_at IS NULL AND terminal = ?", row.ID, false).
			Updates(map[string]any{"admitted_at": now, "line_reason": ""})
		if upd.Error != nil || upd.RowsAffected == 0 {
			passed[key] = true // cancelled, or admitted elsewhere
			continue
		}
		row.AdmittedAt = &now
		for i := range lines {
			if lines[i].Key == key {
				lines[i].Admitted = true
			}
		}
		if !fleetLineSubmit(ctx, row) {
			passed[key] = true // refused at submit: it holds no slot
			for i := range lines {
				if lines[i].Key == key {
					lines[i].Admitted = false
				}
			}
		}
	}
}

// fleetLineSubmit sends an admitted job to its compute service as its owner.
// false when it was refused (the row ends failed, in the service's words).
func fleetLineSubmit(ctx context.Context, row *models.MeFleetJob) bool {
	var req fleetLineRequest
	if json.Unmarshal([]byte(row.Request), &req) != nil {
		fleetLineEnd(row, "failed", "its request could not be read back; run it again")
		return false
	}
	bearer, err := fleetSubmitBearer(row.UserSub, req.Kind, len(req.Body.LumidBinding) > 0)
	if err != nil {
		fleetLineEnd(row, "failed", "could not act for its owner: "+err.Error())
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	call, why, _ := fleetPrepareCall(ctx, row.UserSub, req.Body, req.Site, req.Kind, bearer)
	if why != "" {
		fleetLineEnd(row, "failed", why)
		return false
	}
	body, code := fleetDo(ctx, call)
	if code < 200 || code >= 300 {
		fleetLineEnd(row, "failed", upstreamWords(code, body))
		return false
	}
	resp := fleetJSON(body)
	native := ""
	for _, k := range []string{"workflow_id", "job_id", "id"} {
		if v, isStr := resp[k].(string); isStr && v != "" {
			native = v
			break
		}
	}
	if _, valid := parseFleetJobID(fleetJobID{Site: row.Site, Kind: row.Kind, Native: native}.String()); !valid ||
		fleetLineNativeRe.MatchString(native) {
		fleetLineEnd(row, "failed", "the compute service accepted the job but returned no usable id")
		return false
	}
	nativeStatus, _ := resp["status"].(string)
	status, terminal := fleetStatus(nativeStatus)
	if nativeStatus == "" {
		status, terminal = "queued", false
	}
	common.DB.Model(&models.MeFleetJob{}).Where("id = ?", row.ID).
		Updates(map[string]any{"native_id": native, "status": status, "terminal": terminal, "request": ""})
	row.NativeID, row.Status, row.Terminal, row.Request = native, status, terminal, ""
	return true
}

// upstreamWords: a compute service's refusal, as failUpstream says it.
func upstreamWords(code int, b []byte) string {
	msg := "compute service returned " + itoaQ(code)
	if m := fleetJSON(b); m != nil {
		for _, k := range []string{"detail", "error", "message", "msg"} {
			if v, isStr := m[k].(string); isStr && v != "" {
				return fleetClip(msg+": "+v, 300)
			}
		}
	}
	return msg
}

// fleetLineEnd settles a job that never started (or got lost starting).
func fleetLineEnd(row *models.MeFleetJob, status, why string) {
	why = fleetClip(why, 300)
	common.DB.Model(&models.MeFleetJob{}).Where("id = ? AND terminal = ?", row.ID, false).
		Updates(map[string]any{"status": status, "terminal": true, "line_reason": why, "request": ""})
	row.Status, row.Terminal, row.LineReason, row.Request = status, true, why, ""
}

// fleetLinePass: one dispatcher pass over a fleet line (holding its lock):
// end lost submits, re-read admitted jobs so finished ones free their slots,
// then admit.
func fleetLinePass(ctx context.Context, s models.ServiceCatalog) {
	now := time.Now()
	bySub := map[string][]models.MeFleetJob{}
	for _, r := range fleetLineActive(s.ID) {
		if r.AdmittedAt == nil {
			continue
		}
		if fleetUnsubmitted(r) {
			if now.Sub(*r.AdmittedAt) > fleetLineLostAfter {
				row := r
				fleetLineEnd(&row, "failed", "it was starting when lum.id restarted, and may not have started; "+
					"check Research Fleet, then run it again if it isn't there")
			}
			continue
		}
		bySub[r.UserSub] = append(bySub[r.UserSub], r)
	}
	for sub, rows := range bySub {
		fleetRefreshRows(ctx, sub, rows)
	}
	fleetLineAdmit(ctx, s)
}

// fleetLineCancel ends a waiting job (no upstream call), or asks the compute
// service to cancel a started one as its owner. Returns words for the caller.
func fleetLineCancel(ctx context.Context, row *models.MeFleetJob, by string) (string, bool) {
	if row.Terminal {
		return "it already finished (" + row.Status + ")", false
	}
	if fleetUnsubmitted(*row) {
		why := "cancelled before it started"
		if by != row.UserSub {
			why = "cancelled by the operator before it started"
		}
		res := common.DB.Model(&models.MeFleetJob{}).
			Where("id = ? AND terminal = ? AND native_id = line_id", row.ID, false).
			Updates(map[string]any{"status": "canceled", "terminal": true, "line_reason": why, "request": ""})
		if res.Error != nil || res.RowsAffected == 0 {
			return "it started or finished while you were cancelling it", false
		}
		row.Status, row.Terminal, row.LineReason = "canceled", true, why
		if s, ok := serviceByIDFresh(row.LineService); ok {
			withServiceLock(s.ID, 2, func() { fleetLineAdmit(ctx, s) })
		}
		return why, true
	}
	bearer, err := fleetWriteBearer(row.UserSub, row.Kind)
	if err != nil {
		return err.Error(), false
	}
	path := "/api/v1/workflows/"
	if row.Kind == fleetKindLL {
		path = "/api/v1/jobs/"
	}
	b, code := fleetDo(ctx, fleetCall{method: http.MethodPost, url: fleetSiteBase(row.Kind, row.Site) + path + row.NativeID + "/cancel", bearer: bearer})
	if code < 200 || code >= 300 {
		return upstreamWords(code, b), false
	}
	return "cancel requested", true
}

// fleetLineRowByKey: the fleet job behind a line item key.
func fleetLineRowByKey(key string) (models.MeFleetJob, bool) {
	var row models.MeFleetJob
	if !fleetLineKeyRe.MatchString(key) {
		return row, false
	}
	err := common.DB.Where("line_id = ?", "line-"+strings.TrimPrefix(key, "fleet-")).First(&row).Error
	return row, err == nil
}

// fleetLineLabels: what a fleet item says about itself to its owner.
func fleetLineLabels(key string) (app, workflow, runID string) {
	row, ok := fleetLineRowByKey(key)
	if !ok {
		return "", "", ""
	}
	wf := row.Experiment
	if wf == "" {
		wf = row.Name
	}
	return row.Study, wf, ""
}

// fleetLineWaitingView: the line part of a fleet job view.
func fleetLineWaitingView(out gin.H, r models.MeFleetJob) {
	if r.LineService == "" {
		return
	}
	if r.LineID != "" {
		out["line_id"] = fleetJobID{Site: r.Site, Kind: r.Kind, Native: r.LineID}.String()
	}
	if info := fleetLineInfo(r); info != nil {
		out["line"] = info
		if !info.Admitted {
			out["waiting"] = true
			words := serviceLineWords(*info)
			if r.LineReason != "" && info.Held != "paused" {
				words += " · " + r.LineReason
			}
			out["words"] = words
		}
	} else if r.Terminal && fleetUnsubmitted(r) && r.LineReason != "" {
		out["reason"] = r.LineReason
	}
}
