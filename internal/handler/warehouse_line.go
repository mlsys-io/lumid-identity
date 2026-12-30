package handler

// The data job line (services Phase 5 step 3, 2026-12-10).
//
// A lum.id/data hub runs its own line: a submitted job waits as `planned`, and
// the hub's dispatcher hands jobs to their runtime by the same rule as every
// line — your running quota first, then first come, first served. Unlike a
// sandbox create, the hub knows its whole line (every waiting and running job
// is a row in its DB), so identity does not admit each job. Instead:
//
//   - The hub reports its line to POST /api/v1/internal/warehouse-line
//     (X-Bridge-Secret, which the hub already holds to mint owner tokens) on
//     every dispatcher pass (30 s, and on each submit and end).
//   - Identity keeps the newest report for the Services views and answers with
//     the line's supply as the operator set it (capacity, per-person running
//     and waiting limits, paused) plus the jobs cancelled on the Services page.
//   - lum.id unreachable, or no line for the hub: the hub uses its own defaults
//     (fail open, never stricter than before the line).
//
// A person's row in the hub's jobs.quotas overrides the per-person running
// limit there; these views use the catalog's.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	warehouseLineExecutor = "warehouse-jobs"
	warehouseLineIDPrefix = "warehouse-jobs."
	// A hub report older than this says nothing about the line now (it reports every 30 s).
	warehouseLineReportFresh = 3 * time.Minute
	warehouseLineMaxItems    = 2000
)

var (
	warehouseLineKeyRe = regexp.MustCompile(`^whj-[0-9a-f]{32}$`)
	warehouseHubRe     = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	warehouseJobIDRe   = regexp.MustCompile(`^[0-9a-f-]{36}$`)
)

func isWarehouseLine(s models.ServiceCatalog) bool { return s.Executor == warehouseLineExecutor }

func warehouseHubOf(s models.ServiceCatalog) string {
	return strings.TrimPrefix(s.ID, warehouseLineIDPrefix)
}

// warehouseLineKey: the line key of a hub's job.
func warehouseLineKey(hub, jobID string) string {
	h := sha256.Sum256([]byte(hub + "\x00" + jobID))
	return "whj-" + hex.EncodeToString(h[:16])
}

// warehouseItem: one job in a hub's line, as the hub reports it.
type warehouseItem struct {
	JobID      string     `json:"job_id"`
	Sub        string     `json:"sub"`
	App        string     `json:"app,omitempty"`
	Runtime    string     `json:"runtime,omitempty"`
	Site       string     `json:"site,omitempty"`
	State      string     `json:"state"` // "waiting" | "running"
	Arrived    time.Time  `json:"arrived"`
	AdmittedAt *time.Time `json:"admitted_at,omitempty"`
}

func (it warehouseItem) running() bool { return it.State == "running" }

func shortJobID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// warehouseSnapshot: the hub's newest report, if fresh enough to stand behind.
func warehouseSnapshot(s models.ServiceCatalog) ([]warehouseItem, bool) {
	var h models.WarehouseLineHub
	if common.DB.First(&h, "service = ?", s.ID).Error != nil || time.Since(h.AsOf) > warehouseLineReportFresh {
		return nil, false
	}
	var items []warehouseItem
	_ = json.Unmarshal([]byte(h.Items), &items)
	return items, true
}

func warehouseRows(s models.ServiceCatalog, items []warehouseItem) []lineRow {
	hub := warehouseHubOf(s)
	out := make([]lineRow, 0, len(items))
	for _, it := range items {
		out = append(out, lineRow{Key: warehouseLineKey(hub, it.JobID), Sub: it.Sub, Arrived: it.Arrived, Admitted: it.running()})
	}
	return out
}

// warehouseLineAsMeasure: the line in the shape the service views read.
func warehouseLineAsMeasure(s models.ServiceCatalog) []models.MeasureResult {
	items, _ := warehouseSnapshot(s)
	hub := warehouseHubOf(s)
	out := make([]models.MeasureResult, 0, len(items))
	for _, it := range items {
		r := models.MeasureResult{Key: warehouseLineKey(hub, it.JobID), ExecutorSub: it.Sub, ClaimedAt: it.Arrived,
			Status: "queued", Service: s.ID}
		if it.running() {
			at := it.Arrived
			if it.AdmittedAt != nil {
				at = *it.AdmittedAt
			}
			r.AdmittedAt, r.Status = &at, "running"
		}
		out = append(out, r)
	}
	return out
}

// warehouseItemByKey: the job behind a line key, and its line.
func warehouseItemByKey(key string) (warehouseItem, models.ServiceCatalog, bool) {
	if !warehouseLineKeyRe.MatchString(key) {
		return warehouseItem{}, models.ServiceCatalog{}, false
	}
	for _, s := range serviceCatalog() {
		if !isWarehouseLine(s) {
			continue
		}
		items, _ := warehouseSnapshot(s)
		hub := warehouseHubOf(s)
		for _, it := range items {
			if warehouseLineKey(hub, it.JobID) == key {
				return it, s, true
			}
		}
	}
	return warehouseItem{}, models.ServiceCatalog{}, false
}

// warehouseLineLabels: what a data job item says about itself.
func warehouseLineLabels(key string) (app, workflow, runID string) {
	if it, _, ok := warehouseItemByKey(key); ok {
		return it.App, "Data job " + shortJobID(it.JobID), ""
	}
	return "", "", ""
}

// ── The endpoint ────────────────────────────────────────────────────────

type warehouseReportBody struct {
	Hub   string          `json:"hub"`
	Items []warehouseItem `json:"items"`
}

// InternalWarehouseLine: POST /api/v1/internal/warehouse-line (X-Bridge-Secret).
// Keeps the hub's report and answers {line: true, capacity, per_user_running,
// per_user_line, paused, paused_reason?, cancel: [{job_id, words}]}, or
// {line: false} when the hub has no line (the hub then uses its own defaults).
func InternalWarehouseLine(c *gin.Context) {
	var b warehouseReportBody
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	b.Hub = strings.ToLower(strings.TrimSpace(b.Hub))
	if !warehouseHubRe.MatchString(b.Hub) {
		fail(c, http.StatusBadRequest, 1400, "hub required")
		return
	}
	s, found := serviceByIDFresh(warehouseLineIDPrefix + b.Hub)
	if !found || !isWarehouseLine(s) || !serviceLineOn() {
		ok(c, "", gin.H{"line": false})
		return
	}
	items := make([]warehouseItem, 0, len(b.Items))
	inLine := map[string]bool{}
	for _, it := range b.Items {
		if !warehouseJobIDRe.MatchString(it.JobID) || (it.State != "waiting" && it.State != "running") {
			continue
		}
		it.Sub, it.App = trimTo(it.Sub, 64), trimTo(it.App, 64)
		it.Runtime, it.Site = trimTo(it.Runtime, 32), trimTo(it.Site, 32)
		items = append(items, it)
		inLine[it.JobID] = true
		if len(items) >= warehouseLineMaxItems {
			break
		}
	}
	raw, _ := json.Marshal(items)
	common.DB.Save(&models.WarehouseLineHub{Service: s.ID, Hub: b.Hub, Items: string(raw), AsOf: time.Now()})

	// Cancels made on the Services page, said until the job has left the line.
	cancel := []gin.H{}
	var rows []models.WarehouseLineCancel
	common.DB.Where("service = ? AND done = ?", s.ID, false).Order("id").Find(&rows)
	now := time.Now()
	for _, r := range rows {
		if !inLine[r.JobID] {
			common.DB.Model(&models.WarehouseLineCancel{}).Where("id = ?", r.ID).
				Updates(map[string]any{"done": true, "done_at": now})
			continue
		}
		cancel = append(cancel, gin.H{"job_id": r.JobID, "words": r.Words})
	}
	out := gin.H{"line": true, "service": s.ID, "title": s.Title, "capacity": s.Capacity,
		"per_user_running": s.PerUserRunning, "per_user_line": s.PerUserLine, "paused": s.Paused, "cancel": cancel}
	if s.Paused && s.PausedReason != "" {
		out["paused_reason"] = s.PausedReason
	}
	ok(c, "", out)
}

// ── Views and actions ───────────────────────────────────────────────────

// serviceCancelWarehouse: POST /me/services/cancel for a data job. The hub
// cancels it on its next pass (within about 30 s).
func serviceCancelWarehouse(c *gin.Context, sub, key string) {
	it, s, found := warehouseItemByKey(key)
	if !found {
		fail(c, http.StatusNotFound, 1404, "no data job with that key in a line now")
		return
	}
	if it.Sub != sub && !serviceCanManage(sub, s) {
		fail(c, http.StatusForbidden, 1403, "only the person who sent it or the operator can cancel it")
		return
	}
	why := "cancelled in line"
	if it.running() {
		why = "cancelled while running"
	}
	if sub != it.Sub {
		why += " by the operator"
	}
	var n int64
	common.DB.Model(&models.WarehouseLineCancel{}).Where("service = ? AND job_id = ? AND done = ?", s.ID, it.JobID, false).Count(&n)
	if n == 0 {
		common.DB.Create(&models.WarehouseLineCancel{Service: s.ID, Key: key, JobID: it.JobID, UserSub: it.Sub, By: sub,
			Words: why, CreatedAt: time.Now()})
	}
	ok(c, "", gin.H{"key": key, "status": "canceled", "words": why + "; the hub stops it within a minute"})
}

// warehouseMineItems: `sub`'s data jobs in the lines, waiting and running, as
// /me/services/mine lists them (only `app`'s when app is set).
func warehouseMineItems(sub, app string) []gin.H {
	items := []gin.H{}
	for _, s := range serviceCatalog() {
		if !isWarehouseLine(s) {
			continue
		}
		all, _ := warehouseSnapshot(s)
		if len(all) == 0 {
			continue
		}
		hub := warehouseHubOf(s)
		rows := warehouseRows(s, all)
		sup := supplyOf(s)
		for _, it := range all {
			if it.Sub != sub || (app != "" && it.App != app) {
				continue
			}
			key := warehouseLineKey(hub, it.JobID)
			info := lineView(rows, sup, key, nil)
			info.Service, info.Title = s.ID, s.Title
			if info.Held == "paused" {
				info.PausedReason = s.PausedReason
			}
			status := "queued"
			if it.running() {
				status = "running"
			}
			e := gin.H{"key": key, "service": s.ID, "title": s.Title, "status": status,
				"app": it.App, "workflow": "Data job " + shortJobID(it.JobID), "run_id": "", "line": info,
				"job_id": it.JobID, "arrived_at": it.Arrived.UTC().Format(time.RFC3339)}
			if !it.running() {
				e["words"] = serviceLineWords(info)
			}
			items = append(items, e)
		}
	}
	return items
}

// warehouseQuotaWords: the your_quota words for a data job line.
func warehouseQuotaWords(l lineInfo) string {
	return fmt.Sprintf("waiting for your earlier data jobs to finish (#%d in line for %s)", l.Position, l.Title)
}
