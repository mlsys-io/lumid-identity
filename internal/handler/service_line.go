package handler

// The service line (2026-12-10). Operator: "these services are shared with many
// app users, but are limited in total supply" → "with quota, first come first
// serve".
//
// An APP service (service_catalog tier=app: Quant Research's Backtest, MLSys
// Research's Simulator and Sandbox measurement) has a capacity and per-user
// limits. A measurement of it (POST /me/measure with an instrument the service
// lists as an alias) no longer runs the moment it is asked for: it joins the
// service's ONE line, and is admitted when
//
//   1. the service is not paused,
//   2. a slot is free (busy < capacity), and
//   3. its user is under their running quota — a user AT their quota waits and
//      the next person in line goes ahead;
//
// otherwise strictly in arrival order. The daily quota and the waiting limit
// refuse at the door, in words (serviceQuotaRefusal).
//
// Admission runs in two places, both under the MySQL named lock "svc:<id>" so
// two replicas never admit past capacity: inline right after a request claims
// its row (no added latency when a slot is free), and in a background
// dispatcher every 5 s, which also ADVANCES admitted rows — a measurement no
// longer stalls when nobody polls it — and drops waiting rows nobody has read
// for 30 minutes.
//
// Old clients keep working: a waiting row's status is `queued`; responses gain
// a `line` object; a cancel is `failed` with cancelled_by. Rows of an unmanaged
// instrument (service "") behave exactly as before. SERVICE_LINE=off turns the
// whole line off (every measurement is submitted at once again).

import (
	"context"
	"encoding/json"
	"log"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	serviceLineTick      = 5 * time.Second
	serviceAdvanceEvery  = 15 * time.Second // per admitted row, from the dispatcher
	serviceAbandonAfter  = 30 * time.Minute // a waiting row nobody reads is dropped
	serviceETASamples    = 20
	serviceETAMinSamples = 3
	serviceCatalogTTL    = 10 * time.Second
)

func serviceLineOn() bool {
	return !strings.EqualFold(strings.TrimSpace(os.Getenv("SERVICE_LINE")), "off")
}

// ── The catalog ─────────────────────────────────────────────────────────

// serviceSeeds: the services that exist before any app publishes its offers
// (phase 2 registers those on publish). App services are today's shared
// instruments under the apps that own them; their supply starts where the
// per-user caps were, so nothing waits longer than it used to by default.
var serviceSeeds = []models.ServiceCatalog{
	{ID: "quant-research.backtest", Tier: "app", Title: "Backtest", OwnerApp: "quant-research",
		Executor: "lqt-backtest", Aliases: "lqt-backtest",
		About: "A strategy replayed on recorded Kalshi and Polymarket history (the LQT backtest worker). " +
			"A replay pinned to a past window is answered from the stored result for everyone who asks for it again. " +
			"It replays the market's own recorded tape.",
		// A setup is real inputs that fill what a caller leaves out
		// (service_setup.go); none by default, so every caller's key stays.
		DefaultSetup: `{}`,
		Capacity:     2, PerUserRunning: 1, PerUserDaily: 50, PerUserLine: 10},
	{ID: "mlsys-research.simulator", Tier: "app", Title: "Simulator", OwnerApp: "mlsys-research",
		Executor: "mlsys-simulator", Aliases: "mlsys-simulator,mlsys-research.simulate",
		About: "The MLSys serving simulator, pinned by image: a design on a workload and a GPU profile, seeded " +
			"and deterministic, so an identical design is simulated once for everyone. Runs on Fleet CPUs.",
		DefaultSetup: `{}`,
		Capacity:     8, PerUserRunning: 4, PerUserLine: 50},
	{ID: "mlsys-research.sandbox", Tier: "app", Title: "Sandbox measurement", OwnerApp: "mlsys-research",
		Executor: "mlsys-sandbox", Aliases: "mlsys-sandbox",
		About: "A design served for real by vLLM on ONE GPU with the same workload, scored like the simulator. " +
			"Never reused: every run is a fresh observation. Runs on Fleet GPUs.",
		// Its own defaults, in its own input names.
		DefaultSetup: `{"site":"office","queue_timeout_s":900}`,
		// The real limit is the free matching GPUs (the precheck holds the
		// line when none is free); per user 2 = MEASURE_GPU_RUNNING_CAP's
		// default, and an app's compute.budget.parallel lowers it.
		Capacity: 8, PerUserRunning: 2, PerUserLine: 6},
	// The Fleet GPU lines (fleet_line.go): a GPU job sent to /me/fleet/jobs
	// for the site waits its turn here. Capacity = the site's GPU workers on
	// 2026-12-10 (/me/compute: office 3×5080 + 2×5090 + 2×RTX 6000 Ada, home
	// 5 minis); the operator changes it on the Services page.
	{ID: "fleet-gpu.office", Tier: "platform", Title: "Fleet GPUs · office", Executor: fleetLineExecutor,
		About:        "GPU jobs at the office site (FlowMesh and Lumilake). Your running quota first, then first come, first served.",
		DefaultSetup: `{}`, Capacity: 7, PerUserRunning: 2, PerUserLine: 10},
	{ID: "fleet-gpu.home", Tier: "platform", Title: "Fleet GPUs · home", Executor: fleetLineExecutor,
		About:        "GPU jobs at the home site (FlowMesh and Lumilake). Your running quota first, then first come, first served.",
		DefaultSetup: `{}`, Capacity: 5, PerUserRunning: 2, PerUserLine: 10},
	// The AMD lab site (2026-12-17): three Ryzen AI MAX+ 395 boxes, one 96 GiB
	// unified-memory GPU each. Same line shape as home and office. amd-201 runs
	// FlowMesh jobs but is not a sandbox node (disk), so sandboxes cap at 2.
	{ID: "fleet-gpu.amd", Tier: "platform", Title: "Fleet GPUs · amd", Executor: fleetLineExecutor,
		About:        "GPU jobs at the AMD lab site (FlowMesh). Your running quota first, then first come, first served.",
		DefaultSetup: `{}`, Capacity: 3, PerUserRunning: 2, PerUserLine: 10},
	{ID: "sandbox-gpu.amd", Tier: "platform", Title: "GPU sandboxes · amd", Executor: sandboxLineExecutor,
		About:        "Whole-GPU sandboxes at the AMD lab site. Your running quota first, then first come, first served; keep the create open to keep your place.",
		DefaultSetup: `{}`, Capacity: 2, PerUserRunning: 2, PerUserLine: 2},
	// GPU sandboxes (Phase 5 step 2): whole-GPU sandboxes at office and home,
	// asked for by sandbox-control (sandbox_line.go). The capacity is a ceiling
	// the operator may lower; the site's free cards decide too.
	{ID: "sandbox-gpu.office", Tier: "platform", Title: "GPU sandboxes · office", Executor: sandboxLineExecutor,
		About:        "Whole-GPU sandboxes at the office site. Your running quota first, then first come, first served; keep the create open to keep your place.",
		DefaultSetup: `{}`, Capacity: 16, PerUserRunning: 2, PerUserLine: 2},
	{ID: "sandbox-gpu.home", Tier: "platform", Title: "GPU sandboxes · home", Executor: sandboxLineExecutor,
		About:        "Whole-GPU sandboxes at the home site. Your running quota first, then first come, first served; keep the create open to keep your place.",
		DefaultSetup: `{}`, Capacity: 8, PerUserRunning: 2, PerUserLine: 2},
	// Data jobs (Phase 5 step 3): jobs sent to the lum.id/data hub at home,
	// which dispatches them to Lumilake / FlowMesh at home and office. The hub
	// runs the line (warehouse_line.go) with these limits; NUS's hub does not
	// dispatch, so it has no line.
	{ID: "warehouse-jobs.home", Tier: "platform", Title: "Data jobs · home hub", Executor: warehouseLineExecutor,
		About:        "Jobs sent to lum.id/data at the home hub (Lumilake and FlowMesh at home and office). Your running quota first, then first come, first served.",
		DefaultSetup: `{}`, Capacity: 8, PerUserRunning: 4, PerUserLine: 16},
	{ID: "fleet", Tier: "platform", Title: "Fleet", Executor: "fleet",
		About: "GPU and CPU jobs and GPU sandboxes at the office, home and NUS sites. Its own queue per site."},
	{ID: "data-warehouse", Tier: "platform", Title: "Data Warehouse", Executor: "data",
		About: "FinData and lumid-data: tables you can query, your uploads, and data jobs."},
	{ID: "llm", Tier: "platform", Title: "LLM", Executor: "llm",
		About: "Models at lum.id/llm and the Claude pool, with your token quota."},
}

// EnsureServiceCatalog writes the seed rows. A row the operator or its owner
// retiredSeedSetups: Phase 1's descriptive default setups (2026-12-10), which
// are not the services' input names.
var retiredSeedSetups = map[string]bool{
	`{"fill_model":"AtLimitOrMid","window":"the market's own recorded tape"}`: true,
	`{"image":"v0.1.5","seed":42}`:                                            true,
}

// edited keeps its supply; its words and aliases follow the seed.
func EnsureServiceCatalog(db *gorm.DB) error {
	for _, s := range serviceSeeds {
		var cur models.ServiceCatalog
		if db.First(&cur, "id = ?", s.ID).Error != nil {
			if err := db.Create(&s).Error; err != nil {
				return err
			}
			continue
		}
		upd := map[string]any{"tier": s.Tier, "executor": s.Executor}
		if cur.OwnerSub == "" {
			// Not yet claimed by its app's publish (/internal/app-offers):
			// the seed's words. Once claimed, the published app's words win.
			upd["title"], upd["about"], upd["aliases"], upd["owner_app"] = s.Title, s.About, s.Aliases, s.OwnerApp
		} else {
			upd["aliases"] = withAlias(cur.Aliases, s.Aliases)
		}
		if !cur.Edited {
			upd["capacity"], upd["per_user_running"] = s.Capacity, s.PerUserRunning
			upd["per_user_daily"], upd["per_user_line"] = s.PerUserDaily, s.PerUserLine
			upd["default_setup"] = s.DefaultSetup
		} else if retiredSeedSetups[cur.DefaultSetup] {
			// Phase 1's setups were descriptions, not inputs; now that a setup
			// fills inputs, the old seed text must not survive an edited row.
			upd["default_setup"] = s.DefaultSetup
		}
		if err := db.Model(&models.ServiceCatalog{}).Where("id = ?", s.ID).Updates(upd).Error; err != nil {
			return err
		}
	}
	serviceCatalogCache.drop()
	return nil
}

type catalogCache struct {
	mu   sync.Mutex
	at   time.Time
	rows []models.ServiceCatalog
}

var serviceCatalogCache catalogCache

func (cc *catalogCache) drop() {
	cc.mu.Lock()
	cc.at = time.Time{}
	cc.mu.Unlock()
}

// serviceCatalog: every catalog row, cached briefly (it is read on every
// measurement request).
func serviceCatalog() []models.ServiceCatalog {
	serviceCatalogCache.mu.Lock()
	defer serviceCatalogCache.mu.Unlock()
	if time.Since(serviceCatalogCache.at) < serviceCatalogTTL && serviceCatalogCache.rows != nil {
		return serviceCatalogCache.rows
	}
	var rows []models.ServiceCatalog
	if common.DB == nil || common.DB.Order("tier, id").Find(&rows).Error != nil {
		return serviceCatalogCache.rows
	}
	serviceCatalogCache.rows, serviceCatalogCache.at = rows, time.Now()
	return rows
}

// serviceByIDFresh reads one catalog row from the database, past the cache:
// for decisions (admission) and for what a waiting item is told.
func serviceByIDFresh(id string) (models.ServiceCatalog, bool) {
	if common.DB == nil {
		return serviceByID(id)
	}
	var row models.ServiceCatalog
	if common.DB.First(&row, "id = ?", id).Error != nil {
		return models.ServiceCatalog{}, false
	}
	return row, true
}

func serviceByID(id string) (models.ServiceCatalog, bool) {
	for _, s := range serviceCatalog() {
		if s.ID == id {
			return s, true
		}
	}
	return models.ServiceCatalog{}, false
}

// aliasMatches: an instrument name joins a service's line when it is one of
// the service's aliases, or "<owner>/<alias>" (a public module of the app).
func aliasMatches(aliases, instrument string) bool {
	for _, a := range strings.Split(aliases, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		if instrument == a || strings.HasSuffix(instrument, "/"+a) {
			return true
		}
	}
	return false
}

// serviceFor: the app service whose line a measurement of `instrument` joins,
// if any.
func serviceFor(instrument string) (models.ServiceCatalog, bool) {
	if !serviceLineOn() {
		return models.ServiceCatalog{}, false
	}
	return catalogFor(instrument)
}

func serviceCanManage(sub string, s models.ServiceCatalog) bool {
	return measureIsAdmin(sub) || (s.OwnerSub != "" && s.OwnerSub == sub)
}

// ── The rule (pure) ─────────────────────────────────────────────────────

// lineRow is one active measurement of a service, as admission sees it.
type lineRow struct {
	Key      string
	Sub      string
	Arrived  time.Time
	Admitted bool
}

type lineSupply struct {
	Capacity       int
	PerUserRunning int
	Paused         bool
}

func supplyOf(s models.ServiceCatalog) lineSupply {
	return lineSupply{Capacity: s.Capacity, PerUserRunning: s.PerUserRunning, Paused: s.Paused}
}

// sortLine puts rows in arrival order (key breaks ties, so it is total).
func sortLine(rows []lineRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].Arrived.Equal(rows[j].Arrived) {
			return rows[i].Arrived.Before(rows[j].Arrived)
		}
		return rows[i].Key < rows[j].Key
	})
}

// admit returns the waiting rows to admit now, in arrival order: quota first
// (a user at their running quota is passed over), then first come, first
// served, up to the free slots. Nothing while paused.
func admit(rows []lineRow, s lineSupply) []string {
	if s.Paused || s.Capacity <= 0 {
		return nil
	}
	rows = append([]lineRow(nil), rows...)
	sortLine(rows)
	busy := 0
	running := map[string]int{}
	for _, r := range rows {
		if r.Admitted {
			busy++
			running[r.Sub]++
		}
	}
	var out []string
	for _, r := range rows {
		if busy >= s.Capacity {
			break
		}
		if r.Admitted {
			continue
		}
		if lim := personLimit(r.Sub, s.PerUserRunning); lim > 0 && running[r.Sub] >= lim {
			continue // at their quota: they wait, the next person goes ahead
		}
		out = append(out, r.Key)
		busy++
		running[r.Sub]++
	}
	return out
}

// lineInfo is where one row stands, as responses carry it (`line`).
type lineInfo struct {
	Service  string `json:"service"`
	Title    string `json:"title"`
	Position int    `json:"position,omitempty"` // 1 = next; 0 = admitted
	Ahead    int    `json:"ahead"`
	Capacity int    `json:"capacity"`
	Busy     int    `json:"busy"`
	Waiting  int    `json:"waiting"`
	Admitted bool   `json:"admitted"`
	// Held: why it waits even with a free slot — "your_quota" (the user's own
	// earlier one is running) or "paused" (PausedReason says why).
	Held         string `json:"held,omitempty"`
	PausedReason string `json:"paused_reason,omitempty"`
	ETAS         *int   `json:"eta_s,omitempty"`
}

// lineView says where `key` stands among `rows` (pure).
func lineView(rows []lineRow, s lineSupply, key string, median *float64) lineInfo {
	rows = append([]lineRow(nil), rows...)
	sortLine(rows)
	info := lineInfo{Capacity: s.Capacity}
	running := map[string]int{}
	var me *lineRow
	for i := range rows {
		r := rows[i]
		if r.Admitted {
			info.Busy++
			running[r.Sub]++
		} else {
			info.Waiting++
		}
		if r.Key == key {
			me = &rows[i]
		}
	}
	if me == nil {
		return info
	}
	if me.Admitted {
		info.Admitted = true
		return info
	}
	for _, r := range rows {
		if r.Key == me.Key {
			break
		}
		if !r.Admitted {
			info.Ahead++
		}
	}
	info.Position = info.Ahead + 1
	switch {
	case s.Paused:
		info.Held = "paused"
	case personLimit(me.Sub, s.PerUserRunning) > 0 && running[me.Sub] >= personLimit(me.Sub, s.PerUserRunning):
		info.Held = "your_quota"
	}
	if median != nil && s.Capacity > 0 && !s.Paused {
		eta := int(math.Ceil(float64(info.Position)/float64(s.Capacity)) * *median)
		info.ETAS = &eta
	}
	return info
}

// medianOf: the median of xs, nil with fewer than serviceETAMinSamples.
func medianOf(xs []float64) *float64 {
	if len(xs) < serviceETAMinSamples {
		return nil
	}
	ys := append([]float64(nil), xs...)
	sort.Float64s(ys)
	m := ys[len(ys)/2]
	if len(ys)%2 == 0 {
		m = (ys[len(ys)/2-1] + ys[len(ys)/2]) / 2
	}
	return &m
}

// ── Reading the line from the database ──────────────────────────────────

func serviceActiveRows(id string) []models.MeasureResult {
	var rows []models.MeasureResult
	common.DB.Select("mkey, instrument, executor, executor_sub, executor_ref, status, claimed_at, admitted_at, "+
		"last_read_at, not_before, service, queued_plan, held_reason, inputs, version, share_scope, updated_at").
		Where("service = ? AND status IN ?", id, []string{"queued", "running"}).
		Order("claimed_at, mkey").Find(&rows)
	return rows
}

func lineRowsOf(rows []models.MeasureResult) []lineRow {
	out := make([]lineRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, lineRow{Key: r.Key, Sub: r.ExecutorSub, Arrived: r.ClaimedAt, Admitted: r.AdmittedAt != nil})
	}
	return out
}

// serviceMedianSeconds: how long the service's recent measurements took once
// admitted (the last serviceETASamples that succeeded).
func serviceMedianSeconds(id string) *float64 {
	if strings.HasPrefix(id, fleetLineIDPrefix) || strings.HasPrefix(id, sandboxLineIDPrefix) ||
		strings.HasPrefix(id, warehouseLineIDPrefix) {
		return nil // a fleet job's or a sandbox's duration is its own; no estimate is honest
	}
	var rows []models.MeasureResult
	common.DB.Select("admitted_at, settled_at").
		Where("service = ? AND status = ? AND admitted_at IS NOT NULL AND settled_at IS NOT NULL", id, "succeeded").
		Order("settled_at DESC").Limit(serviceETASamples).Find(&rows)
	xs := make([]float64, 0, len(rows))
	for _, r := range rows {
		if d := r.SettledAt.Sub(*r.AdmittedAt).Seconds(); d >= 0 {
			xs = append(xs, d)
		}
	}
	return medianOf(xs)
}

// serviceLineFor: where a stored row stands now.
func serviceLineFor(row *models.MeasureResult) *lineInfo {
	if row.Service == "" || (row.Status != "queued" && row.Status != "running") {
		return nil
	}
	s, ok := serviceByIDFresh(row.Service)
	if !ok {
		return nil
	}
	info := lineView(lineRowsOf(serviceActiveRows(s.ID)), supplyOf(s), row.Key, serviceMedianSeconds(s.ID))
	info.Service, info.Title = s.ID, s.Title
	if info.Held == "paused" {
		info.PausedReason = s.PausedReason
	}
	return &info
}

// serviceQuotaRefusal: the door. A user over their daily quota, or with too
// many waiting already, is refused in words (nothing is claimed).
func serviceQuotaRefusal(s models.ServiceCatalog, sub string) string {
	if daily := personLimit(sub, s.PerUserDaily); daily > 0 {
		var today int64
		common.DB.Model(&models.MeasureResult{}).
			Where("service = ? AND executor_sub = ? AND claimed_at > ? AND status <> ? AND cancelled_by = ''",
				s.ID, sub, time.Now().Add(-24*time.Hour), "not_measured").Count(&today)
		if today >= int64(daily) {
			return "you have used today's " + itoaQ(daily) + " " + s.Title + " runs; " +
				"identical ones are still answered from stored results, and the count resets over the next 24 hours"
		}
	}
	if line := personLimit(sub, s.PerUserLine); line > 0 {
		var waiting int64
		common.DB.Model(&models.MeasureResult{}).
			Where("service = ? AND executor_sub = ? AND status = ? AND admitted_at IS NULL", s.ID, sub, "queued").
			Count(&waiting)
		if waiting >= int64(line) {
			return "you already have " + itoaQ(int(waiting)) + " " + s.Title + " runs waiting (at most " +
				itoaQ(line) + "); new ones can join when one starts"
		}
	}
	return ""
}

func itoaQ(n int) string { return strconv.Itoa(n) }

// ── Admission ───────────────────────────────────────────────────────────

// queuedPlan is what a waiting row submits when admitted.
type queuedPlan struct {
	Graph    string `json:"graph,omitempty"` // the FlowMesh graph a fleet executor submits
	Site     string `json:"site,omitempty"`
	Name     string `json:"name,omitempty"`
	App      string `json:"app,omitempty"`      // the requesting app (labels the fleet job)
	Workflow string `json:"workflow,omitempty"` // the requesting workflow (a GPU precheck reads it)
	// Command: an app-command service's job, queued for the scheduler on admission.
	Command *commandJob `json:"command,omitempty"`
}

func encodeQueuedPlan(p measurePlan, app, workflow string) string {
	s, _ := canonicalJSON(queuedPlan{Graph: p.workflow, Site: p.site, Name: p.name, App: app, Workflow: workflow,
		Command: p.command})
	return s
}

// lineInstrument: the instrument a waiting row is admitted with — the registry's,
// or, for a command service (not in the registry), just its precheck.
func lineInstrument(row *models.MeasureResult) (measureInstrument, bool) {
	if inst, known := measureRegistry[row.Instrument]; known {
		return inst, true
	}
	if row.Executor == appCommandExecutor {
		return measureInstrument{Name: row.Instrument, precheck: appCommandPrecheck}, true
	}
	return measureInstrument{}, false
}

// bgGin: a gin context carrying only a context — the fleet helpers read
// nothing from it but c.Request.Context(), so the dispatcher can call them.
func bgGin(ctx context.Context) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/internal/service-line", nil).WithContext(ctx)
	return c
}

// withServiceLock runs fn holding "svc:<id>" (waiting up to `wait` seconds);
// false when another replica holds it.
func withServiceLock(id string, wait int, fn func()) bool {
	got := false
	_ = common.DB.Connection(func(tx *gorm.DB) error {
		var n int
		if err := tx.Raw("SELECT GET_LOCK(?, ?)", "svc:"+id, wait).Scan(&n).Error; err != nil || n != 1 {
			return nil
		}
		defer tx.Exec("DO RELEASE_LOCK(?)", "svc:"+id)
		got = true
		fn()
		return nil
	})
	return got
}

// serviceAdmit admits whoever's turn it is on service `s` and submits them.
// Call it holding the service's lock.
func serviceAdmit(c *gin.Context, s models.ServiceCatalog) {
	// Decide on the row as it is NOW: the catalog cache is per replica, so a
	// pause or a lowered capacity made on the other replica would otherwise
	// be ignored here for up to serviceCatalogTTL (seen live 2026-12-10).
	if fresh, ok := serviceByIDFresh(s.ID); ok {
		s = fresh
	}
	rows := serviceActiveRows(s.ID)
	byKey := map[string]*models.MeasureResult{}
	for i := range rows {
		byKey[rows[i].Key] = &rows[i]
	}
	lines := lineRowsOf(rows)
	supply := supplyOf(s)
	// passed: rows skipped this pass. heldFor: resources (site + GPU asked
	// for) with nothing free: everyone behind who needs the same one waits
	// too, so nobody jumps a GPU the person ahead is waiting for, while a
	// request for another site or GPU still goes ahead.
	passed := map[string]bool{}
	heldFor := map[string]bool{}
	// One candidate at a time: a row passed over gives its turn to the next
	// person in the same pass. Each round admits or passes one row.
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
		var qp queuedPlan
		_ = json.Unmarshal([]byte(row.QueuedPlan), &qp)
		plan := measurePlan{workflow: qp.Graph, site: qp.Site, name: qp.Name, material: lqtMaterial(row), command: qp.Command}
		inst, known := lineInstrument(row)
		if known && inst.userWait != nil {
			if why := inst.userWait(row.ExecutorSub, qp.App, qp.Workflow); why != "" {
				serviceHold(row, why)
				passed[key] = true
				continue
			}
		}
		res := serviceResourceKey(row, plan)
		if heldFor[res] {
			passed[key] = true
			continue
		}
		if known && inst.precheck != nil {
			why, wait := inst.precheck(c, row.ExecutorSub, plan, qp.App, qp.Workflow)
			if why != "" && wait {
				serviceHold(row, why)
				heldFor[res] = true
				passed[key] = true
				continue
			}
			if why != "" {
				measureSettle(row, "not_measured", "", why)
				passed[key] = true
				continue
			}
		}
		now := time.Now()
		upd := common.DB.Model(&models.MeasureResult{}).
			Where("mkey = ? AND status = ? AND admitted_at IS NULL", key, "queued").
			Updates(map[string]any{"admitted_at": now, "held_reason": ""})
		if upd.Error != nil || upd.RowsAffected == 0 {
			passed[key] = true // someone else admitted (or cancelled) it
			continue
		}
		row.AdmittedAt, row.HeldReason = &now, ""
		for i := range lines {
			if lines[i].Key == key {
				lines[i].Admitted = true
			}
		}
		serviceSubmit(c, row, plan, qp.App)
		if row.Status != "queued" && row.Status != "running" {
			passed[key] = true // refused at submit: it holds no slot
		}
	}
}

// serviceAdmitDirect submits a waiting row outside the line (the line is
// switched off). Any precheck still applies: a refusal settles it.
func serviceAdmitDirect(c *gin.Context, row *models.MeasureResult) {
	var qp queuedPlan
	_ = json.Unmarshal([]byte(row.QueuedPlan), &qp)
	plan := measurePlan{workflow: qp.Graph, site: qp.Site, name: qp.Name, material: lqtMaterial(row), command: qp.Command}
	if inst, ok := lineInstrument(row); ok && inst.precheck != nil {
		if why, wait := inst.precheck(c, row.ExecutorSub, plan, qp.App, qp.Workflow); why != "" {
			if !wait {
				measureSettle(row, "not_measured", "", why)
			}
			return
		}
	}
	now := time.Now()
	upd := common.DB.Model(&models.MeasureResult{}).
		Where("mkey = ? AND status = ? AND admitted_at IS NULL", row.Key, "queued").
		Updates(map[string]any{"admitted_at": now, "held_reason": ""})
	if upd.Error != nil || upd.RowsAffected == 0 {
		return
	}
	row.AdmittedAt, row.HeldReason = &now, ""
	serviceSubmit(c, row, plan, qp.App)
}

// serviceResourceKey: what a row waits for when its precheck says "wait":
// the same instrument at the same site with the same GPU requirement.
func serviceResourceKey(row *models.MeasureResult, plan measurePlan) string {
	gpu, _ := json.Marshal(plan.material["gpu"])
	return row.Instrument + "|" + plan.site + "|" + string(gpu)
}

// serviceHold records, once, why a waiting row was passed over.
func serviceHold(row *models.MeasureResult, why string) {
	why = fleetClip(why, 300)
	if row.HeldReason == why {
		return
	}
	common.DB.Model(&models.MeasureResult{}).
		Where("mkey = ? AND status = ? AND admitted_at IS NULL", row.Key, "queued").
		Update("held_reason", why)
	row.HeldReason = why
}

// serviceSubmit hands an admitted row to its executor, as MeMeasure used to
// at once. A refusal settles it failed, in the executor's words.
func serviceSubmit(c *gin.Context, row *models.MeasureResult, plan measurePlan, app string) {
	var err error
	switch row.Executor {
	case "lqt":
		_, _, err = lqtMeasureSubmit(row, row.ExecutorSub)
	case "llm":
		err = errUnmanagedLLM
	case appCommandExecutor:
		err = appCommandSubmit(row, plan)
	default:
		err = measureSubmit(c, row, plan, row.ExecutorSub, app)
	}
	if err != nil {
		measureSettle(row, "failed", "", fleetClip(err.Error(), 1000))
	}
}

var errUnmanagedLLM = &lineErr{"a pooled model call is not a line service"}

type lineErr struct{ s string }

func (e *lineErr) Error() string { return e.s }

// ── The dispatcher ──────────────────────────────────────────────────────

var (
	serviceAdvancedMu sync.Mutex
	serviceAdvanced   = map[string]time.Time{}
)

// StartServiceLineLoop starts the background dispatcher (every replica runs
// it; the per-service lock makes one of them do each service's pass).
func StartServiceLineLoop() {
	if !serviceLineOn() {
		log.Printf("service-line: off (SERVICE_LINE=off)")
		return
	}
	go func() {
		for {
			time.Sleep(serviceLineTick)
			serviceLinePass()
		}
	}()
	log.Printf("service-line: dispatcher every %v", serviceLineTick)
}

func serviceLinePass() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("service-line: pass panicked: %v", r)
		}
	}()
	for _, s := range serviceCatalog() {
		if isFleetLine(s) {
			s := s
			withServiceLock(s.ID, 0, func() {
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				fleetLinePass(ctx, s)
			})
			continue
		}
		if s.Tier != "app" {
			continue
		}
		s := s
		withServiceLock(s.ID, 0, func() {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			c := bgGin(ctx)
			serviceReapAndAdvance(c, s)
			serviceAdmit(c, s)
		})
	}
}

// serviceReapAndAdvance drops waiting rows nobody reads any more and moves
// admitted ones on (at most every serviceAdvanceEvery per row).
func serviceReapAndAdvance(c *gin.Context, s models.ServiceCatalog) {
	now := time.Now()
	for _, r := range serviceActiveRows(s.ID) {
		row := r
		if row.AdmittedAt == nil {
			seen := row.ClaimedAt
			if row.LastReadAt != nil && row.LastReadAt.After(seen) {
				seen = *row.LastReadAt
			}
			if now.Sub(seen) > serviceAbandonAfter {
				measureSettle(&row, "failed", "", "dropped from the "+s.Title+" line: nobody asked for it for 30 minutes")
			}
			continue
		}
		serviceAdvancedMu.Lock()
		last := serviceAdvanced[row.Key]
		due := now.Sub(last) >= serviceAdvanceEvery
		if due {
			serviceAdvanced[row.Key] = now
		}
		serviceAdvancedMu.Unlock()
		if due {
			var full models.MeasureResult
			if common.DB.First(&full, "mkey = ?", row.Key).Error == nil {
				measureAdvance(c, &full)
			}
		}
	}
	// Forget rows that settled.
	serviceAdvancedMu.Lock()
	for k, t := range serviceAdvanced {
		if now.Sub(t) > time.Hour {
			delete(serviceAdvanced, k)
		}
	}
	serviceAdvancedMu.Unlock()
}

// measureStartedAt: when a row's upstream clock starts — its admission for a
// line row (time spent waiting in line is not the upstream's), else its claim.
func measureStartedAt(row *models.MeasureResult) time.Time {
	if row.AdmittedAt != nil {
		return *row.AdmittedAt
	}
	return row.ClaimedAt
}

// measureWaitingInLine: queued in a service's line, not admitted yet.
func measureWaitingInLine(row *models.MeasureResult) bool {
	return row.Service != "" && row.AdmittedAt == nil && row.Status == "queued"
}

// touchLineRead records that someone still wants a waiting row.
func touchLineRead(row *models.MeasureResult) {
	if !measureWaitingInLine(row) {
		return
	}
	now := time.Now()
	if row.LastReadAt != nil && now.Sub(*row.LastReadAt) < 30*time.Second {
		return
	}
	row.LastReadAt = &now
	common.DB.Model(&models.MeasureResult{}).Where("mkey = ?", row.Key).Update("last_read_at", now)
}

// lineAdmit admits whoever's turn it is on any line (hold its lock).
func lineAdmit(c *gin.Context, s models.ServiceCatalog) {
	if isFleetLine(s) {
		fleetLineAdmit(c.Request.Context(), s)
		return
	}
	if isSandboxLine(s) {
		return // its creates are admitted when they ask again
	}
	if isWarehouseLine(s) {
		return // the hub admits its own jobs (warehouse_line.go)
	}
	serviceAdmit(c, s)
}

// lineScale: how one person's limits scale, on every line and on measurements
// (running caps, daily budgets, waiting counts, forced reruns). Operator
// 2026-12-14: "superadmin has no limit. normal admin has 2x". So super_admin 0
// (no per-person limit), admin 2, everyone else 1. Capacity, pauses and free
// GPUs still apply to all. Cached a minute.
var lineScale = func(sub string) int {
	if sub == "" || common.DB == nil {
		return 1
	}
	lineAdminMu.Lock()
	e, ok := lineAdminCache[sub]
	lineAdminMu.Unlock()
	if ok && time.Since(e.at) < time.Minute {
		return e.scale
	}
	_, role := userEmailRole(sub)
	k := roleLimitScale(role)
	lineAdminMu.Lock()
	lineAdminCache[sub] = lineAdminEntry{scale: k, at: time.Now()}
	lineAdminMu.Unlock()
	return k
}

func roleLimitScale(role string) int {
	switch role {
	case "super_admin":
		return 0
	case "admin":
		return 2
	}
	return 1
}

// personLimit: limit n as it applies to sub. 0 means no limit, either because
// none is set (n <= 0) or because sub is a super_admin.
func personLimit(sub string, n int) int {
	if n <= 0 {
		return 0
	}
	return n * lineScale(sub)
}

type lineAdminEntry struct {
	scale int
	at    time.Time
}

var (
	lineAdminMu    sync.Mutex
	lineAdminCache = map[string]lineAdminEntry{}
)
