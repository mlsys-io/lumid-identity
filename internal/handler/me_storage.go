package handler

// Per-person, per-app storage (services Phase 4a, 2026-12-10).
//
// The apps Lumid runs for a person live on the scheduler shard that owns
// them, and identity mounts none of that tree (the old /me/storage walked
// operatorHome()/.tenants and so reported about 0). Each shard now measures
// its own tenants, slowly, and pushes the sizes here:
//
//	POST /api/v1/internal/app-storage   (bridge secret)
//	  {sub, as_of, partial, measure_s, rows: [{app, kind, bytes, files}]}
//
// Each push replaces that person's rows. GET /api/v1/me/storage answers from
// them, per app and per kind, with the person's storage quota. Phase 4a only
// WARNS when a person is near or over it; nothing is refused or removed.
//
// Phase 4b: the push also carries each app's retention (`storage: {keep_runs,
// keep_trash}`) and a DRY RUN of it — how many runs and trash entries a cleanup
// would remove, and their size. /me/storage shows it per app and in total, with
// removal "off": there is no removal yet, and the operator decides when.

import (
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// defaultStorageCapMB is the per-person storage quota when
// LUMID_QUOTA_STORAGE_MB is unset: 20 GB (was 2 GB when nothing was measured).
const defaultStorageCapMB = 20 * 1024

// storageNearFraction is where the quota starts to warn.
const storageNearFraction = 0.8

var (
	storageKinds  = map[string]bool{"runs": true, "state": true, "data": true, "app": true, "trash": true, "memory": true, "other": true}
	storageSubRe  = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	storageAppRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	storageMaxRow = 5000
)

func storageCapMB() int64 {
	if v := os.Getenv("LUMID_QUOTA_STORAGE_MB"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return defaultStorageCapMB
}

type appStorageRow struct {
	App   string `json:"app"`
	Kind  string `json:"kind"`
	Bytes int64  `json:"bytes"`
	Files int64  `json:"files"`
}

type retentionCount struct {
	N     int64 `json:"n"`
	Bytes int64 `json:"bytes"`
	Files int64 `json:"files"`
}

type appRetentionRow struct {
	App           string         `json:"app"`
	KeepRunsDays  *int           `json:"keep_runs_days"`
	KeepTrashDays *int           `json:"keep_trash_days"`
	RunsSource    string         `json:"runs_source"`
	TrashSource   string         `json:"trash_source"`
	Runs          retentionCount `json:"runs"`
	Trash         retentionCount `json:"trash"`
	KeptRuns      int64          `json:"kept_runs"`
}

type appStoragePush struct {
	Sub       string            `json:"sub"`
	AsOf      string            `json:"as_of"`
	Partial   bool              `json:"partial"`
	MeasureS  float64           `json:"measure_s"`
	Rows      []appStorageRow   `json:"rows"`
	Retention []appRetentionRow `json:"retention"`
}

var retentionSources = map[string]bool{"": true, "default": true, "app": true, "install": true}

// appStorageErr checks a push; "" when it is fine.
func appStorageErr(p *appStoragePush) string {
	if !storageSubRe.MatchString(p.Sub) {
		return "sub required"
	}
	if len(p.Rows) > storageMaxRow {
		return "too many rows"
	}
	seen := map[[2]string]bool{}
	for _, r := range p.Rows {
		if !storageKinds[r.Kind] {
			return "unknown kind " + strconv.Quote(r.Kind)
		}
		if r.Kind == "memory" || r.Kind == "other" {
			if r.App != "" {
				return r.Kind + " rows have no app"
			}
		} else if !storageAppRe.MatchString(r.App) {
			return "bad app name"
		}
		if r.Bytes < 0 || r.Files < 0 {
			return "negative size"
		}
		k := [2]string{r.App, r.Kind}
		if seen[k] {
			return "duplicate row " + r.App + "/" + r.Kind
		}
		seen[k] = true
	}
	if len(p.Retention) > storageMaxRow {
		return "too many retention rows"
	}
	seenApp := map[string]bool{}
	for _, r := range p.Retention {
		if !storageAppRe.MatchString(r.App) || seenApp[r.App] {
			return "bad or duplicate retention app"
		}
		seenApp[r.App] = true
		if !retentionSources[r.RunsSource] || !retentionSources[r.TrashSource] {
			return "unknown retention source"
		}
		for _, d := range []*int{r.KeepRunsDays, r.KeepTrashDays} {
			if d != nil && *d < 1 {
				return "retention days must be positive"
			}
		}
		if r.Runs.N < 0 || r.Runs.Bytes < 0 || r.Trash.N < 0 || r.Trash.Bytes < 0 || r.KeptRuns < 0 {
			return "negative count"
		}
	}
	return ""
}

// InternalAppStorage serves POST /api/v1/internal/app-storage.
func InternalAppStorage(c *gin.Context) {
	var p appStoragePush
	if err := c.ShouldBindJSON(&p); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	p.Sub = strings.TrimSpace(p.Sub)
	if msg := appStorageErr(&p); msg != "" {
		fail(c, http.StatusBadRequest, 1400, msg)
		return
	}
	asOf := time.Now().UTC()
	if p.AsOf != "" {
		t, err := time.Parse(time.RFC3339, p.AsOf)
		if err != nil {
			fail(c, http.StatusBadRequest, 1400, "as_of must be RFC 3339")
			return
		}
		if t.Before(asOf.Add(time.Minute)) { // never trust a clock from the future
			asOf = t.UTC()
		}
	}
	asOf = asOf.Truncate(time.Second)
	kept := true
	err := common.DB.Transaction(func(tx *gorm.DB) error {
		var prev models.AppStorageTenant
		if tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("sub = ?", p.Sub).Limit(1).Find(&prev).Error == nil &&
			prev.Sub != "" && prev.AsOf.After(asOf) {
			kept = false // an older measurement arrived late
			return nil
		}
		if err := tx.Where("sub = ?", p.Sub).Delete(&models.AppStorage{}).Error; err != nil {
			return err
		}
		rows := make([]models.AppStorage, 0, len(p.Rows))
		for _, r := range p.Rows {
			if r.Bytes == 0 && r.Files == 0 {
				continue
			}
			rows = append(rows, models.AppStorage{Sub: p.Sub, App: r.App, Kind: r.Kind, Bytes: r.Bytes, Files: r.Files, AsOf: asOf})
		}
		if len(rows) > 0 {
			if err := tx.CreateInBatches(rows, 500).Error; err != nil {
				return err
			}
		}
		if err := tx.Where("sub = ?", p.Sub).Delete(&models.AppStorageRetention{}).Error; err != nil {
			return err
		}
		rets := make([]models.AppStorageRetention, 0, len(p.Retention))
		for _, r := range p.Retention {
			rets = append(rets, models.AppStorageRetention{
				Sub: p.Sub, App: r.App, KeepRunsDays: r.KeepRunsDays, KeepTrashDays: r.KeepTrashDays,
				RunsSource: r.RunsSource, TrashSource: r.TrashSource,
				RunsN: r.Runs.N, RunsBytes: r.Runs.Bytes, TrashN: r.Trash.N, TrashBytes: r.Trash.Bytes,
				KeptRuns: r.KeptRuns, AsOf: asOf,
			})
		}
		if len(rets) > 0 {
			if err := tx.CreateInBatches(rets, 500).Error; err != nil {
				return err
			}
		}
		return tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&models.AppStorageTenant{
			Sub: p.Sub, AsOf: asOf, Partial: p.Partial, MeasureS: p.MeasureS,
		}).Error
	})
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not store sizes")
		return
	}
	ok(c, "ok", gin.H{"kept": kept, "rows": len(p.Rows)})
}

// ── The view ───────────────────────────────────────────────────────────

type storageSize struct {
	Bytes int64 `json:"bytes"`
	Files int64 `json:"files"`
}

func (s *storageSize) add(b, f int64) { s.Bytes += b; s.Files += f }

type storageApp struct {
	App       string                      `json:"app"`
	Bytes     int64                       `json:"bytes"`
	Files     int64                       `json:"files"`
	Kinds     map[string]storageSize      `json:"kinds"`
	Retention *models.AppStorageRetention `json:"retention,omitempty"`
}

// storageCleanup — what a cleanup under every app's retention would remove
// (a dry run). Removal is "off": nothing is removed until the operator says so.
type storageCleanup struct {
	RunsN      int64  `json:"runs_n"`
	RunsBytes  int64  `json:"runs_bytes"`
	TrashN     int64  `json:"trash_n"`
	TrashBytes int64  `json:"trash_bytes"`
	Removal    string `json:"removal"`
}

type storageQuota struct {
	UsedBytes  int64   `json:"used_bytes"`
	LimitBytes int64   `json:"limit_bytes"`
	Fraction   float64 `json:"fraction"`
	Level      string  `json:"level"` // ok | near | over
}

type storageView struct {
	Measured bool           `json:"measured"`
	AsOf     string         `json:"as_of,omitempty"`
	Partial  bool           `json:"partial"`
	Apps     []storageApp   `json:"apps"`
	Memory   storageSize    `json:"memory"`
	Other    storageSize    `json:"other"`
	Total    storageSize    `json:"total"`
	Quota    storageQuota   `json:"quota"`
	Cleanup  storageCleanup `json:"cleanup"`
}

// buildStorageView turns a person's rows into the /me/storage answer. Pure.
// app != "" keeps only that app in Apps (the totals and quota stay whole).
func buildStorageView(rows []models.AppStorage, tenant *models.AppStorageTenant, rets []models.AppStorageRetention, capBytes int64, app string) storageView {
	v := storageView{Apps: []storageApp{}, Cleanup: storageCleanup{Removal: "off"}}
	if tenant != nil && tenant.Sub != "" {
		v.Measured = true
		v.AsOf = tenant.AsOf.UTC().Format(time.RFC3339)
		v.Partial = tenant.Partial
	}
	byApp := map[string]*storageApp{}
	for _, r := range rows {
		v.Total.add(r.Bytes, r.Files)
		switch {
		case r.Kind == "memory":
			v.Memory.add(r.Bytes, r.Files)
			continue
		case r.Kind == "other" || r.App == "":
			v.Other.add(r.Bytes, r.Files)
			continue
		}
		a := byApp[r.App]
		if a == nil {
			a = &storageApp{App: r.App, Kinds: map[string]storageSize{}}
			byApp[r.App] = a
		}
		a.Bytes += r.Bytes
		a.Files += r.Files
		k := a.Kinds[r.Kind]
		k.add(r.Bytes, r.Files)
		a.Kinds[r.Kind] = k
	}
	for i := range rets {
		r := rets[i]
		v.Cleanup.RunsN += r.RunsN
		v.Cleanup.RunsBytes += r.RunsBytes
		v.Cleanup.TrashN += r.TrashN
		v.Cleanup.TrashBytes += r.TrashBytes
		a := byApp[r.App]
		if a == nil { // retention for an app with nothing stored yet
			a = &storageApp{App: r.App, Kinds: map[string]storageSize{}}
			byApp[r.App] = a
		}
		a.Retention = &rets[i]
	}
	for _, a := range byApp {
		if app == "" || a.App == app {
			v.Apps = append(v.Apps, *a)
		}
	}
	sort.Slice(v.Apps, func(i, j int) bool {
		if v.Apps[i].Bytes != v.Apps[j].Bytes {
			return v.Apps[i].Bytes > v.Apps[j].Bytes
		}
		return v.Apps[i].App < v.Apps[j].App
	})
	v.Quota = storageQuota{UsedBytes: v.Total.Bytes, LimitBytes: capBytes, Level: "ok"}
	if capBytes > 0 {
		v.Quota.Fraction = float64(v.Total.Bytes) / float64(capBytes)
		switch {
		case v.Quota.Fraction >= 1:
			v.Quota.Level = "over"
		case v.Quota.Fraction >= storageNearFraction:
			v.Quota.Level = "near"
		}
	}
	return v
}

func loadStorage(sub string) ([]models.AppStorage, *models.AppStorageTenant, []models.AppStorageRetention, error) {
	var rows []models.AppStorage
	if err := common.DB.Where("sub = ?", sub).Find(&rows).Error; err != nil {
		return nil, nil, nil, err
	}
	var t models.AppStorageTenant
	if err := common.DB.Where("sub = ?", sub).Limit(1).Find(&t).Error; err != nil {
		return nil, nil, nil, err
	}
	var rets []models.AppStorageRetention
	if err := common.DB.Where("sub = ?", sub).Find(&rets).Error; err != nil {
		return nil, nil, nil, err
	}
	return rows, &t, rets, nil
}

// storedTenantBytes — each person's pushed total, for the admin tenants table.
func storedTenantBytes(subs []string) map[string]int64 {
	out := map[string]int64{}
	if len(subs) == 0 {
		return out
	}
	type agg struct {
		Sub   string
		Total int64
	}
	var rows []agg
	common.DB.Model(&models.AppStorage{}).Select("sub, SUM(bytes) AS total").
		Where("sub IN ?", subs).Group("sub").Scan(&rows)
	for _, r := range rows {
		out[r.Sub] = r.Total
	}
	return out
}

// MeStorage serves GET /api/v1/me/storage[?app=].
//
// {measured, as_of, partial, apps:[{app, bytes, files, kinds:{runs:{bytes,files},…}}],
//
//	memory, other, total, quota:{used_bytes, limit_bytes, fraction, level}}
//
// plus quota_source ("default" | "set": the person's own quota, me_storage_quota.go)
// and the old keys (used_bytes, used_mb, cap_mb, fraction, measured_at).
// measured=false means no shard has pushed this person's sizes yet.
func MeStorage(c *gin.Context) {
	userID, authed := currentUserID(c)
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	rows, tenant, rets, err := loadStorage(userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "storage unavailable")
		return
	}
	capBytes, quotaSource := storageQuotaFor(userID) // per person (me_storage_quota.go)
	capMB := capBytes / (1024 * 1024)
	v := buildStorageView(rows, tenant, rets, capBytes, strings.TrimSpace(c.Query("app")))
	usedMB := float64(v.Total.Bytes) / (1024 * 1024)
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"measured": v.Measured, "as_of": v.AsOf, "partial": v.Partial,
			"apps": v.Apps, "memory": v.Memory, "other": v.Other, "total": v.Total, "quota": v.Quota,
			"cleanup":      v.Cleanup,
			"quota_source": quotaSource,
			"used_bytes":   v.Total.Bytes, "used_mb": usedMB, "cap_mb": capMB,
			"fraction": v.Quota.Fraction, "measured_at": v.AsOf,
		},
	})
}
