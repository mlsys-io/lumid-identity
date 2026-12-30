package handler

// All-time token totals across every serving path (lum.id/code header).
//
//   GET /api/v1/admin/token-totals
//       -> {total, since, counting_since, sources:[{source, …, models:[…]}]}
//
// The running totals live in token_lifetime_totals (models.TokenLifetime). Both
// usage ingests (InternalSocKeyUsage, InternalModelUsage) add the same deltas they
// add to their minute rows, inside the same transaction. The ingest semantics are
// "add" (claude-proxy sends per-minute deltas), so the totals stay exact.

import (
	"database/sql"
	"net/http"
	"sort"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	lifetimeMetaSource = "_meta"
	lifetimeMetaModel  = "seeded"
	// lifetimeHourlyMarker is the marker row for the hourly (trailing-30-day)
	// totals seed (token_hourly_totals, token_hourly.go).
	lifetimeHourlyMarker = "hourly"
	// tokenHourlyRetention keeps hourly rows a little past the 30-day window
	// the endpoint sums, so a clock-skewed request still finds the lower bound.
	tokenHourlyRetention = 45 * 24 * time.Hour
	tokenWindow          = 30 * 24 * time.Hour
)

type lifetimeDelta struct {
	source, model string
	minute        time.Time
	requests      int64
	in, out       int64
}

// addLifetime folds deltas into token_lifetime_totals (one upsert per source/model).
func addLifetime(tx *gorm.DB, deltas []lifetimeDelta) error {
	return addLifetimeRows(tx, deltas, true)
}

// addLifetimeRows adds the deltas to the all-time totals, and (withHourly)
// also to token_hourly_totals keyed by (minute hour, source, model) so the
// trailing-30-day figure matches the all-time growth. The archive backfill
// passes withHourly=false: its deltas are aggregates of old history whose
// minute is just the earliest timestamp.
func addLifetimeRows(tx *gorm.DB, deltas []lifetimeDelta, withHourly bool) error {
	type k struct{ s, m string }
	agg := map[k]*models.TokenLifetime{}
	var order []k
	now := time.Now().UTC()
	for _, d := range deltas {
		key := k{d.source, d.model}
		r := agg[key]
		if r == nil {
			r = &models.TokenLifetime{Source: d.source, Model: d.model, Since: d.minute, UpdatedAt: now}
			agg[key] = r
			order = append(order, key)
		}
		r.Requests += d.requests
		r.InTokens += d.in
		r.OutTokens += d.out
		if d.minute.Before(r.Since) {
			r.Since = d.minute
		}
	}
	if len(order) == 0 {
		return nil
	}
	rows := make([]models.TokenLifetime, 0, len(order))
	for _, key := range order {
		rows = append(rows, *agg[key])
	}
	add := func(col string) clause.Assignment {
		return clause.Assignment{Column: clause.Column{Name: col}, Value: gorm.Expr(col + " + VALUES(" + col + ")")}
	}
	if err := tx.Clauses(clause.OnConflict{DoUpdates: clause.Set{
		add("requests"), add("in_tokens"), add("out_tokens"),
		{Column: clause.Column{Name: "since"}, Value: gorm.Expr("LEAST(since, VALUES(since))")},
		{Column: clause.Column{Name: "updated_at"}, Value: gorm.Expr("VALUES(updated_at)")},
	}}).Create(&rows).Error; err != nil {
		return err
	}
	if !withHourly {
		return nil
	}
	type hk struct {
		h    time.Time
		s, m string
	}
	hagg := map[hk]*models.TokenHourlyTotals{}
	var horder []hk
	for _, d := range deltas {
		h := d.minute.UTC().Truncate(time.Hour)
		key := hk{h, d.source, d.model}
		r := hagg[key]
		if r == nil {
			r = &models.TokenHourlyTotals{Hour: h, Source: d.source, Model: d.model}
			hagg[key] = r
			horder = append(horder, key)
		}
		r.Requests += d.requests
		r.InTokens += d.in
		r.OutTokens += d.out
	}
	hrows := make([]models.TokenHourlyTotals, 0, len(horder))
	for _, key := range horder {
		hrows = append(hrows, *hagg[key])
	}
	return tx.Clauses(clause.OnConflict{DoUpdates: clause.Set{
		add("requests"), add("in_tokens"), add("out_tokens"),
	}}).Create(&hrows).Error
}

func tableOf(db *gorm.DB, model any) (string, error) {
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(model); err != nil {
		return "", err
	}
	return stmt.Schema.Table, nil
}

// EnsureTokenLifetimeSeed backfills the lifetime totals ONCE from the minute rows
// still retained (up to 30 days). Called on every pod boot after AutoMigrate and
// before the router serves. The marker row's INSERT is the guard: with two replicas
// booting together, the second blocks on its row lock, then finds it taken and skips.
// Ingest that OLD pods (pre-release) store during a rollout reaches the minute
// tables but not the totals, a gap of minutes at most.
func EnsureTokenLifetimeSeed(db *gorm.DB) error {
	socT, err := tableOf(db, &models.SocKeyUsage{})
	if err != nil {
		return err
	}
	muT, err := tableOf(db, &models.ModelUsageMinute{})
	if err != nil {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		now := time.Now().UTC()
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.TokenLifetime{
			Source: lifetimeMetaSource, Model: lifetimeMetaModel, Since: now, UpdatedAt: now,
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return nil // already seeded
		}
		upd := " ON DUPLICATE KEY UPDATE requests = requests + VALUES(requests), in_tokens = in_tokens + VALUES(in_tokens)," +
			" out_tokens = out_tokens + VALUES(out_tokens), since = LEAST(since, VALUES(since)), updated_at = VALUES(updated_at)"
		if err := tx.Exec("INSERT INTO token_lifetime_totals (source, model, requests, in_tokens, out_tokens, since, updated_at)"+
			" SELECT 'soc', model, COALESCE(SUM(requests),0), COALESCE(SUM(in_tokens),0), COALESCE(SUM(out_tokens),0), MIN(minute), ?"+
			" FROM "+socT+" GROUP BY model"+upd, now).Error; err != nil {
			return err
		}
		return tx.Exec("INSERT INTO token_lifetime_totals (source, model, requests, in_tokens, out_tokens, since, updated_at)"+
			" SELECT source, model, COALESCE(SUM(requests),0), COALESCE(SUM(in_tokens),0), COALESCE(SUM(out_tokens),0), MIN(minute), ?"+
			" FROM "+muT+" GROUP BY source, model"+upd, now).Error
	})
}

var tokenHourlyLastPrune time.Time

// pruneTokenHourly drops hourly rows past tokenHourlyRetention (they can no
// longer enter the 30-day window). Throttled to once an hour, best effort.
func pruneTokenHourly(db *gorm.DB) {
	if time.Since(tokenHourlyLastPrune) < time.Hour {
		return
	}
	tokenHourlyLastPrune = time.Now()
	db.Where("hour < ?", time.Now().UTC().Add(-tokenHourlyRetention).Truncate(time.Hour)).Delete(&models.TokenHourlyTotals{})
}

// EnsureTokenHourlySeed backfills token_hourly_totals ONCE from the minute rows
// still retained (up to 30 days), so the trailing-30-day figure has its full
// window immediately after the release. Same guard shape as
// EnsureTokenLifetimeSeed: a marker row inserted in the same transaction.
//
// The backfill runs in one-day slices: a single 30-day GROUP BY DATE_FORMAT
// over the minute tables took >10 s and hit the DB read timeout ("invalid
// connection" on the first boot, 2026-12-15), rolling the seed back. Each
// slice is small, and hours already present in token_hourly_totals (ingest
// that landed before this seed succeeded) are skipped so nothing doubles.
func EnsureTokenHourlySeed(db *gorm.DB) error {
	socT, err := tableOf(db, &models.SocKeyUsage{})
	if err != nil {
		return err
	}
	muT, err := tableOf(db, &models.ModelUsageMinute{})
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	// Seed only closed hours: the current hour is still accumulating via
	// ingest, so leave it to ingest. Stop at the earliest hour already in the
	// table (if any) — those rows came from ingest and must not be re-seeded.
	end := now.Truncate(time.Hour)
	var firstHour sql.NullTime
	if err := db.Model(&models.TokenHourlyTotals{}).Select("MIN(hour)").Scan(&firstHour).Error; err != nil {
		return err
	}
	if firstHour.Valid && firstHour.Time.Before(end) {
		end = firstHour.Time.UTC()
	}
	start := now.Add(-tokenHourlyRetention).Truncate(24 * time.Hour)
	if earliest, err := earliestMinute(db, socT); err == nil && earliest.Valid && earliest.Time.After(start) {
		start = earliest.Time.UTC().Truncate(24 * time.Hour)
	}
	if earliest, err := earliestMinute(db, muT); err == nil && earliest.Valid && earliest.Time.After(start) {
		start = earliest.Time.UTC().Truncate(24 * time.Hour)
	}
	upd := " ON DUPLICATE KEY UPDATE requests = requests + VALUES(requests), in_tokens = in_tokens + VALUES(in_tokens)," +
		" out_tokens = out_tokens + VALUES(out_tokens)"
	return db.Transaction(func(tx *gorm.DB) error {
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.TokenLifetime{
			Source: lifetimeMetaSource, Model: lifetimeHourlyMarker, Since: now, UpdatedAt: now,
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return nil // already seeded
		}
		for d := start; d.Before(end); d = d.AddDate(0, 0, 1) {
			hi := d.AddDate(0, 0, 1)
			if hi.After(end) {
				hi = end
			}
			if err := tx.Exec("INSERT INTO token_hourly_totals (hour, source, model, requests, in_tokens, out_tokens)"+
				" SELECT DATE_FORMAT(minute, '%Y-%m-%d %H:00:00'), 'soc', model,"+
				" COALESCE(SUM(requests),0), COALESCE(SUM(in_tokens),0), COALESCE(SUM(out_tokens),0)"+
				" FROM "+socT+" WHERE minute >= ? AND minute < ?"+
				" GROUP BY DATE_FORMAT(minute, '%Y-%m-%d %H:00:00'), model"+upd, d, hi).Error; err != nil {
				return err
			}
			if err := tx.Exec("INSERT INTO token_hourly_totals (hour, source, model, requests, in_tokens, out_tokens)"+
				" SELECT DATE_FORMAT(minute, '%Y-%m-%d %H:00:00'), source, model,"+
				" COALESCE(SUM(requests),0), COALESCE(SUM(in_tokens),0), COALESCE(SUM(out_tokens),0)"+
				" FROM "+muT+" WHERE minute >= ? AND minute < ?"+
				" GROUP BY DATE_FORMAT(minute, '%Y-%m-%d %H:00:00'), source, model"+upd, d, hi).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func earliestMinute(db *gorm.DB, table string) (sql.NullTime, error) {
	var v sql.NullTime
	err := db.Raw("SELECT MIN(minute) FROM " + table).Scan(&v).Error
	return v, err
}

type tokenTotals struct {
	Requests  int64 `json:"requests"`
	InTokens  int64 `json:"in_tokens"`
	OutTokens int64 `json:"out_tokens"`
	Tokens    int64 `json:"tokens"`
}

type tokenModelTotals struct {
	Model string `json:"model"`
	tokenTotals
}

type tokenSourceTotals struct {
	Source string `json:"source"`
	tokenTotals
	Models []tokenModelTotals `json:"models"`
}

func AdminTokenTotals(c *gin.Context) {
	var rows []models.TokenLifetime
	if err := common.DB.Find(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "read token totals: "+err.Error())
		return
	}
	pruneTokenHourly(common.DB)
	cutoff := time.Now().UTC().Truncate(time.Hour).Add(-tokenWindow)
	var hourly []models.TokenHourlyTotals
	if err := common.DB.Where("hour >= ?", cutoff).Find(&hourly).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "read token window totals: "+err.Error())
		return
	}
	out := summarizeLifetime(rows)
	winTotal, winSrcs := summarizeHourly(hourly)
	out["last_30d"] = gin.H{
		"days":    30,
		"since":   cutoff,
		"total":   winTotal,
		"sources": winSrcs,
	}
	ok(c, "ok", out)
}

func summarizeHourly(rows []models.TokenHourlyTotals) (tokenTotals, []tokenSourceTotals) {
	var total tokenTotals
	bySrc := map[string]*tokenSourceTotals{}
	for i := range rows {
		r := rows[i]
		s := bySrc[r.Source]
		if s == nil {
			s = &tokenSourceTotals{Source: r.Source, Models: []tokenModelTotals{}}
			bySrc[r.Source] = s
		}
		var m *tokenModelTotals
		for j := range s.Models {
			if s.Models[j].Model == r.Model {
				m = &s.Models[j]
				break
			}
		}
		if m == nil {
			s.Models = append(s.Models, tokenModelTotals{Model: r.Model})
			m = &s.Models[len(s.Models)-1]
		}
		m.Requests += r.Requests
		m.InTokens += r.InTokens
		m.OutTokens += r.OutTokens
		m.Tokens += r.InTokens + r.OutTokens
		s.Requests += r.Requests
		s.InTokens += r.InTokens
		s.OutTokens += r.OutTokens
		s.Tokens += r.InTokens + r.OutTokens
		total.Requests += r.Requests
		total.InTokens += r.InTokens
		total.OutTokens += r.OutTokens
		total.Tokens += r.InTokens + r.OutTokens
	}
	srcs := make([]tokenSourceTotals, 0, len(bySrc))
	for _, s := range bySrc {
		sort.Slice(s.Models, func(i, j int) bool { return s.Models[i].Tokens > s.Models[j].Tokens })
		srcs = append(srcs, *s)
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].Tokens > srcs[j].Tokens })
	return total, srcs
}

func summarizeLifetime(rows []models.TokenLifetime) gin.H {
	var total tokenTotals
	var since, counting *time.Time
	bySrc := map[string]*tokenSourceTotals{}
	for i := range rows {
		r := rows[i]
		if r.Source == lifetimeMetaSource {
			if r.Model == lifetimeMetaModel { // other _meta rows are markers (archive backfill)
				t := r.Since
				counting = &t
			}
			continue
		}
		s := bySrc[r.Source]
		if s == nil {
			s = &tokenSourceTotals{Source: r.Source, Models: []tokenModelTotals{}}
			bySrc[r.Source] = s
		}
		m := tokenModelTotals{Model: r.Model, tokenTotals: tokenTotals{
			Requests: r.Requests, InTokens: r.InTokens, OutTokens: r.OutTokens, Tokens: r.InTokens + r.OutTokens}}
		s.Models = append(s.Models, m)
		s.Requests += m.Requests
		s.InTokens += m.InTokens
		s.OutTokens += m.OutTokens
		s.Tokens += m.Tokens
		total.Requests += m.Requests
		total.InTokens += m.InTokens
		total.OutTokens += m.OutTokens
		total.Tokens += m.Tokens
		if !r.Since.IsZero() && (since == nil || r.Since.Before(*since)) {
			t := r.Since
			since = &t
		}
	}
	srcs := make([]tokenSourceTotals, 0, len(bySrc))
	for _, s := range bySrc {
		sort.Slice(s.Models, func(i, j int) bool { return s.Models[i].Tokens > s.Models[j].Tokens })
		srcs = append(srcs, *s)
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].Tokens > srcs[j].Tokens })
	return gin.H{"total": total, "since": since, "counting_since": counting, "sources": srcs}
}
