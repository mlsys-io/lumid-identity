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
)

type lifetimeDelta struct {
	source, model string
	minute        time.Time
	requests      int64
	in, out       int64
}

// addLifetime folds deltas into token_lifetime_totals (one upsert per source/model).
func addLifetime(tx *gorm.DB, deltas []lifetimeDelta) error {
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
	return tx.Clauses(clause.OnConflict{DoUpdates: clause.Set{
		add("requests"), add("in_tokens"), add("out_tokens"),
		{Column: clause.Column{Name: "since"}, Value: gorm.Expr("LEAST(since, VALUES(since))")},
		{Column: clause.Column{Name: "updated_at"}, Value: gorm.Expr("VALUES(updated_at)")},
	}}).Create(&rows).Error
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
	ok(c, "ok", summarizeLifetime(rows))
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
