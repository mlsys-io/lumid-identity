package handler

import (
	"net/http"
	"regexp"
	"sort"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"

	"github.com/gin-gonic/gin"
)

// Per-key usage of DIRECT Anthropic API keys, for the /code page.
//
//	POST /api/v1/admin/claude-api-usage        {events:[...]}  (RequireAdmin) ingest from the operator's claude-call helper
//	GET  /api/v1/admin/claude-api-usage                        (RequireAdmin) per-key totals + status
//	POST /api/v1/admin/claude-api-usage/clear                  (RequireAdmin) reset the counters
//
// Only a position label ("key1", "pat", ...) and token counts cross this
// boundary. The API key itself is never sent, stored or logged.

var claudeAPIKeyLabelRE = regexp.MustCompile(`^(key[0-9]{1,2}|pat)$`)

var claudeAPIKeyStatuses = map[string]string{
	"working": "working", "no_balance": "no_balance", "rate_limited": "rate_limited",
	"rejected": "rejected", "error": "error",
}

const (
	claudeAPIUsageMaxBatch  = 200
	claudeAPIUsageMaxTokens = int64(1) << 40 // sanity cap per field; a real call is far below
)

type claudeAPIUsageEvent struct {
	TS         string `json:"ts"` // RFC3339; empty = now
	Key        string `json:"key"`
	Model      string `json:"model"`
	Status     string `json:"status"`
	HTTP       int    `json:"http"`
	In         int64  `json:"in"`
	Out        int64  `json:"out"`
	CacheRead  int64  `json:"cache_read"`
	CacheWrite int64  `json:"cache_write"`
}

func clampTok(v int64) int64 {
	if v < 0 {
		return 0
	}
	if v > claudeAPIUsageMaxTokens {
		return claudeAPIUsageMaxTokens
	}
	return v
}

// AdminClaudeAPIUsageIngest — POST /api/v1/admin/claude-api-usage
func AdminClaudeAPIUsageIngest(c *gin.Context) {
	var req struct {
		Events []claudeAPIUsageEvent `json:"events"`
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Events) == 0 {
		fail(c, http.StatusBadRequest, 1001, "events required")
		return
	}
	if len(req.Events) > claudeAPIUsageMaxBatch {
		fail(c, http.StatusBadRequest, 1001, "too many events in one request")
		return
	}
	now := time.Now().UTC()
	rows := make([]models.ClaudeAPIKeyUsage, 0, len(req.Events))
	for _, e := range req.Events {
		if !claudeAPIKeyLabelRE.MatchString(e.Key) {
			fail(c, http.StatusBadRequest, 1001, "bad key label (want key1..key99 or pat)")
			return
		}
		status, okStatus := claudeAPIKeyStatuses[e.Status]
		if !okStatus {
			fail(c, http.StatusBadRequest, 1001, "bad status")
			return
		}
		ts := now
		if e.TS != "" {
			if t, err := time.Parse(time.RFC3339, e.TS); err == nil && t.After(now.Add(-72*time.Hour)) && !t.After(now.Add(5*time.Minute)) {
				ts = t.UTC()
			}
		}
		model := e.Model
		if len(model) > 64 {
			model = model[:64]
		}
		rows = append(rows, models.ClaudeAPIKeyUsage{
			TS: ts, KeyLabel: e.Key, Model: model, Status: status, HTTP: e.HTTP,
			TokensIn: clampTok(e.In), TokensOut: clampTok(e.Out),
			CacheRead: clampTok(e.CacheRead), CacheWrite: clampTok(e.CacheWrite),
		})
	}
	if err := common.DB.Create(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not record usage")
		return
	}
	ok_(c, "ok", gin.H{"recorded": len(rows)})
}

type claudeAPIUsageRow struct {
	Key        string `json:"key"`
	In         int64  `json:"in"`
	Out        int64  `json:"out"`
	CacheRead  int64  `json:"cache_read"`
	CacheWrite int64  `json:"cache_write"`
	Calls      int64  `json:"calls"`
	Status     string `json:"status"`
	Last       string `json:"last"`
	Model      string `json:"model,omitempty"`
}

// AdminClaudeAPIUsage — GET /api/v1/admin/claude-api-usage
func AdminClaudeAPIUsage(c *gin.Context) {
	var clearedAt uint64
	common.DB.Model(&models.ClaudeAPIKeyUsage{}).Where("status = ?", "clear").
		Select("COALESCE(MAX(id), 0)").Scan(&clearedAt)

	type agg struct {
		KeyLabel string
		In, Out  int64
		CR, CW   int64
		Calls    int64
	}
	var sums []agg
	if err := common.DB.Model(&models.ClaudeAPIKeyUsage{}).
		Select("key_label, COALESCE(SUM(tokens_in),0) AS `in`, COALESCE(SUM(tokens_out),0) AS `out`, "+
			"COALESCE(SUM(cache_read),0) AS cr, COALESCE(SUM(cache_write),0) AS cw, COUNT(*) AS calls").
		Where("id > ? AND status = ?", clearedAt, "working").
		Group("key_label").Scan(&sums).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not read usage")
		return
	}

	// Every key ever seen gets a row, even with zero counts since the last clear.
	var labels []string
	common.DB.Model(&models.ClaudeAPIKeyUsage{}).Where("status <> ?", "clear").Distinct().Pluck("key_label", &labels)

	byKey := map[string]*claudeAPIUsageRow{}
	for _, l := range labels {
		r := &claudeAPIUsageRow{Key: l}
		var last models.ClaudeAPIKeyUsage
		if common.DB.Where("key_label = ? AND status <> ?", l, "clear").Order("id DESC").First(&last).Error == nil {
			r.Status, r.Last, r.Model = last.Status, last.TS.UTC().Format(time.RFC3339), last.Model
		}
		byKey[l] = r
	}
	for _, s := range sums {
		if r, found := byKey[s.KeyLabel]; found {
			r.In, r.Out, r.CacheRead, r.CacheWrite, r.Calls = s.In, s.Out, s.CR, s.CW, s.Calls
		}
	}
	out := make([]claudeAPIUsageRow, 0, len(byKey))
	for _, r := range byKey {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })

	var clearedTS *string
	var clr models.ClaudeAPIKeyUsage
	if clearedAt > 0 && common.DB.Where("id = ?", clearedAt).First(&clr).Error == nil {
		s := clr.TS.UTC().Format(time.RFC3339)
		clearedTS = &s
	}
	ok_(c, "ok", gin.H{"keys": out, "cleared_at": clearedTS})
}

// AdminClaudeAPIUsageClear — POST /api/v1/admin/claude-api-usage/clear
// Appends a marker; no usage row is deleted.
func AdminClaudeAPIUsageClear(c *gin.Context) {
	row := models.ClaudeAPIKeyUsage{TS: time.Now().UTC(), KeyLabel: "*", Status: "clear"}
	if err := common.DB.Create(&row).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not clear")
		return
	}
	ok_(c, "ok", gin.H{"cleared_at": row.TS.UTC().Format(time.RFC3339)})
}
