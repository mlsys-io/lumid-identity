package handler

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

func lifetimeTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	releaseTestDBOnCleanup(t, db)
	db.Migrator().DropTable(&models.SocKeyUsage{}, &models.ModelUsageMinute{}, &models.TokenLifetime{}, &models.TokenHourlyTotals{})
	if err := db.AutoMigrate(&models.SocKeyUsage{}, &models.ModelUsageMinute{}, &models.TokenLifetime{}, &models.TokenHourlyTotals{}); err != nil {
		t.Fatal(err)
	}
	common.DB = db
	return db
}

func lifetimeOf(t *testing.T, db *gorm.DB, source, model string) models.TokenLifetime {
	t.Helper()
	var r models.TokenLifetime
	db.Where("source = ? AND model = ?", source, model).First(&r)
	return r
}

func TestTokenLifetimeSeedIngestAndSurvivesPrune(t *testing.T) {
	db := lifetimeTestDB(t)
	old := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Minute)
	db.Create(&models.SocKeyUsage{KeyID: 1, Model: "deepseek-v4.1-flash", Minute: old, Requests: 2, InTokens: 100, OutTokens: 10})
	db.Create(&models.SocKeyUsage{KeyID: 2, Model: "deepseek-v4.1-flash", Minute: old.Add(time.Hour), Requests: 1, InTokens: 50, OutTokens: 5})
	db.Create(&models.ModelUsageMinute{Source: "claude", Model: "claude-opus-5-5", Minute: old.Add(24 * time.Hour), Requests: 4, InTokens: 1000, OutTokens: 50})

	// Seed runs once: a second boot (or a second replica) must not double it.
	for i := 0; i < 2; i++ {
		if err := EnsureTokenLifetimeSeed(db); err != nil {
			t.Fatal(err)
		}
	}
	if r := lifetimeOf(t, db, "soc", "deepseek-v4.1-flash"); r.InTokens != 150 || r.OutTokens != 15 || r.Requests != 3 || !r.Since.Equal(old) {
		t.Fatalf("soc seed %+v", r)
	}
	if r := lifetimeOf(t, db, "claude", "claude-opus-5-5"); r.InTokens != 1000 || r.OutTokens != 50 {
		t.Fatalf("claude seed %+v", r)
	}

	gin.SetMode(gin.TestMode)
	rt := gin.New()
	rt.POST("/soc", InternalSocKeyUsage)
	rt.POST("/mu", InternalModelUsage)
	rt.GET("/totals", AdminTokenTotals)
	post := func(path string, body map[string]any) {
		b, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		rt.ServeHTTP(w, httptest.NewRequest("POST", path, bytes.NewReader(b)))
		if w.Code != 200 {
			t.Fatalf("%s %d %s", path, w.Code, w.Body.String())
		}
	}
	minute := time.Now().UTC().Truncate(time.Minute).Unix()
	post("/soc", map[string]any{"rows": []map[string]any{
		{"key_id": 1, "model": "deepseek-v4.1-flash", "minute": minute, "requests": 5, "in_tokens": 7000, "out_tokens": 300},
		{"key_id": 2, "model": "deepseek-v4.1-flash", "minute": minute, "requests": 1, "in_tokens": 1000, "out_tokens": 100},
		{"key_id": 1, "model": "qwen4-35b", "minute": minute, "requests": 2, "in_tokens": 20, "out_tokens": 40},
	}})
	post("/mu", map[string]any{"rows": []map[string]any{
		{"source": "claude", "model": "claude-opus-5-5", "minute": minute, "requests": 1, "in_tokens": 5000, "out_tokens": 500},
	}})
	// The same minute again (a second replica's delta): adds, like the minute rows.
	post("/mu", map[string]any{"rows": []map[string]any{
		{"source": "claude", "model": "claude-opus-5-5", "minute": minute, "requests": 1, "in_tokens": 5000, "out_tokens": 500},
	}})
	if r := lifetimeOf(t, db, "soc", "deepseek-v4.1-flash"); r.InTokens != 8150 || r.OutTokens != 415 || r.Requests != 9 || !r.Since.Equal(old) {
		t.Fatalf("soc after ingest %+v", r)
	}
	if r := lifetimeOf(t, db, "claude", "claude-opus-5-5"); r.InTokens != 11000 || r.OutTokens != 1050 || r.Requests != 6 {
		t.Fatalf("claude after ingest %+v", r)
	}

	// Pruning the minute tables must not touch the all-time totals.
	db.Where("1 = 1").Delete(&models.SocKeyUsage{})
	db.Where("1 = 1").Delete(&models.ModelUsageMinute{})

	w := httptest.NewRecorder()
	rt.ServeHTTP(w, httptest.NewRequest("GET", "/totals", nil))
	var resp struct {
		Data struct {
			Total         tokenTotals         `json:"total"`
			Since         *time.Time          `json:"since"`
			CountingSince *time.Time          `json:"counting_since"`
			Sources       []tokenSourceTotals `json:"sources"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != 200 {
		t.Fatalf("totals %d %s", w.Code, w.Body.String())
	}
	d := resp.Data
	wantTokens := int64(8150 + 415 + 20 + 40 + 11000 + 1050)
	if d.Total.Tokens != wantTokens || d.Total.Requests != 17 {
		t.Fatalf("total %+v, want %d tokens / 17 requests", d.Total, wantTokens)
	}
	if d.Since == nil || !d.Since.Equal(old) || d.CountingSince == nil {
		t.Fatalf("since=%v counting_since=%v", d.Since, d.CountingSince)
	}
	if len(d.Sources) != 2 || d.Sources[0].Source != "claude" || d.Sources[1].Source != "soc" ||
		len(d.Sources[1].Models) != 2 || d.Sources[1].Models[0].Model != "deepseek-v4.1-flash" {
		t.Fatalf("sources %+v", d.Sources)
	}
}

func TestTokenLifetimeOnpremSnapshotCountedOnce(t *testing.T) {
	db := lifetimeTestDB(t)
	tok, qps := 120.0, 0.5
	onpremStatsMu.Lock()
	onpremStatsCache = &onpremStatsCached{at: time.Now(), data: onpremStatsPayload{Available: true, Backends: []onpremBackendStats{
		{Label: "gx10-tp2", URL: "http://100.120.137.90:8000", Healthy: true, TokS: &tok, QPS: &qps, Inflight: 3},
	}}}
	onpremStatsMu.Unlock()
	now := time.Now().UTC()
	sampleOnprem(now)
	sampleOnprem(now) // second replica, same minute: replaces, must not add again
	if r := lifetimeOf(t, db, "onprem", "gx10-tp2"); r.OutTokens != 7200 || r.Requests != 30 {
		t.Fatalf("onprem lifetime %+v (want one minute: 7200 out, 30 req)", r)
	}
	sampleOnprem(now.Add(time.Minute)) // next minute adds
	if r := lifetimeOf(t, db, "onprem", "gx10-tp2"); r.OutTokens != 14400 {
		t.Fatalf("onprem lifetime after 2 minutes %+v", r)
	}
}

func TestTokenLifetimeLast30Days(t *testing.T) {
	db := lifetimeTestDB(t)
	now := time.Now().UTC()
	old := now.Add(-40 * 24 * time.Hour).Truncate(time.Hour)
	recent := now.Add(-2 * time.Hour).Truncate(time.Hour)
	db.Create(&models.ModelUsageMinute{Source: "claude", Model: "claude-opus-5-5", Minute: old, Requests: 1, InTokens: 100, OutTokens: 10})
	db.Create(&models.ModelUsageMinute{Source: "claude", Model: "claude-opus-5-5", Minute: recent, Requests: 2, InTokens: 200, OutTokens: 20})
	db.Create(&models.ModelUsageMinute{Source: "claude", Model: "claude-opus-5-5", Minute: recent.Add(10 * time.Minute), Requests: 3, InTokens: 300, OutTokens: 30})
	db.Create(&models.SocKeyUsage{KeyID: 1, Model: "deepseek-v4.1-flash", Minute: recent, Requests: 4, InTokens: 400, OutTokens: 40})

	// Seed runs once: a second boot must not double it.
	for i := 0; i < 2; i++ {
		if err := EnsureTokenLifetimeSeed(db); err != nil {
			t.Fatal(err)
		}
		if err := EnsureTokenHourlySeed(db); err != nil {
			t.Fatal(err)
		}
	}
	var hourly []models.TokenHourlyTotals
	db.Order("source, hour, model").Find(&hourly)
	// The two recent claude minutes sum into one hour (2+3 req, 200+300 in,
	// 20+30 out), plus the soc row. The 40-day-old minute is past the seed's
	// 35-day backfill window (the minute tables keep 30 days), so not seeded.
	if len(hourly) != 2 {
		t.Fatalf("hourly rows %+v", hourly)
	}
	if hourly[0].Source != "claude" || hourly[0].InTokens != 500 || hourly[0].Requests != 5 ||
		hourly[1].Source != "soc" || hourly[1].InTokens != 400 {
		t.Fatalf("hourly rows %+v", hourly)
	}
	// An hourly row older than the 30-day window (e.g. from before a prune)
	// must stay in the all-time total but stay out of last_30d.
	db.Create(&models.TokenHourlyTotals{Hour: old, Source: "claude", Model: "claude-opus-5-5", Requests: 1, InTokens: 100, OutTokens: 10})

	gin.SetMode(gin.TestMode)
	rt := gin.New()
	rt.POST("/mu", InternalModelUsage)
	rt.GET("/totals", AdminTokenTotals)
	minute := now.Truncate(time.Minute).Unix()
	b, _ := json.Marshal(map[string]any{"rows": []map[string]any{
		{"source": "claude", "model": "claude-opus-5-5", "minute": minute, "requests": 1, "in_tokens": 1000, "out_tokens": 100},
	}})
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, httptest.NewRequest("POST", "/mu", bytes.NewReader(b)))
	if w.Code != 200 {
		t.Fatalf("ingest %d %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	rt.ServeHTTP(w, httptest.NewRequest("GET", "/totals", nil))
	var resp struct {
		Data struct {
			Total  tokenTotals `json:"total"`
			Last30 struct {
				Days    int                 `json:"days"`
				Since   *time.Time          `json:"since"`
				Total   tokenTotals         `json:"total"`
				Sources []tokenSourceTotals `json:"sources"`
			} `json:"last_30d"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != 200 {
		t.Fatalf("totals %d %s", w.Code, w.Body.String())
	}
	d := resp.Data
	// All-time includes the 40-day-old row; last_30d excludes it.
	if d.Total.Tokens != (110 + 220 + 330 + 440 + 1100) {
		t.Fatalf("all-time total %+v", d.Total)
	}
	if d.Last30.Days != 30 || d.Last30.Since == nil {
		t.Fatalf("last_30d meta %+v", d.Last30)
	}
	if d.Last30.Total.Tokens != (220+330+440+1100) || d.Last30.Total.Requests != 10 {
		t.Fatalf("last_30d total %+v (want 2090 tokens, 10 requests)", d.Last30.Total)
	}
	if len(d.Last30.Sources) != 2 || d.Last30.Sources[0].Source != "claude" || d.Last30.Sources[0].Tokens != 1650 ||
		d.Last30.Sources[1].Source != "soc" || d.Last30.Sources[1].Tokens != 440 {
		t.Fatalf("last_30d sources %+v", d.Last30.Sources)
	}
}
