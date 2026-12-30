package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"lumid_identity/internal/common"
	"lumid_identity/models"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

func apiUsageRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/u", AdminClaudeAPIUsageIngest)
	r.GET("/u", AdminClaudeAPIUsage)
	r.POST("/u/clear", AdminClaudeAPIUsageClear)
	return r
}

func apiUsagePost(r *gin.Engine, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(body)))
	return w
}

// Validation runs before any DB access, so these need no database.
func TestClaudeAPIUsageIngestRejectsBadInput(t *testing.T) {
	r := apiUsageRouter()
	for name, body := range map[string]string{
		"no events":        `{"events":[]}`,
		"not json":         `nope`,
		"secret as label":  `{"events":[{"key":"sk-ant-api03-abc","status":"working"}]}`,
		"unknown label":    `{"events":[{"key":"other","status":"working"}]}`,
		"unknown status":   `{"events":[{"key":"key1","status":"clear"}]}`,
		"empty status":     `{"events":[{"key":"key1"}]}`,
		"label with space": `{"events":[{"key":"key 1","status":"working"}]}`,
	} {
		if w := apiUsagePost(r, "/u", body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: want 400, got %d (%s)", name, w.Code, w.Body.String())
		}
	}
}

func TestClaudeAPIUsageCountsStatusAndClear(t *testing.T) {
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	db, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	releaseTestDBOnCleanup(t, db)
	db.Migrator().DropTable(&models.ClaudeAPIKeyUsage{})
	if err := db.AutoMigrate(&models.ClaudeAPIKeyUsage{}); err != nil {
		t.Fatal(err)
	}
	common.DB = db
	r := apiUsageRouter()

	post := `{"events":[
	  {"key":"key1","model":"m","status":"working","http":200,"in":10,"out":2},
	  {"key":"key1","model":"m","status":"working","http":200,"in":5,"out":1,"cache_read":7},
	  {"key":"key2","status":"no_balance","http":400}]}`
	if w := apiUsagePost(r, "/u", post); w.Code != 200 {
		t.Fatalf("ingest %d %s", w.Code, w.Body.String())
	}

	type resp struct {
		Data struct {
			Keys []claudeAPIUsageRow `json:"keys"`
		} `json:"data"`
	}
	get := func() map[string]claudeAPIUsageRow {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/u", nil))
		var out resp
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		m := map[string]claudeAPIUsageRow{}
		for _, k := range out.Data.Keys {
			m[k.Key] = k
		}
		return m
	}

	m := get()
	if k := m["key1"]; k.In != 15 || k.Out != 3 || k.CacheRead != 7 || k.Calls != 2 || k.Status != "working" {
		t.Fatalf("key1 %+v", k)
	}
	if k := m["key2"]; k.Status != "no_balance" || k.In != 0 || k.Calls != 0 {
		t.Fatalf("key2 %+v", k)
	}

	// Clear zeroes the counters, keeps every key's last status, deletes nothing.
	if w := apiUsagePost(r, "/u/clear", ``); w.Code != 200 {
		t.Fatalf("clear %d", w.Code)
	}
	m = get()
	if k := m["key1"]; k.In != 0 || k.Calls != 0 || k.Status != "working" {
		t.Fatalf("key1 after clear %+v", k)
	}
	var n int64
	db.Model(&models.ClaudeAPIKeyUsage{}).Where("status <> ?", "clear").Count(&n)
	if n != 3 {
		t.Fatalf("clear must not delete usage rows, have %d", n)
	}

	// Usage after a clear counts again.
	apiUsagePost(r, "/u", `{"events":[{"key":"key1","status":"working","http":200,"in":4,"out":1}]}`)
	if k := get()["key1"]; k.In != 4 || k.Calls != 1 {
		t.Fatalf("key1 after new call %+v", k)
	}
}
