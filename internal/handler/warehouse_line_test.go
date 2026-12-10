package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func warehouseRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/internal/warehouse-line", RequireBridge(), InternalWarehouseLine)
	r.GET("/api/v1/me/services", MeServices)
	r.GET("/api/v1/me/services/mine", MeServicesMine)
	r.GET("/api/v1/me/services/queue", MeServicesQueue)
	r.POST("/api/v1/me/services/cancel", MeServicesCancel)
	return r
}

func whReport(t *testing.T, h http.Handler, secret string, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/api/v1/internal/warehouse-line", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Bridge-Secret", secret)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	return w.Code, data
}

func TestWarehouseLineKey(t *testing.T) {
	k := warehouseLineKey("home", "0b9d7f9e-2a43-4c55-9d2a-111111111111")
	if !warehouseLineKeyRe.MatchString(k) || k == warehouseLineKey("nus", "0b9d7f9e-2a43-4c55-9d2a-111111111111") {
		t.Fatalf("key %q", k)
	}
}

func TestWarehouseLine(t *testing.T) {
	_, ownerTok, otherTok := fleetTestSetup(t)
	t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "wh-bridge")
	if err := EnsureServiceCatalog(common.DB); err != nil {
		t.Fatal(err)
	}
	const id = "warehouse-jobs.home"
	set := func(upd map[string]any) {
		common.DB.Model(&models.ServiceCatalog{}).Where("id = ?", id).Updates(upd)
		serviceCatalogCache.drop()
	}
	set(map[string]any{"capacity": 2, "per_user_running": 1, "per_user_line": 4, "paused": false, "edited": false})
	clean := func() {
		common.DB.Where("service = ?", id).Delete(&models.WarehouseLineHub{})
		common.DB.Where("service = ?", id).Delete(&models.WarehouseLineCancel{})
	}
	clean()
	t.Cleanup(func() {
		set(map[string]any{"edited": false})
		_ = EnsureServiceCatalog(common.DB)
		clean()
	})
	owner, _ := currentSubOf(t, ownerTok)
	other, _ := currentSubOf(t, otherTok)
	h := warehouseRouter()

	// The bridge secret gates the report.
	if code, _ := whReport(t, h, "wrong", map[string]any{"hub": "home"}); code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("wrong secret = %d", code)
	}
	// A hub with no line is told so (it uses its own defaults).
	if _, d := whReport(t, h, "wh-bridge", map[string]any{"hub": "nus", "items": []any{}}); d["line"] != false {
		t.Fatalf("nus should have no line: %v", d)
	}

	now := time.Now().UTC()
	j1, j2, j3 := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	items := []any{
		map[string]any{"job_id": j1, "sub": owner, "app": "kol", "runtime": "lumilake", "site": "home", "state": "running",
			"arrived": now.Add(-3 * time.Minute), "admitted_at": now.Add(-2 * time.Minute)},
		map[string]any{"job_id": j2, "sub": owner, "app": "kol", "runtime": "lumilake", "site": "home", "state": "waiting",
			"arrived": now.Add(-time.Minute)},
		map[string]any{"job_id": j3, "sub": other, "app": "x", "state": "waiting", "arrived": now},
		map[string]any{"job_id": "not-a-job", "sub": other, "state": "waiting", "arrived": now},
	}
	code, d := whReport(t, h, "wh-bridge", map[string]any{"hub": "home", "items": items})
	if code != 200 || d["line"] != true || d["capacity"] != float64(2) || d["per_user_running"] != float64(1) ||
		d["per_user_line"] != float64(4) || d["paused"] != false {
		t.Fatalf("report answer = %d %v", code, d)
	}
	if c, _ := d["cancel"].([]any); len(c) != 0 {
		t.Fatalf("no cancels yet: %v", d["cancel"])
	}

	// The owner's mine: j1 running, j2 waiting on their own quota.
	code, mine := sbxAPI(t, h, "GET", "/api/v1/me/services/mine", "", ownerTok)
	got, _ := mine["items"].([]any)
	var j2item map[string]any
	for _, x := range got {
		m := x.(map[string]any)
		if m["job_id"] == j2 {
			j2item = m
		}
	}
	if code != 200 || len(got) != 2 || j2item == nil || j2item["status"] != "queued" {
		t.Fatalf("owner's mine = %d %v", code, mine)
	}
	if w, _ := j2item["words"].(string); !strings.Contains(w, "waiting for your earlier data jobs") {
		t.Fatalf("j2 words: %q", w)
	}
	// app= filters.
	if _, m := sbxAPI(t, h, "GET", "/api/v1/me/services/mine?app=other-app", "", ownerTok); len(m["items"].([]any)) != 0 {
		t.Fatalf("app filter: %v", m)
	}
	// The services list shows the line with its busy and waiting counts.
	w := fleetServe(t, h, "GET", "/api/v1/me/services", "", otherTok)
	if !strings.Contains(w.Body.String(), `"id":"warehouse-jobs.home"`) {
		t.Fatalf("services list lacks the data job line: %s", w.Body.String())
	}

	// Another person cannot cancel j2; its owner can, and the hub hears it until j2 leaves the line.
	k2 := warehouseLineKey("home", j2)
	if code, _ := sbxAPI(t, h, "POST", "/api/v1/me/services/cancel", `{"key":"`+k2+`"}`, otherTok); code != http.StatusForbidden {
		t.Fatalf("other's cancel = %d", code)
	}
	code, cres := sbxAPI(t, h, "POST", "/api/v1/me/services/cancel", `{"key":"`+k2+`"}`, ownerTok)
	if code != 200 || cres["status"] != "canceled" {
		t.Fatalf("owner's cancel = %d %v", code, cres)
	}
	_, _ = sbxAPI(t, h, "POST", "/api/v1/me/services/cancel", `{"key":"`+k2+`"}`, ownerTok) // twice = one row
	_, d = whReport(t, h, "wh-bridge", map[string]any{"hub": "home", "items": items})
	c, _ := d["cancel"].([]any)
	if len(c) != 1 || c[0].(map[string]any)["job_id"] != j2 {
		t.Fatalf("hub should hear one cancel for j2: %v", d["cancel"])
	}
	// The hub cancelled j2: it is gone from the report, and the cancel is done.
	_, d = whReport(t, h, "wh-bridge", map[string]any{"hub": "home", "items": []any{items[0], items[2]}})
	if c, _ := d["cancel"].([]any); len(c) != 0 {
		t.Fatalf("cancel should be done: %v", d["cancel"])
	}
	var n int64
	common.DB.Model(&models.WarehouseLineCancel{}).Where("service = ? AND done = ?", id, true).Count(&n)
	if n != 1 {
		t.Fatalf("done cancels = %d", n)
	}
	// An unknown key is a 404.
	if code, _ := sbxAPI(t, h, "POST", "/api/v1/me/services/cancel", `{"key":"`+k2+`"}`, ownerTok); code != http.StatusNotFound {
		t.Fatalf("cancel of a gone job = %d", code)
	}

	// Paused: the answer says so, with the reason.
	set(map[string]any{"paused": true, "paused_reason": "hub maintenance"})
	_, d = whReport(t, h, "wh-bridge", map[string]any{"hub": "home", "items": []any{}})
	if d["paused"] != true || d["paused_reason"] != "hub maintenance" {
		t.Fatalf("paused answer: %v", d)
	}
	// SERVICE_LINE=off: no line.
	set(map[string]any{"paused": false})
	t.Setenv("SERVICE_LINE", "off")
	if _, d = whReport(t, h, "wh-bridge", map[string]any{"hub": "home", "items": []any{}}); d["line"] != false {
		t.Fatalf("line off: %v", d)
	}
}
