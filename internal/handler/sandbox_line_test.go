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

func TestSandboxDecide(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	sup := lineSupply{Capacity: 4, PerUserRunning: 1}
	cases := []struct {
		name  string
		items []sbxItem
		sup   lineSupply
		me    string
		want  bool
		held  string
	}{
		{"free card, nobody ahead", []sbxItem{{Key: "a", Sub: "u1", Fits: true, Arrived: at(0)}}, sup, "a", true, ""},
		{"no card free", []sbxItem{{Key: "a", Sub: "u1", Arrived: at(0)}}, sup, "a", false, "no_card"},
		{"paused", []sbxItem{{Key: "a", Sub: "u1", Fits: true, Arrived: at(0)}},
			lineSupply{Capacity: 4, PerUserRunning: 1, Paused: true}, "a", false, "paused"},
		{"own sandbox holds the quota", []sbxItem{
			{Key: "h", Sub: "u1", Fits: true, Arrived: at(0), Admitted: true},
			{Key: "a", Sub: "u1", Fits: true, Arrived: at(5)}}, sup, "a", false, "your_quota"},
		{"capacity reached", []sbxItem{
			{Key: "h", Sub: "u2", Arrived: at(0), Admitted: true},
			{Key: "a", Sub: "u1", Fits: true, Arrived: at(5)}}, lineSupply{Capacity: 1, PerUserRunning: 1}, "a", false, "full"},
		{"an earlier create for any card goes first", []sbxItem{
			{Key: "e", Sub: "u2", Arrived: at(0)},
			{Key: "a", Sub: "u1", Fits: true, Arrived: at(5)}}, sup, "a", false, "behind"},
		{"an earlier create for the same card goes first", []sbxItem{
			{Key: "e", Sub: "u2", Want: "RTX 5090", Arrived: at(0)},
			{Key: "a", Sub: "u1", Want: "RTX 5090", Fits: true, Arrived: at(5)}}, sup, "a", false, "behind"},
		{"a free 5080 is not held for someone waiting on a 5090", []sbxItem{
			{Key: "e", Sub: "u2", Want: "RTX 5090", Arrived: at(0)},
			{Key: "a", Sub: "u1", Want: "RTX 5080", Fits: true, Arrived: at(5)}}, sup, "a", true, ""},
		{"nor for any card when the 5090 waiter saw none free", []sbxItem{
			{Key: "e", Sub: "u2", Want: "RTX 5090", Arrived: at(0)},
			{Key: "a", Sub: "u1", Fits: true, Arrived: at(5)}}, sup, "a", true, ""},
		{"an earlier one at its own quota does not block", []sbxItem{
			{Key: "h", Sub: "u2", Arrived: at(0), Admitted: true},
			{Key: "e", Sub: "u2", Fits: true, Arrived: at(1)},
			{Key: "a", Sub: "u1", Fits: true, Arrived: at(5)}}, sup, "a", true, ""},
		{"admitted already", []sbxItem{{Key: "a", Sub: "u1", Arrived: at(0), Admitted: true}}, sup, "a", true, ""},
		{"capacity zero", []sbxItem{{Key: "a", Sub: "u1", Fits: true, Arrived: at(0)}},
			lineSupply{Capacity: 0, PerUserRunning: 1}, "a", false, "full"},
	}
	for _, c := range cases {
		got, held := sandboxDecide(c.items, c.sup, c.me)
		if got != c.want || held != c.held {
			t.Errorf("%s: got %v %q, want %v %q", c.name, got, held, c.want, c.held)
		}
	}
}

func TestSandboxLineKeyIsShared(t *testing.T) {
	k := sandboxLineKey("office", "sub-1", "box")
	if !sandboxLineKeyRe.MatchString(k) {
		t.Fatalf("key %q", k)
	}
	if (sandboxHolder{Sub: "sub-1", Name: "box"}).key("office") != k {
		t.Fatal("a holder and the create it came from must share a key")
	}
	if sandboxLineKey("home", "sub-1", "box") == k {
		t.Fatal("sites must not share keys")
	}
}

// ── Integration (MySQL) ────────────────────────────────────────────────

func sandboxRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/identity/sandbox-admit", RequireSandboxRoleSecret(), SandboxAdmit)
	r.GET("/api/v1/me/services", MeServices)
	r.GET("/api/v1/me/services/mine", MeServicesMine)
	r.GET("/api/v1/me/services/queue", MeServicesQueue)
	r.POST("/api/v1/me/services/cancel", MeServicesCancel)
	return r
}

func sbxPost(t *testing.T, h http.Handler, body map[string]any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/api/v1/identity/sandbox-admit", bytes.NewReader(raw))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Sandbox-Role-Secret", "sbx-secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("admit = %d %s", w.Code, w.Body.String())
	}
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	return data
}

func emailOf(t *testing.T, sub string) string {
	t.Helper()
	var u models.User
	if common.DB.Select("email").First(&u, "id = ?", sub).Error != nil {
		t.Fatalf("no user %s", sub)
	}
	return u.Email
}

// The GPU sandbox line end to end: first come, first served on a free card;
// the second waits with words; holders free the slot; cancel tells the asker
// once; the per-person line limit; the switch and an unknown site admit.
func TestSandboxLine(t *testing.T) {
	_, ownerTok, otherTok := fleetTestSetup(t)
	t.Setenv("SANDBOX_ROLE_SECRET", "sbx-secret")
	if err := EnsureServiceCatalog(common.DB); err != nil {
		t.Fatal(err)
	}
	set := func(upd map[string]any) {
		common.DB.Model(&models.ServiceCatalog{}).Where("id = ?", "sandbox-gpu.home").Updates(upd)
		serviceCatalogCache.drop()
	}
	set(map[string]any{"capacity": 1, "per_user_running": 1, "per_user_line": 1, "per_user_daily": 0,
		"paused": false, "edited": false})
	t.Cleanup(func() {
		set(map[string]any{"edited": false})
		_ = EnsureServiceCatalog(common.DB)
		common.DB.Where("service = ?", "sandbox-gpu.home").Delete(&models.SandboxLineTicket{})
		common.DB.Where("site = ?", "home").Delete(&models.SandboxLineSite{})
	})
	common.DB.Where("service = ?", "sandbox-gpu.home").Delete(&models.SandboxLineTicket{})
	owner, _ := currentSubOf(t, ownerTok)
	other, _ := currentSubOf(t, otherTok)
	ownerEmail, otherEmail := emailOf(t, owner), emailOf(t, other)
	h := sandboxRouter()

	// A: a free card, nobody ahead → admitted.
	a := sbxPost(t, h, map[string]any{"site": "home", "email": ownerEmail, "name": "box-a", "gpus": 1,
		"fits": true, "free": 1, "total": 1, "holders": []any{}})
	if a["admit"] != true || a["line"] != true {
		t.Fatalf("A should start: %v", a)
	}
	// B (another person) asks while A is starting: the line is full.
	b := sbxPost(t, h, map[string]any{"site": "home", "email": otherEmail, "name": "box-b", "gpus": 1, "join": true,
		"fits": false, "reason": "luyaomini2: in use", "free": 0, "total": 1, "holders": []any{}})
	if b["admit"] != false || b["waiting"] != true || b["held"] != "full" {
		t.Fatalf("B should wait (full): %v", b)
	}
	if w, _ := b["words"].(string); !strings.Contains(w, "#1 in line for GPU sandboxes · home") {
		t.Fatalf("B words: %q", w)
	}
	// A shows up among the holders: its ticket ends "started"; B still waits.
	holderA := map[string]any{"email": ownerEmail, "name": "box-a", "gpus": 1, "phase": "Running"}
	_ = sbxPost(t, h, map[string]any{"site": "home", "report": true, "free": 0, "total": 1, "holders": []any{holderA}})
	var ta models.SandboxLineTicket
	common.DB.Where("lkey = ?", sandboxLineKey("home", owner, "box-a")).Order("id DESC").First(&ta)
	if !ta.Ended || ta.EndReason != "started" {
		t.Fatalf("A's ticket should end started: %+v", ta)
	}
	// The views: B sees itself waiting in /me/services/mine; the queue shows A running.
	code, mine := sbxAPI(t, h, "GET", "/api/v1/me/services/mine", "", otherTok)
	items, _ := mine["items"].([]any)
	if code != 200 || len(items) != 1 || items[0].(map[string]any)["status"] != "queued" {
		t.Fatalf("B's mine = %d %v", code, mine)
	}
	w := fleetServe(t, h, "GET", "/api/v1/me/services", "", otherTok)
	if !strings.Contains(w.Body.String(), `"id":"sandbox-gpu.home"`) {
		t.Fatalf("services list lacks the sandbox line: %s", w.Body.String())
	}
	// A is deleted (gone from the holders); B asks again with a free card → admitted.
	b2 := sbxPost(t, h, map[string]any{"site": "home", "email": otherEmail, "name": "box-b", "gpus": 1, "join": true,
		"fits": true, "free": 1, "total": 1, "holders": []any{}})
	if b2["admit"] != true {
		t.Fatalf("B should start once A is gone: %v", b2)
	}
	// The owner's next create waits (full); the per-person line limit refuses a second waiting one.
	c1 := sbxPost(t, h, map[string]any{"site": "home", "email": ownerEmail, "name": "box-c", "gpus": 1, "join": true,
		"fits": false, "free": 0, "total": 1, "holders": []any{map[string]any{"email": otherEmail, "name": "box-b", "gpus": 1}}})
	if c1["waiting"] != true {
		t.Fatalf("C should wait: %v", c1)
	}
	c2 := sbxPost(t, h, map[string]any{"site": "home", "email": ownerEmail, "name": "box-d", "gpus": 1, "join": true,
		"fits": false, "free": 0, "total": 1, "holders": []any{map[string]any{"email": otherEmail, "name": "box-b", "gpus": 1}}})
	if c2["refused"] != true {
		t.Fatalf("D should be refused (one waiting per person): %v", c2)
	}
	// Another person cannot cancel C; its owner can, and the next ask is told once.
	ckey, _ := c1["key"].(string)
	code, _ = sbxAPI(t, h, "POST", "/api/v1/me/services/cancel", `{"key":"`+ckey+`"}`, otherTok)
	if code != http.StatusForbidden {
		t.Fatalf("other's cancel = %d", code)
	}
	code, res := sbxAPI(t, h, "POST", "/api/v1/me/services/cancel", `{"key":"`+ckey+`"}`, ownerTok)
	if code != 200 || res["status"] != "canceled" {
		t.Fatalf("owner's cancel = %d %v", code, res)
	}
	told := sbxPost(t, h, map[string]any{"site": "home", "email": ownerEmail, "name": "box-c", "gpus": 1, "join": true,
		"fits": false, "free": 0, "total": 1, "holders": []any{}})
	if told["cancelled"] != true {
		t.Fatalf("the next ask should be told it was cancelled: %v", told)
	}
	again := sbxPost(t, h, map[string]any{"site": "home", "email": ownerEmail, "name": "box-c", "gpus": 1, "join": true,
		"fits": true, "free": 1, "total": 1, "holders": []any{}})
	if again["admit"] != true {
		t.Fatalf("after the notice a new create goes on as usual: %v", again)
	}
	// An admitted create whose box never showed up stops counting after sandboxLineStartBy.
	common.DB.Model(&models.SandboxLineTicket{}).Where("lkey = ? AND ended = ?", sandboxLineKey("home", other, "box-b"), false).
		Update("admitted_at", time.Now().Add(-sandboxLineStartBy-time.Second))
	if s, _ := serviceByIDFresh("sandbox-gpu.home"); true {
		for _, it := range sandboxLineAsMeasure(s) {
			if it.Key == sandboxLineKey("home", other, "box-b") {
				t.Fatalf("a stale admitted ticket still counts: %+v", it)
			}
		}
	}
	// A create that doesn't wait (SSH): told where it would stand, but no ticket.
	hold := []any{map[string]any{"email": otherEmail, "name": "box-b", "gpus": 1}, map[string]any{"email": ownerEmail, "name": "box-c", "gpus": 1}}
	probe := sbxPost(t, h, map[string]any{"site": "home", "email": otherEmail, "name": "ssh-box", "gpus": 1,
		"fits": false, "free": 0, "total": 1, "holders": hold})
	var n int64
	common.DB.Model(&models.SandboxLineTicket{}).Where("lkey = ?", sandboxLineKey("home", other, "ssh-box")).Count(&n)
	if probe["admit"] != false || probe["joined"] != false || n != 0 {
		t.Fatalf("a create that doesn't wait must leave no ticket: %v (tickets %d)", probe, n)
	}
	// Someone lum.id doesn't know, a site with no line, and the switch: admitted.
	if x := sbxPost(t, h, map[string]any{"site": "home", "email": "nobody@example.invalid", "name": "x", "gpus": 1}); x["admit"] != true {
		t.Fatalf("unknown person: %v", x)
	}
	if x := sbxPost(t, h, map[string]any{"site": "nus", "email": ownerEmail, "name": "x", "gpus": 1}); x["admit"] != true || x["line"] != false {
		t.Fatalf("site with no line: %v", x)
	}
	t.Setenv("SERVICE_LINE", "off")
	if x := sbxPost(t, h, map[string]any{"site": "home", "email": ownerEmail, "name": "y", "gpus": 1}); x["admit"] != true || x["line"] != false {
		t.Fatalf("switch off: %v", x)
	}
}

func sbxAPI(t *testing.T, h http.Handler, method, path, body, tok string) (int, map[string]any) {
	t.Helper()
	w := fleetServe(t, h, method, path, body, tok)
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	if data == nil {
		data = env
	}
	return w.Code, data
}

// currentSubOf: the user id behind a test PAT.
func currentSubOf(t *testing.T, tok string) (string, bool) {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest("GET", "/", nil)
	c.Request.Header.Set("Authorization", "Bearer "+tok)
	sub, ok := currentUserID(c)
	if !ok {
		t.Fatal("test PAT does not authenticate")
	}
	return sub, ok
}
