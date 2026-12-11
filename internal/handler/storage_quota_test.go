package handler

import (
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

// ── §5 the verdict, pure ────────────────────────────────────────────────

func TestStorageVerdict(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	gb := bytesPerGB
	quota := 20 * gb
	cases := []struct {
		name     string
		used     int64
		measured bool
		age      time.Duration
		refuse   bool
	}{
		{"under", 19 * gb, true, time.Hour, false},
		{"at", 20 * gb, true, time.Hour, true},
		{"over", 21*gb + gb/3, true, 2 * time.Hour, true},
		{"stale", 30 * gb, true, 12 * time.Hour, false},
		{"just fresh", 30 * gb, true, 12*time.Hour - time.Minute, true},
		{"unmeasured", 30 * gb, false, 0, false},
		// A partial walk is a floor: the same rule — a floor at or over the
		// quota refuses, a floor under it fails open.
		{"partial floor below", 15 * gb, true, time.Hour, false},
		{"partial floor above", 25 * gb, true, time.Hour, true},
		{"clock ahead", 21 * gb, true, -time.Minute, true},
	}
	for _, c := range cases {
		refuse, words := storageVerdict(c.used, quota, c.measured, now.Add(-c.age), now)
		if refuse != c.refuse || (refuse && words == "") || (!refuse && words != "") {
			t.Errorf("%s: refuse=%v words=%q", c.name, refuse, words)
		}
	}
	_, words := storageVerdict(21*gb+gb/3, quota, true, now.Add(-2*time.Hour-5*time.Minute), now)
	if words != "Not started: your apps use 21.3 of 20 GB (measured 2 h ago). Empty trash or remove old runs in an app's Manage." {
		t.Errorf("words = %q", words)
	}
	if _, w := storageVerdict(quota, quota, true, now.Add(-17*time.Minute), now); !strings.Contains(w, "20 of 20 GB (measured 17 min ago)") {
		t.Errorf("minutes words = %q", w)
	}
	// A quota under 1 GB (a capped test account) is said in MB.
	if _, w := storageVerdict(7542120, 7516192, true, now.Add(-time.Hour), now); !strings.Contains(w, "use 7.2 of 7.2 MB (measured 1 h ago)") {
		t.Errorf("MB words = %q", w)
	}
	if _, w := storageVerdict(quota, quota, true, now.Add(-10*time.Second), now); !strings.Contains(w, "(measured just now)") {
		t.Errorf("just-now words = %q", w)
	}
	if refuse, _ := storageVerdict(5, 0, true, now, now); refuse {
		t.Error("a zero quota refused")
	}
}

// ── DB-backed (TEST_MYSQL_DSN) ──────────────────────────────────────────

type storageTestEnv struct {
	user, admin       string
	userTok, adminTok string
	router            *gin.Engine
}

func storageQuotaSetup(t *testing.T) storageTestEnv {
	t.Helper()
	fleetTestSetup(t)
	user := claudePoolTestUser(t, common.DB, "sq")
	admin := claudePoolTestUser(t, common.DB, "sqa")
	common.DB.Exec(`UPDATE users SET role = 'admin' WHERE id = ?`, admin)
	env := storageTestEnv{user: user, admin: admin, userTok: fleetTestPAT(t, user), adminTok: fleetTestPAT(t, admin)}
	t.Cleanup(func() {
		subs := []string{user, admin}
		common.DB.Where("user_id IN ?", subs).Delete(&models.Token{})
		common.DB.Where("sub IN ?", subs).Delete(&models.StorageQuota{})
		common.DB.Where("sub IN ?", subs).Delete(&models.AppStorage{})
		common.DB.Where("sub IN ?", subs).Delete(&models.AppStorageTenant{})
		common.DB.Where("user_sub IN ?", subs).Delete(&models.MeAppIntent{})
	})
	t.Setenv("LUMID_QUOTA_STORAGE_MB", "")
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/v1/me/storage", MeStorage)
	r.POST("/api/v1/me/apps/:app/loops/:loop/enqueue", MeLoopEnqueue)
	adm := r.Group("/api/v1/admin", RequireAdmin())
	adm.GET("/storage-quota", AdminStorageQuotaGet)
	adm.PATCH("/storage-quota", AdminStorageQuotaPatch)
	env.router = r
	return env
}

func (e storageTestEnv) call(t *testing.T, method, path, body, tok string) (int, map[string]any, map[string]any) {
	t.Helper()
	w := fleetServe(t, e.router, method, path, body, tok)
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	return w.Code, data, env
}

// putStorage stores a measurement for sub: total bytes, measured age ago.
func putStorage(t *testing.T, sub string, bytes int64, age time.Duration, partial bool) {
	t.Helper()
	common.DB.Where("sub = ?", sub).Delete(&models.AppStorage{})
	asOf := time.Now().Add(-age).UTC().Truncate(time.Second)
	if err := common.DB.Create(&models.AppStorage{Sub: sub, App: "lab", Kind: "runs", Bytes: bytes, Files: 1, AsOf: asOf}).Error; err != nil {
		t.Fatal(err)
	}
	if err := common.DB.Save(&models.AppStorageTenant{Sub: sub, AsOf: asOf, Partial: partial}).Error; err != nil {
		t.Fatal(err)
	}
}

// §4: default vs set, clear, and the admin gate.
func TestStorageQuotaPerPerson(t *testing.T) {
	e := storageQuotaSetup(t)
	email := e.user + "@example.com"
	if q, src := storageQuotaFor(e.user); q != 20*bytesPerGB || src != "default" {
		t.Fatalf("default = %d %s", q, src)
	}
	putStorage(t, e.user, 3*bytesPerGB, time.Hour, false)

	code, got, _ := e.call(t, "GET", "/api/v1/admin/storage-quota?email="+strings.ToUpper(email), "", e.adminTok)
	if code != 200 || got["sub"] != e.user || got["email"] != email || got["quota_source"] != "default" ||
		got["quota_bytes"] != float64(20*bytesPerGB) || got["used_bytes"] != float64(3*bytesPerGB) || got["as_of"] == nil {
		t.Fatalf("get = %d %v", code, got)
	}

	code, got, _ = e.call(t, "PATCH", "/api/v1/admin/storage-quota", `{"email":"`+email+`","gb":2.5}`, e.adminTok)
	if code != 200 || got["quota_source"] != "set" || got["quota_bytes"] != float64(5*bytesPerGB/2) {
		t.Fatalf("set = %d %v", code, got)
	}
	var row models.StorageQuota
	common.DB.First(&row, "sub = ?", e.user)
	if row.UpdatedBy != e.admin || row.UpdatedAt.IsZero() {
		t.Fatalf("row = %+v", row)
	}
	if q, src := storageQuotaFor(e.user); q != 5*bytesPerGB/2 || src != "set" {
		t.Fatalf("after set = %d %s", q, src)
	}
	// /me/storage reads it, and says where it comes from.
	code, me, _ := e.call(t, "GET", "/api/v1/me/storage", "", e.userTok)
	quota, _ := me["quota"].(map[string]any)
	if code != 200 || me["quota_source"] != "set" || quota["limit_bytes"] != float64(5*bytesPerGB/2) ||
		quota["level"] != "over" || me["cap_mb"] != float64(2560) {
		t.Fatalf("me/storage = %d %v", code, me)
	}

	for name, body := range map[string]string{
		"too small":  `{"email":"` + email + `","gb":0.0005}`,
		"too big":    `{"email":"` + email + `","gb":10001}`,
		"negative":   `{"email":"` + email + `","gb":-3}`,
		"not number": `{"email":"` + email + `","gb":"lots"}`,
		"no email":   `{"gb":5}`,
	} {
		if code, _, _ := e.call(t, "PATCH", "/api/v1/admin/storage-quota", body, e.adminTok); code != 400 {
			t.Errorf("%s = %d, want 400", name, code)
		}
	}
	// A test account can be capped under 1 GB (0.001 GB ≈ 1 MiB is the floor).
	if code, got, _ := e.call(t, "PATCH", "/api/v1/admin/storage-quota", `{"email":"`+email+`","gb":0.007}`, e.adminTok); code != 200 ||
		got["quota_bytes"] != float64(7516192) {
		t.Errorf("small quota = %d %v", code, got)
	}
	if code, _, _ := e.call(t, "PATCH", "/api/v1/admin/storage-quota", `{"email":"nobody-here@example.com","gb":5}`, e.adminTok); code != 404 {
		t.Errorf("unknown person = %d", code)
	}

	// A person may not read or set quotas, their own included.
	if code, _, _ := e.call(t, "GET", "/api/v1/admin/storage-quota?email="+email, "", e.userTok); code != 403 {
		t.Errorf("user GET = %d, want 403", code)
	}
	if code, _, _ := e.call(t, "PATCH", "/api/v1/admin/storage-quota", `{"email":"`+email+`","gb":500}`, e.userTok); code != 403 {
		t.Errorf("user PATCH = %d, want 403", code)
	}

	// null clears to the default; so does 0.
	code, got, _ = e.call(t, "PATCH", "/api/v1/admin/storage-quota", `{"email":"`+email+`","gb":null}`, e.adminTok)
	if code != 200 || got["quota_source"] != "default" || got["quota_bytes"] != float64(20*bytesPerGB) {
		t.Fatalf("clear = %d %v", code, got)
	}
	e.call(t, "PATCH", "/api/v1/admin/storage-quota", `{"sub":"`+e.user+`","gb":7}`, e.adminTok)
	if _, src := storageQuotaFor(e.user); src != "set" {
		t.Fatal("set by sub failed")
	}
	if code, got, _ = e.call(t, "PATCH", "/api/v1/admin/storage-quota", `{"email":"`+email+`","gb":0}`, e.adminTok); code != 200 || got["quota_source"] != "default" {
		t.Fatalf("clear with 0 = %d %v", code, got)
	}
	code, me, _ = e.call(t, "GET", "/api/v1/me/storage", "", e.userTok)
	if code != 200 || me["quota_source"] != "default" {
		t.Fatalf("me/storage after clear = %v", me)
	}
}

// §5: the refusal from stored rows, cycle_start's denial and the run 409s.
func TestStorageRefusesNewRuns(t *testing.T) {
	e := storageQuotaSetup(t)
	if refuse, _ := storageRefusal(e.user); refuse {
		t.Fatal("an unmeasured person refused")
	}
	common.DB.Create(&models.StorageQuota{Sub: e.user, Bytes: 2 * bytesPerGB, UpdatedAt: time.Now()})

	for _, c := range []struct {
		name    string
		bytes   int64
		age     time.Duration
		partial bool
		refuse  bool
	}{
		{"under", bytesPerGB, time.Hour, false, false},
		{"at", 2 * bytesPerGB, time.Hour, false, true},
		{"over", 3 * bytesPerGB, 2 * time.Hour, false, true},
		{"stale", 3 * bytesPerGB, 13 * time.Hour, false, false},
		{"partial floor below", bytesPerGB, time.Hour, true, false},
		{"partial floor above", 3 * bytesPerGB, time.Hour, true, true},
	} {
		putStorage(t, e.user, c.bytes, c.age, c.partial)
		if refuse, words := storageRefusal(e.user); refuse != c.refuse {
			t.Errorf("%s: refuse=%v (%q)", c.name, refuse, words)
		}
	}

	putStorage(t, e.user, 3*bytesPerGB, 2*time.Hour, false)
	// cycle_start: denied with the code and the words; nothing recorded.
	res, err := common.CheckAndCharge(common.DB, common.ChargeReq{UserSub: e.user, Kind: "cycle_start"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Allowed || res.DenyReason != "quota_exceeded_storage" || !strings.HasPrefix(res.DenyMessage, "Not started: your apps use 3 of 2 GB") {
		t.Fatalf("cycle_start = %+v", res)
	}
	var events int64
	common.DB.Model(&models.UsageEvent{}).Where("user_sub = ? AND kind = ?", e.user, "cycle_start").Count(&events)
	if events != 0 {
		t.Fatalf("a refused cycle_start recorded %d events", events)
	}
	// Other kinds are not refused for storage.
	if res, _ := common.CheckAndCharge(common.DB, common.ChargeReq{UserSub: e.user, Kind: "cycle_llm", DryRun: true}); !res.Allowed {
		t.Fatalf("cycle_llm refused: %+v", res)
	}

	// The REST enqueue: 409 in the run-now refusal's shape, no intent written.
	code, data, env := e.call(t, "POST", "/api/v1/me/apps/lab/loops/main/enqueue", `{"variants":[{"arm":"a"}]}`, e.userTok)
	if code != http.StatusConflict || data["status"] != "not_started" || data["storage"] != true ||
		!strings.HasPrefix(data["reason"].(string), "Not started: your apps use 3 of 2 GB (measured 2 h ago)") ||
		env["message"] != data["reason"] {
		t.Fatalf("enqueue = %d %v", code, env)
	}
	// The chat's run_loop_now path.
	if _, err := agentEnqueueOneshot(e.user, "lab", "main", nil); err == nil || !strings.HasPrefix(err.Error(), "Not started:") {
		t.Fatalf("agent enqueue err = %v", err)
	}
	var intents int64
	common.DB.Model(&models.MeAppIntent{}).Where("user_sub = ?", e.user).Count(&intents)
	if intents != 0 {
		t.Fatalf("%d intents written while refused", intents)
	}

	// Under the quota again (an empty trash re-measured): runs start.
	putStorage(t, e.user, bytesPerGB, time.Minute, false)
	if res, _ := common.CheckAndCharge(common.DB, common.ChargeReq{UserSub: e.user, Kind: "cycle_start", DryRun: true}); !res.Allowed {
		t.Fatalf("under quota cycle_start = %+v", res)
	}
	if code, _, env := e.call(t, "POST", "/api/v1/me/apps/lab/loops/main/enqueue", `{"variants":[{"arm":"a"}]}`, e.userTok); code != http.StatusAccepted {
		t.Fatalf("enqueue under quota = %d %v", code, env)
	}
}

// The 409 itself, as MeLoopRunNow writes it.
func TestStorageRunRefuseShape(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	storageRunRefuse(c, "Not started: x")
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	if w.Code != http.StatusConflict || env["ret_code"] != float64(1409) || env["message"] != "Not started: x" ||
		data["status"] != "not_started" || data["reason"] != "Not started: x" || data["storage"] != true {
		t.Fatalf("refusal = %d %v", w.Code, env)
	}
}
