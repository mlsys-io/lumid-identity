package handler

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func TestAppStorageErr(t *testing.T) {
	good := func() appStoragePush {
		return appStoragePush{Sub: "u-1", Rows: []appStorageRow{
			{App: "quant-research", Kind: "runs", Bytes: 10, Files: 1},
			{App: "", Kind: "memory", Bytes: 5, Files: 1},
		}}
	}
	p := good()
	if msg := appStorageErr(&p); msg != "" {
		t.Fatalf("good push refused: %s", msg)
	}
	cases := map[string]func(*appStoragePush){
		"no sub":       func(p *appStoragePush) { p.Sub = "" },
		"bad kind":     func(p *appStoragePush) { p.Rows[0].Kind = "outputs" },
		"memory app":   func(p *appStoragePush) { p.Rows[1].App = "x" },
		"no app":       func(p *appStoragePush) { p.Rows[0].App = "" },
		"path in app":  func(p *appStoragePush) { p.Rows[0].App = "../x" },
		"negative":     func(p *appStoragePush) { p.Rows[0].Bytes = -1 },
		"duplicate":    func(p *appStoragePush) { p.Rows = append(p.Rows, p.Rows[0]) },
		"too many row": func(p *appStoragePush) { p.Rows = make([]appStorageRow, storageMaxRow+1) },
	}
	for name, mut := range cases {
		p := good()
		mut(&p)
		if appStorageErr(&p) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBuildStorageView(t *testing.T) {
	asOf := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	rows := []models.AppStorage{
		{App: "lab", Kind: "runs", Bytes: 300, Files: 3},
		{App: "lab", Kind: "trash", Bytes: 100, Files: 1},
		{App: "kol", Kind: "runs", Bytes: 500, Files: 5},
		{App: "", Kind: "memory", Bytes: 50, Files: 2},
		{App: "", Kind: "other", Bytes: 50, Files: 2},
	}
	v := buildStorageView(rows, &models.AppStorageTenant{Sub: "u", AsOf: asOf, Partial: true}, nil, 1250, "")
	if !v.Measured || !v.Partial || v.AsOf != "2026-12-10T08:00:00Z" {
		t.Fatalf("head %+v", v)
	}
	if len(v.Apps) != 2 || v.Apps[0].App != "kol" || v.Apps[1].Bytes != 400 || v.Apps[1].Kinds["trash"].Bytes != 100 {
		t.Fatalf("apps %+v", v.Apps)
	}
	if v.Total.Bytes != 1000 || v.Memory.Bytes != 50 || v.Other.Files != 2 {
		t.Fatalf("totals %+v %+v %+v", v.Total, v.Memory, v.Other)
	}
	if v.Quota.Level != "near" || v.Quota.Fraction != 0.8 {
		t.Fatalf("quota %+v", v.Quota)
	}
	if q := buildStorageView(rows, nil, nil, 999, "").Quota; q.Level != "over" {
		t.Fatalf("over %+v", q)
	}
	if q := buildStorageView(rows, nil, nil, 10000, "").Quota; q.Level != "ok" {
		t.Fatalf("ok %+v", q)
	}
	one := buildStorageView(rows, nil, nil, 10000, "lab")
	if len(one.Apps) != 1 || one.Apps[0].App != "lab" || one.Total.Bytes != 1000 || one.Measured {
		t.Fatalf("one app %+v", one)
	}
	empty := buildStorageView(nil, &models.AppStorageTenant{}, nil, 10000, "")
	if empty.Measured || empty.Apps == nil || empty.Quota.Level != "ok" {
		t.Fatalf("empty %+v", empty)
	}
}

func TestBuildStorageViewRetention(t *testing.T) {
	ninety := 90
	rows := []models.AppStorage{{App: "lab", Kind: "runs", Bytes: 300, Files: 3}}
	rets := []models.AppStorageRetention{
		{App: "lab", KeepRunsDays: &ninety, RunsSource: "default", RunsN: 2, RunsBytes: 200, KeptRuns: 1},
		{App: "gone", TrashN: 1, TrashBytes: 60},
	}
	v := buildStorageView(rows, nil, rets, 10000, "")
	if v.Cleanup != (storageCleanup{RunsN: 2, RunsBytes: 200, TrashN: 1, TrashBytes: 60, Removal: "off"}) {
		t.Fatalf("cleanup %+v", v.Cleanup)
	}
	if len(v.Apps) != 2 || v.Apps[0].App != "lab" || v.Apps[0].Retention == nil || *v.Apps[0].Retention.KeepRunsDays != 90 {
		t.Fatalf("apps %+v", v.Apps)
	}
	if v.Apps[1].App != "gone" || v.Apps[1].Retention.TrashN != 1 {
		t.Fatalf("an app with only a dry run is listed: %+v", v.Apps[1])
	}
	if v.Total.Bytes != 300 {
		t.Fatalf("a dry run never changes the sizes: %+v", v.Total)
	}
	if one := buildStorageView(rows, nil, rets, 10000, "lab"); len(one.Apps) != 1 || one.Cleanup.TrashN != 1 {
		t.Fatalf("filtered %+v", one)
	}
	p := appStoragePush{Sub: "u", Retention: []appRetentionRow{{App: "lab"}, {App: "lab"}}}
	if appStorageErr(&p) == "" {
		t.Fatal("duplicate retention app accepted")
	}
	zero := 0
	p = appStoragePush{Sub: "u", Retention: []appRetentionRow{{App: "lab", KeepRunsDays: &zero}}}
	if appStorageErr(&p) == "" {
		t.Fatal("zero days accepted")
	}
	p = appStoragePush{Sub: "u", Retention: []appRetentionRow{{App: "lab", RunsSource: "someone"}}}
	if appStorageErr(&p) == "" {
		t.Fatal("unknown source accepted")
	}
}

func TestAppStoragePushAndView(t *testing.T) {
	fleetTestSetup(t)
	owner := claudePoolTestUser(t, common.DB, "store")
	ownerTok := fleetTestPAT(t, owner)
	t.Cleanup(func() { common.DB.Where("user_id = ?", owner).Delete(&models.Token{}) })
	t.Setenv("LUMID_IDENTITY_BRIDGE_SECRET", "st-bridge")
	t.Setenv("LUMID_QUOTA_STORAGE_MB", "1")
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/internal/app-storage", RequireBridge(), InternalAppStorage)
	r.GET("/api/v1/me/storage", MeStorage)

	t.Cleanup(func() {
		common.DB.Where("sub = ?", owner).Delete(&models.AppStorage{})
		common.DB.Where("sub = ?", owner).Delete(&models.AppStorageTenant{})
		common.DB.Where("sub = ?", owner).Delete(&models.AppStorageRetention{})
	})
	push := func(secret string, body map[string]any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "/api/v1/internal/app-storage", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Bridge-Secret", secret)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var env map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &env)
		d, _ := env["data"].(map[string]any)
		return w.Code, d
	}
	view := func(q string) map[string]any {
		req := httptest.NewRequest("GET", "/api/v1/me/storage"+q, nil)
		req.Header.Set("Authorization", "Bearer "+ownerTok)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("view %d %s", w.Code, w.Body.String())
		}
		var env map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &env)
		return env["data"].(map[string]any)
	}

	if d := view(""); d["measured"] != false {
		t.Fatalf("before any push: %v", d)
	}
	body := map[string]any{"sub": owner, "as_of": "2026-12-10T08:00:00Z", "partial": false, "rows": []map[string]any{
		{"app": "lab", "kind": "runs", "bytes": 900000, "files": 9},
		{"app": "lab", "kind": "state", "bytes": 1000, "files": 1},
		{"app": "", "kind": "memory", "bytes": 100, "files": 1},
	}}
	if code, _ := push("wrong", body); code == 200 {
		t.Fatal("wrong secret accepted")
	}
	if code, d := push("st-bridge", body); code != 200 || d["kept"] != true {
		t.Fatalf("push %d %v", code, d)
	}
	d := view("")
	apps := d["apps"].([]any)
	q := d["quota"].(map[string]any)
	if d["measured"] != true || len(apps) != 1 || q["level"] != "near" || d["as_of"] != "2026-12-10T08:00:00Z" {
		t.Fatalf("view %v", d)
	}
	// A late, older measurement is ignored.
	old := map[string]any{"sub": owner, "as_of": "2026-12-10T07:00:00Z", "rows": []map[string]any{}}
	if code, d := push("st-bridge", old); code != 200 || d["kept"] != false {
		t.Fatalf("older push %d %v", code, d)
	}
	// A newer push replaces the rows: lab gone, kol over the 1 MB quota.
	newer := map[string]any{"sub": owner, "as_of": "2026-12-10T09:00:00Z", "partial": true, "rows": []map[string]any{
		{"app": "kol", "kind": "data", "bytes": 2 << 20, "files": 2},
	}, "retention": []map[string]any{
		{"app": "kol", "keep_runs_days": 90, "keep_trash_days": nil, "runs_source": "default", "trash_source": "app",
			"runs": map[string]any{"n": 3, "bytes": 1000, "files": 9}, "trash": map[string]any{"n": 0, "bytes": 0, "files": 0}, "kept_runs": 1},
	}}
	if code, _ := push("st-bridge", newer); code != 200 {
		t.Fatal("newer push")
	}
	d = view("?app=lab")
	if len(d["apps"].([]any)) != 0 || d["partial"] != true || d["quota"].(map[string]any)["level"] != "over" {
		t.Fatalf("after replace %v", d)
	}
	d = view("")
	cl := d["cleanup"].(map[string]any)
	if cl["runs_n"] != float64(3) || cl["removal"] != "off" {
		t.Fatalf("cleanup %v", cl)
	}
	ret := d["apps"].([]any)[0].(map[string]any)["retention"].(map[string]any)
	if ret["keep_runs_days"] != float64(90) || ret["keep_trash_days"] != nil || ret["trash_source"] != "app" {
		t.Fatalf("retention %v", ret)
	}
	if got := storedTenantBytes([]string{owner})[owner]; got != 2<<20 {
		t.Fatalf("admin total %d", got)
	}
}
