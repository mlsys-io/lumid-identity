package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// serviceLineSetup: the LQT fake, two users, and the Backtest service seeded
// with a test supply (capacity 2, 1 running per user, 3 a day).
func serviceLineSetup(t *testing.T) (*fakeGateway, string, string, string, string) {
	t.Helper()
	g, a, b := lqtTestSetup(t)
	if err := EnsureServiceCatalog(common.DB); err != nil {
		t.Fatal(err)
	}
	set := func(upd map[string]any) {
		common.DB.Model(&models.ServiceCatalog{}).Where("id = ?", "quant-research.backtest").Updates(upd)
		serviceCatalogCache.drop()
	}
	set(map[string]any{"capacity": 2, "per_user_running": 1, "per_user_daily": 3, "per_user_line": 10,
		"paused": false, "paused_reason": "", "owner_sub": "", "edited": false})
	t.Cleanup(func() {
		set(map[string]any{"owner_sub": "", "paused": false, "paused_reason": "", "edited": false})
		_ = EnsureServiceCatalog(common.DB)
	})
	return g, a, b, subOf(t, a), subOf(t, b)
}

func lineOf(t *testing.T, d map[string]any) map[string]any {
	t.Helper()
	l, _ := d["line"].(map[string]any)
	if l == nil {
		t.Fatalf("no line in %v", d)
	}
	return l
}

func TestServiceLineQuotaThenFirstComeFirstServed(t *testing.T) {
	g, a, b, aSub, bSub := serviceLineSetup(t)

	// A asks for three backtests: the first runs, the others wait behind A's own.
	_, a1 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("a1", true), a)
	_, a2 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("a2", true), a)
	code, a3 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("a3", true), a)
	if a1["status"] != "running" || a2["status"] != "queued" || code != http.StatusAccepted || a3["status"] != "queued" {
		t.Fatalf("A's three = %v / %v / %d %v", a1["status"], a2["status"], code, a3["status"])
	}
	if l := lineOf(t, a2); l["position"] != float64(1) || l["held"] != "your_quota" {
		t.Fatalf("a2 line = %v", l)
	}
	if r, _ := a2["reason"].(string); !strings.Contains(r, "waiting for your earlier Backtest run") {
		t.Errorf("a2 reason = %q", r)
	}
	if len(g.posts) != 1 {
		t.Fatalf("submitted %d, want 1", len(g.posts))
	}

	// B arrives after A2 and A3, but A is at their running quota: B goes ahead.
	_, b1 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("b1", true), b)
	if b1["status"] != "running" || len(g.posts) != 2 {
		t.Fatalf("B = %v (submitted %d)", b1, len(g.posts))
	}

	// Nobody polls: the dispatcher advances A1 to done and starts A2.
	serviceLinePass()
	var r1, r2, r3 models.MeasureResult
	common.DB.First(&r1, "mkey = ?", a1["key"])
	common.DB.First(&r2, "mkey = ?", a2["key"])
	common.DB.First(&r3, "mkey = ?", a3["key"])
	if r1.Status != "succeeded" || r2.Status != "running" || r2.AdmittedAt == nil || r3.AdmittedAt != nil {
		t.Fatalf("after a pass: a1 %s, a2 %s (admitted %v), a3 admitted %v", r1.Status, r2.Status, r2.AdmittedAt, r3.AdmittedAt)
	}

	// An identical strategy is answered from the stored result and never joins the line.
	before := len(g.posts)
	if code, again := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("a1", true), b); code != 200 ||
		again["status"] != "succeeded" || again["line"] != nil || len(g.posts) != before {
		t.Fatalf("identical = %d %v (submits %d -> %d)", code, again, before, len(g.posts))
	}

	// The in-app view: A's waiting and running items.
	_, mine := measureCall(t, "GET", "/api/v1/me/services/mine?app=quant-research", "", a)
	if items, _ := mine["items"].([]any); len(items) != 2 {
		t.Fatalf("mine = %v", mine)
	}

	// B may not cancel A's item; as the service's owner, B may.
	if code, _ := measureCall(t, "POST", "/api/v1/me/services/cancel", `{"key":"`+a3["key"].(string)+`"}`, b); code != 403 {
		t.Fatalf("B cancelled A's item: %d", code)
	}
	common.DB.Model(&models.ServiceCatalog{}).Where("id = ?", "quant-research.backtest").Update("owner_sub", bSub)
	serviceCatalogCache.drop()
	if code, c := measureCall(t, "POST", "/api/v1/me/services/cancel", `{"key":"`+a3["key"].(string)+`"}`, b); code != 200 ||
		c["cancelled_by"] != "you cancelled it" {
		t.Fatalf("owner cancel = %d %v", code, c)
	}
	_, seen := measureCall(t, "GET", "/api/v1/me/measure/"+a3["key"].(string), "", a)
	if seen["status"] != "failed" || seen["cancelled_by"] != "the owner of quant-research cancelled it" {
		t.Fatalf("A sees = %v", seen)
	}

	// Pause: only a manager may; a new item waits and says why.
	if code, _ := measureCall(t, "PATCH", "/api/v1/me/services?id=quant-research.backtest", `{"paused":true}`, a); code != 403 {
		t.Fatalf("A paused it: %d", code)
	}
	if code, p := measureCall(t, "PATCH", "/api/v1/me/services?id=quant-research.backtest",
		`{"paused":true,"paused_reason":"upgrading the worker"}`, b); code != 200 || p["paused"] != true {
		t.Fatalf("pause = %d %v", code, p)
	}
	_, b2 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("b2", true), b)
	if l := lineOf(t, b2); l["held"] != "paused" || !strings.Contains(b2["reason"].(string), "upgrading the worker") {
		t.Fatalf("paused item = %v", b2)
	}
	if _, p := measureCall(t, "PATCH", "/api/v1/me/services?id=quant-research.backtest", `{"paused":false}`, b); p["paused"] != false {
		t.Fatalf("resume = %v", p)
	}

	// The daily quota refuses at the door, in words (A: a1, a2 and a4; the cancelled a3 does not count).
	_, a4 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("a4", true), a)
	if a4["status"] != "queued" {
		t.Fatalf("a4 = %v", a4)
	}
	code, a5 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("a5", true), a)
	if code != http.StatusTooManyRequests || !strings.Contains(a5["reason"].(string), "today's 3 Backtest runs") {
		t.Fatalf("a5 = %d %v", code, a5)
	}

	// A waiting item nobody reads for 30 minutes is dropped, in words.
	old := time.Now().Add(-31 * time.Minute)
	common.DB.Model(&models.MeasureResult{}).Where("mkey = ?", a4["key"]).
		Updates(map[string]any{"claimed_at": old, "last_read_at": old})
	serviceLinePass()
	var r4 models.MeasureResult
	common.DB.First(&r4, "mkey = ?", a4["key"])
	if r4.Status != "failed" || !strings.Contains(r4.Error, "nobody asked for it for 30 minutes") {
		t.Fatalf("a4 after 31 min = %s %q", r4.Status, r4.Error)
	}

	// The list says how busy it is and A's quota.
	_, list := measureCall(t, "GET", "/api/v1/me/services", "", a)
	apps, _ := list["apps"].([]any)
	var bt map[string]any
	for _, x := range apps {
		if m := x.(map[string]any); m["id"] == "quant-research.backtest" {
			bt = m
		}
	}
	you, _ := bt["you"].(map[string]any)
	if bt == nil || bt["capacity"] != float64(2) || bt["can_manage"] != false || you["daily_quota"] != float64(3) {
		t.Fatalf("list = %v", bt)
	}
	// Fleet, Data Warehouse, LLM (their own systems, no line), the Fleet
	// GPU lines (fleet_line.go) and the two GPU sandbox lines (sandbox_line.go),
	// which carry their supply; plus the amd site's fleet and sandbox lines.
	plat, _ := list["platform"].([]any)
	lined := 0
	for _, x := range plat {
		if _, has := x.(map[string]any)["capacity"]; has {
			lined++
		}
	}
	if len(plat) != 10 || lined != 7 {
		t.Errorf("platform services = %v", plat)
	}
	_ = aSub
}

// Switched off (SERVICE_LINE=off), a line service behaves as before: no line, submitted at once.
func TestLineSwitchedOffSubmitsAtOnce(t *testing.T) {
	g, a, _, _, _ := serviceLineSetup(t)
	t.Setenv("SERVICE_LINE", "off")
	_, x := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("x1", true), a)
	_, y := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("y1", true), a)
	if x["status"] != "running" || y["status"] != "running" || x["line"] != nil || len(g.posts) != 2 {
		t.Fatalf("line off = %v / %v (submits %d)", x, y, len(g.posts))
	}
}

// A person held by their own app's limit (compute.budget.parallel: 1) gives
// their turn to the next person; they are told why, and are admitted once
// their earlier run ends.
func TestSandboxLinePassesOverAPersonAtTheirOwnLimit(t *testing.T) {
	_, a, b := fleetTestSetup(t)
	f := &fakeSandboxFM{workers: idle5080, state: "PENDING"}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	t.Setenv("FLEET_BASE_URL", srv.URL)
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	t.Setenv("MEASURE_MLSYS_SANDBOX_IMAGES", "st="+testSandboxImage)
	aSub, bSub := subOf(t, a), subOf(t, b)
	measureCleanup(t, aSub, bSub)
	spec := "name: mlsys-research\ncompute:\n  budget: {gpu_minutes: 600, per: total, parallel: 1}\n"
	common.DB.Save(&models.MeAppSpec{UserSub: aSub, App: "mlsys-research", SpecYAML: spec, UpdatedAt: time.Now()})
	t.Cleanup(func() { common.DB.Where("user_sub = ?", aSub).Delete(&models.MeAppSpec{}) })

	_, a1 := measureCall(t, "POST", "/api/v1/me/measure", sandboxBody(""), a)
	_, a2 := measureCall(t, "POST", "/api/v1/me/measure", sandboxBody(""), a)
	if a1["status"] != "running" || a2["status"] != "queued" || !strings.Contains(a2["reason"].(string), "1 of 1 in use") {
		t.Fatalf("A = %v / %v", a1, a2)
	}
	// B comes after A2 and is not held by A's limit.
	_, b1 := measureCall(t, "POST", "/api/v1/me/measure", sandboxBody(""), b)
	if b1["status"] != "running" || f.posts != 2 {
		t.Fatalf("B behind A's held item = %v (submits %d)", b1, f.posts)
	}
	// A's own list says why A2 waits (the in-app place in line reads it).
	_, mine := measureCall(t, "GET", "/api/v1/me/services/mine", "", a)
	held := ""
	for _, it := range mine["items"].([]any) {
		if m := it.(map[string]any); m["key"] == a2["key"] {
			held, _ = m["words"].(string)
		}
	}
	if !strings.Contains(held, "1 of 1 in use") {
		t.Fatalf("A2's words in /me/services/mine = %q, want the held reason", held)
	}
	f.state = "DONE"
	measureCall(t, "GET", "/api/v1/me/measure/"+a1["key"].(string), "", a)
	f.state = "PENDING"
	serviceLinePass()
	var r2 models.MeasureResult
	common.DB.First(&r2, "mkey = ?", a2["key"])
	if r2.AdmittedAt == nil || r2.HeldReason != "" || f.posts != 3 {
		t.Fatalf("A2 after A1 = admitted %v held %q (submits %d)", r2.AdmittedAt, r2.HeldReason, f.posts)
	}
}

// The offering app's name reaches the built-in executor under the executor's
// own name (same line, same cache), and the service's setup fills what the
// caller left out — never what it passed.
func TestOfferedNameMeasuresWithTheServicesSetup(t *testing.T) {
	f, owner := sandboxTestSetup(t)
	if err := EnsureServiceCatalog(common.DB); err != nil {
		t.Fatal(err)
	}
	setSetup := func(v string) {
		common.DB.Model(&models.ServiceCatalog{}).Where("id = ?", "mlsys-research.sandbox").
			Updates(map[string]any{"default_setup": v})
		serviceCatalogCache.drop()
	}
	setSetup(`{"site":"home","queue_timeout_s":600}`)
	t.Cleanup(func() { _ = EnsureServiceCatalog(common.DB) })

	body := strings.Replace(sandboxBody(""), `"instrument":"mlsys-sandbox"`, `"instrument":"a3f48236-ffe9/mlsys-research.sandbox"`, 1)
	body = strings.Replace(body, `,"site":"home"`, ``, 1)
	code, got := measureCall(t, "POST", "/api/v1/me/measure", body, owner)
	if code != http.StatusAccepted || got["status"] != "running" || f.posts != 1 {
		t.Fatalf("submit = %d %v", code, got)
	}
	var row models.MeasureResult
	if err := common.DB.First(&row, "mkey = ?", got["key"]).Error; err != nil {
		t.Fatal(err)
	}
	if row.Instrument != "mlsys-sandbox" || !strings.Contains(row.Inputs, `"site":"home"`) ||
		!strings.Contains(row.Inputs, `"queue_timeout_s":600`) {
		t.Fatalf("stored = %s %s", row.Instrument, row.Inputs)
	}
	// A caller's own value wins over the setup.
	body2 := strings.Replace(sandboxBody(`,"queue_timeout_s":120`), `"instrument":"mlsys-sandbox"`, `"instrument":"mlsys-research.sandbox"`, 1)
	code, got = measureCall(t, "POST", "/api/v1/me/measure", body2, owner)
	if code != http.StatusAccepted {
		t.Fatalf("second = %d %v", code, got)
	}
	var row2 models.MeasureResult
	common.DB.First(&row2, "mkey = ?", got["key"])
	if !strings.Contains(row2.Inputs, `"queue_timeout_s":120`) || !strings.Contains(row2.Inputs, `"site":"home"`) {
		t.Fatalf("caller's value lost: %s", row2.Inputs)
	}
}

// One queue across services: running first, then waiting in line order; the
// other person's items say nothing about them.
func TestServicesQueueListsEveryWaitWithoutNamingOthers(t *testing.T) {
	g, a, b, _, _ := serviceLineSetup(t)
	_, a1 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("qa1", true), a)
	_, a2 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("qa2", true), a)
	_, b1 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("qb1", true), b)
	_, b2 := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("qb2", true), b)
	if a1["status"] != "running" || b1["status"] != "running" || a2["status"] != "queued" || b2["status"] != "queued" || len(g.posts) != 2 {
		t.Fatalf("setup = %v %v %v %v", a1["status"], b1["status"], a2["status"], b2["status"])
	}
	code, q := measureCall(t, "GET", "/api/v1/me/services/queue", "", b)
	items, _ := q["items"].([]any)
	if code != 200 || len(items) != 4 {
		t.Fatalf("queue = %d %v", code, q)
	}
	get := func(i int) map[string]any { return items[i].(map[string]any) }
	if get(0)["state"] != "running" || get(1)["state"] != "running" || get(2)["position"] != 1.0 || get(3)["position"] != 2.0 {
		t.Fatalf("order = %v", items)
	}
	for _, it := range items {
		m := it.(map[string]any)
		if m["mine"] == true {
			if m["key"] == nil || m["app"] != "quant-research" {
				t.Errorf("own item lacks its labels: %v", m)
			}
			continue
		}
		for _, k := range []string{"key", "app", "workflow", "run_id"} {
			if _, has := m[k]; has {
				t.Errorf("another person's item carries %s: %v", k, m)
			}
		}
		if w, _ := m["words"].(string); strings.Contains(w, "your") {
			t.Errorf("another person's words say 'your': %q", w)
		}
	}
	// A's waiting one, seen by A, says it waits for A's earlier one.
	_, qa := measureCall(t, "GET", "/api/v1/me/services/queue", "", a)
	found := false
	for _, it := range qa["items"].([]any) {
		m := it.(map[string]any)
		if m["mine"] == true && m["state"] == "waiting" {
			found = strings.Contains(m["words"].(string), "your earlier Backtest")
		}
	}
	if !found {
		t.Fatalf("A's view = %v", qa)
	}
}

// A pause made on another replica (this one's catalog cache still says
// running) is seen at once: admission and the item's words read the row fresh.
func TestPauseOnAnotherReplicaIsSeenAtOnce(t *testing.T) {
	g, a, _, _, _ := serviceLineSetup(t)
	_ = serviceCatalog() // warm this replica's cache: not paused
	// The other replica pauses it: the database changes, this cache does not.
	common.DB.Model(&models.ServiceCatalog{}).Where("id = ?", "quant-research.backtest").
		Updates(map[string]any{"paused": true, "paused_reason": "maintenance"})
	code, got := measureCall(t, "POST", "/api/v1/me/measure", lqtBody("p1", true), a)
	if code != http.StatusAccepted || got["status"] != "queued" || len(g.posts) != 0 {
		t.Fatalf("submit while paused elsewhere = %d %v (posts %d)", code, got, len(g.posts))
	}
	if r, _ := got["reason"].(string); !strings.Contains(r, "maintenance") {
		t.Fatalf("reason = %q", r)
	}
}

// A step of one app calling another app's service labels the item with the
// service's app; the run it carries names the app and workflow it belongs to,
// and that is what the line shows and what ?app= finds (live 12-10: My Serving
// Lab's GPU step went through MLSys Research's helper, app=mlsys-research).
func TestItemsGoByTheRunThatAsked(t *testing.T) {
	_, a, _, _, _ := serviceLineSetup(t)
	body := strings.Replace(lqtBody("run1", true), `"app":"quant-research"`,
		`"app":"quant-research","run_id":"scheduled:my-serving-lab:gpu_check:20261210T072358Z"`, 1)
	if code, got := measureCall(t, "POST", "/api/v1/me/measure", body, a); code >= 300 {
		t.Fatalf("submit = %d %v", code, got)
	}
	for _, q := range []string{"", "?app=my-serving-lab", "?app=quant-research"} {
		_, mine := measureCall(t, "GET", "/api/v1/me/services/mine"+q, "", a)
		items, _ := mine["items"].([]any)
		if len(items) != 1 {
			t.Fatalf("mine%s = %v", q, mine)
		}
		m := items[0].(map[string]any)
		if m["app"] != "my-serving-lab" || m["workflow"] != "gpu_check" {
			t.Fatalf("mine%s labels = %v / %v", q, m["app"], m["workflow"])
		}
	}
	for _, q := range []string{"?app=my-serving", "?app=my_serving-lab"} {
		_, mine := measureCall(t, "GET", "/api/v1/me/services/mine"+q, "", a)
		if items, _ := mine["items"].([]any); len(items) != 0 {
			t.Fatalf("mine%s should find nothing: %v", q, mine)
		}
	}
	if a, wf, ok := runOf("scheduled:x:y:z:extra"); !ok || a != "x" || wf != "y" {
		t.Fatalf("runOf = %q %q %v", a, wf, ok)
	}
	for _, bad := range []string{"", "02-backtest", "manual:x:y:z", "scheduled::y:z", "scheduled:x:y"} {
		if _, _, ok := runOf(bad); ok {
			t.Fatalf("runOf(%q) accepted", bad)
		}
	}
}
