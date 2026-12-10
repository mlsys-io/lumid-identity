package handler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func TestFleetWantsGPU(t *testing.T) {
	gpuGraph := "apiVersion: flowmesh/v1\nkind: Workflow\nspec:\n  stages:\n  - name: serve\n    spec:\n      image: x\n" +
		"      resources:\n        hardware:\n          gpu: {count: 1, type: RTX 5080}\n"
	cpuGraph := "apiVersion: flowmesh/v1\nkind: Workflow\nspec:\n  stages:\n  - name: prep\n    spec:\n      image: x\n" +
		"      resources:\n        hardware:\n          cpu: 2\n"
	cases := []struct {
		name, format, wf string
		hw               map[string]any
		want             bool
	}{
		{"flowmesh gpu stage", fleetFormatFlowMesh, gpuGraph, nil, true},
		{"flowmesh json gpu stage", fleetFormatFlowMesh, `{"spec":{"stages":[{"spec":{"resources":{"hardware":{"gpu":{"count":1}}}}}]}}`, nil, true},
		{"flowmesh cpu only", fleetFormatFlowMesh, cpuGraph, nil, false},
		{"flowmesh not yaml", fleetFormatFlowMesh, "{{{", nil, false},
		{"lumilake hardware gpu", fleetFormatLumilake, "ops: []", map[string]any{"gpu": map[string]any{"count": 1}}, true},
		{"lumilake no hardware", fleetFormatLumilake, "ops: []\nhardware: {gpu: 1}", nil, false},
	}
	for _, c := range cases {
		if got := fleetWantsGPU(c.format, c.wf, c.hw); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseFleetJobIDTakesLineIDs(t *testing.T) {
	id, ok := parseFleetJobID("office:fm:line-0123456789abcdef0123456789abcdef")
	if !ok || id.Native != "line-0123456789abcdef0123456789abcdef" {
		t.Fatalf("fm line id = %v %v", id, ok)
	}
	if _, ok := parseFleetJobID("office:ll:line-0123456789abcdef0123456789abcdef"); !ok {
		t.Fatal("ll line id refused")
	}
	if _, ok := parseFleetJobID("office:xx:line-0123456789abcdef0123456789abcdef"); ok {
		t.Fatal("unknown kind accepted")
	}
}

// gpuFake: a FlowMesh that numbers its workflows and reports what the test sets.
type gpuFake struct {
	mu     sync.Mutex
	n      int
	status map[string]string
	posts  int
}

func (f *gpuFake) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path
	switch {
	case r.Method == "POST" && p == "/fm/home/api/v1/workflows":
		f.n++
		f.posts++
		id := fmt.Sprintf("wfl-gpu%03d", f.n)
		f.status[id] = "PENDING"
		_, _ = fmt.Fprintf(w, `{"workflow_id":%q,"status":"PENDING"}`, id)
	case r.Method == "GET" && strings.HasPrefix(p, "/fm/home/api/v1/workflows/wfl-gpu"):
		id := strings.TrimPrefix(p, "/fm/home/api/v1/workflows/")
		_, _ = fmt.Fprintf(w, `{"workflow_id":%q,"status":%q}`, id, f.status[id])
	case r.Method == "POST" && strings.HasSuffix(p, "/cancel"):
		_, _ = w.Write([]byte(`{"ok":true}`))
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"no route in fake"}`))
	}
}

func (f *gpuFake) set(id, st string) { f.mu.Lock(); f.status[id] = st; f.mu.Unlock() }

const gpuGraphJSON = `apiVersion: flowmesh/v1\nkind: Workflow\nspec:\n  stages:\n  - name: serve\n    spec:\n      image: x\n      resources:\n        hardware:\n          gpu: {count: 1}\n`

func fleetLineSetup(t *testing.T, capacity, perUser, perLine int) (*gpuFake, string, string, models.ServiceCatalog) {
	t.Helper()
	_, owner, other := fleetTestSetup(t)
	fake := &gpuFake{status: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	t.Cleanup(srv.Close)
	t.Setenv("FLEET_BASE_URL", srv.URL)
	if err := EnsureServiceCatalog(common.DB); err != nil {
		t.Fatal(err)
	}
	set := func(upd map[string]any) {
		common.DB.Model(&models.ServiceCatalog{}).Where("id = ?", "fleet-gpu.home").Updates(upd)
		serviceCatalogCache.drop()
	}
	set(map[string]any{"capacity": capacity, "per_user_running": perUser, "per_user_line": perLine,
		"per_user_daily": 0, "paused": false, "paused_reason": "", "edited": false})
	t.Cleanup(func() {
		set(map[string]any{"edited": false, "paused": false, "paused_reason": ""})
		_ = EnsureServiceCatalog(common.DB)
	})
	s, ok := serviceByIDFresh("fleet-gpu.home")
	if !ok {
		t.Fatal("no fleet-gpu.home row")
	}
	return fake, owner, other, s
}

func runGPU(t *testing.T, tok, name string) map[string]any {
	t.Helper()
	code, job := fleetCallAPI(t, "POST", "/api/v1/me/fleet/jobs",
		`{"workflow":"`+gpuGraphJSON+`","name":"`+name+`","labels":{"study":"my-serving-lab","experiment":"mc"}}`, tok)
	if code != http.StatusAccepted {
		t.Fatalf("run %s = %d %v", name, code, job)
	}
	return job
}

// The Fleet GPU line: quota first, then first come, first served; a waiting
// job keeps one id from waiting to started; finished jobs free their slots
// without anyone reading them; cancel; a lost submit ends in words.
func TestFleetGPULine(t *testing.T) {
	fake, owner, other, s := fleetLineSetup(t, 1, 1, 10)

	a := runGPU(t, owner, "a")
	if a["id"] != "home:fm:wfl-gpu001" || a["waiting"] == true {
		t.Fatalf("A should start at once: %v", a)
	}
	b := runGPU(t, owner, "b")
	bID, _ := b["id"].(string)
	if !strings.HasPrefix(bID, "home:fm:line-") || b["waiting"] != true || b["status"] != "queued" {
		t.Fatalf("B should wait with a line id and status queued: %v", b)
	}
	if w, _ := b["words"].(string); w != "waiting for your earlier GPU job to finish (#1 in line for Fleet GPUs · home)" {
		t.Fatalf("B words = %q", w)
	}
	c := runGPU(t, other, "c")
	cID, _ := c["id"].(string)
	if l, _ := c["line"].(map[string]any); l["position"] != 2.0 || l["capacity"] != 1.0 || l["busy"] != 1.0 {
		t.Fatalf("C line = %v", c["line"])
	}
	if fake.posts != 1 {
		t.Fatalf("upstream got %d submits, want 1", fake.posts)
	}

	// A CPU job never joins the line.
	code, cpu := fleetCallAPI(t, "POST", "/api/v1/me/fleet/jobs",
		`{"workflow":"apiVersion: flowmesh/v1\nkind: Workflow\nspec:\n  stages: []\n"}`, owner)
	if code != http.StatusAccepted || cpu["waiting"] == true || !strings.HasPrefix(cpu["id"].(string), "home:fm:wfl-gpu") {
		t.Fatalf("CPU job = %d %v", code, cpu)
	}

	// Reading a waiting job: its status from the row; its result is "not yet".
	code, st := fleetCallAPI(t, "GET", "/api/v1/me/fleet/jobs/"+bID, "", owner)
	if code != 200 || st["waiting"] != true {
		t.Fatalf("B status = %d %v", code, st)
	}
	if code, _ := fleetCallAPI(t, "GET", "/api/v1/me/fleet/jobs/"+bID+"?view=result", "", owner); code != http.StatusConflict {
		t.Fatalf("B result = %d, want 409", code)
	}
	if code, _ := fleetCallAPI(t, "GET", "/api/v1/me/fleet/jobs/"+bID, "", other); code != 404 {
		t.Fatalf("another person reading B = %d, want 404", code)
	}

	// The queue across services: A running, B and C waiting; C is "another person" to the owner.
	code, q := measureCall(t, "GET", "/api/v1/me/services/queue", "", owner)
	var fleetItems []map[string]any
	for _, it := range q["items"].([]any) {
		if m := it.(map[string]any); m["service_id"] == "fleet-gpu.home" {
			fleetItems = append(fleetItems, m)
		}
	}
	if code != 200 || len(fleetItems) != 3 || fleetItems[0]["state"] != "running" || fleetItems[2]["mine"] != false {
		t.Fatalf("queue = %d %v", code, fleetItems)
	}
	if fleetItems[1]["app"] != "my-serving-lab" || fleetItems[1]["workflow"] != "mc" {
		t.Fatalf("own item labels = %v", fleetItems[1])
	}
	_, mine := measureCall(t, "GET", "/api/v1/me/services/mine?app=my-serving-lab", "", owner)
	if items, _ := mine["items"].([]any); len(items) != 2 {
		t.Fatalf("mine = %v", mine)
	}

	// A finishes upstream; the dispatcher re-reads it (nobody polls) and B,
	// the owner's earlier one, goes next — C is still behind.
	fake.set("wfl-gpu001", "DONE")
	common.DB.Model(&models.MeFleetJob{}).Where("native_id = ?", "wfl-gpu001").
		Update("updated_at", time.Now().Add(-time.Minute))
	ctx := context.Background()
	withServiceLock(s.ID, 2, func() { fleetLinePass(ctx, s) })
	code, st = fleetCallAPI(t, "GET", "/api/v1/me/fleet/jobs/"+bID, "", owner)
	if code != 200 || st["waiting"] == true || st["id"] != "home:fm:wfl-gpu003" || st["line_id"] != bID {
		t.Fatalf("B after A finished = %d %v", code, st)
	}
	code, cst := fleetCallAPI(t, "GET", "/api/v1/me/fleet/jobs/"+cID, "", other)
	if code != 200 || cst["waiting"] != true {
		t.Fatalf("C should still wait: %d %v", code, cst)
	}

	// C cancels its own waiting job: no upstream call, the line moves on.
	posts := fake.posts
	code, cc := fleetCallAPI(t, "POST", "/api/v1/me/fleet/jobs/"+cID+"/cancel", "", other)
	if code != 200 || cc["cancelled"] != true || fake.posts != posts {
		t.Fatalf("cancel C = %d %v (posts %d→%d)", code, cc, posts, fake.posts)
	}
	code, cst = fleetCallAPI(t, "GET", "/api/v1/me/fleet/jobs/"+cID, "", other)
	if cst["status"] != "canceled" || cst["terminal"] != true {
		t.Fatalf("C after cancel = %d %v", code, cst)
	}

	// A submit that never recorded its result is ended, not sent again.
	lost := models.MeFleetJob{Site: "home", Kind: fleetKindFM, NativeID: "line-" + fleetLineNonce(), UserSub: fleetUserSub(t, other),
		Format: fleetFormatFlowMesh, Status: "queued", LineService: s.ID, Request: `{}`}
	lost.LineID = lost.NativeID
	at := time.Now().Add(-5 * time.Minute)
	lost.AdmittedAt = &at
	common.DB.Create(&lost)
	withServiceLock(s.ID, 2, func() { fleetLinePass(ctx, s) })
	common.DB.First(&lost, lost.ID)
	if !lost.Terminal || lost.Status != "failed" || !strings.Contains(lost.LineReason, "may not have started") {
		t.Fatalf("lost submit = %+v", lost)
	}
}

func TestFleetGPULineLimitsAndSwitch(t *testing.T) {
	fake, owner, other, _ := fleetLineSetup(t, 1, 1, 1)
	runGPU(t, owner, "a") // runs
	runGPU(t, owner, "b") // waits (1 waiting allowed)
	code, refused := fleetCallAPI(t, "POST", "/api/v1/me/fleet/jobs", `{"workflow":"`+gpuGraphJSON+`"}`, owner)
	if code != http.StatusTooManyRequests || !strings.Contains(fmt.Sprint(refused["message"]), "at most 1") {
		t.Fatalf("third = %d %v", code, refused)
	}
	// The operator cancels another person's waiting item through the services API.
	_, q := measureCall(t, "GET", "/api/v1/me/services/queue", "", owner)
	var key string
	for _, it := range q["items"].([]any) {
		if m := it.(map[string]any); m["service_id"] == "fleet-gpu.home" && m["state"] == "waiting" {
			key, _ = m["key"].(string)
		}
	}
	if !fleetLineKeyRe.MatchString(key) {
		t.Fatalf("no fleet key in the queue: %v", q)
	}
	if code, _ := measureCall(t, "POST", "/api/v1/me/services/cancel", `{"key":"`+key+`"}`, other); code != http.StatusForbidden {
		t.Fatalf("another person cancelling = %d, want 403", code)
	}
	if code, got := measureCall(t, "POST", "/api/v1/me/services/cancel", `{"key":"`+key+`"}`, owner); code != 200 || got["status"] != "canceled" {
		t.Fatalf("owner cancelling = %d %v", code, got)
	}
	// SERVICE_LINE=off: GPU jobs go straight to the compute service, as before.
	t.Setenv("SERVICE_LINE", "off")
	posts := fake.posts
	j := runGPU(t, owner, "off")
	if j["waiting"] == true || fake.posts != posts+1 {
		t.Fatalf("with the line off = %v (posts %d→%d)", j, posts, fake.posts)
	}
}
