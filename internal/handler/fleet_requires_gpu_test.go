package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// The ask: the POST /jobs payload as the caller, Lumilake's envelope read,
// and every failure is "no" (fail open to CPU).
func TestLumilakeRequiresGPU(t *testing.T) {
	var mu sync.Mutex
	var gotPath, gotAuth, gotFormat string
	var gotBody map[string]any
	answer := `{"ok":true,"data":{"requires_gpu":true,"gpu_nodes":["gen"]}}`
	status := http.StatusOK
	delay := time.Duration(0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotPath, gotAuth, gotFormat = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Workflow-Format")
		gotBody = nil
		_ = json.Unmarshal(b, &gotBody)
		a, st, d := answer, status, delay
		mu.Unlock()
		time.Sleep(d)
		w.WriteHeader(st)
		_, _ = w.Write([]byte(a))
	}))
	defer srv.Close()
	t.Setenv("FLEET_BASE_URL", srv.URL)
	prev := lumilakeRequiresGPUTimeout
	lumilakeRequiresGPUTimeout = 200 * time.Millisecond
	t.Cleanup(func() { lumilakeRequiresGPUTimeout = prev })

	b := fleetRunBody{Workflow: "inputs: {prompt: hi}\nops:\n  - id: gen\n", Inputs: map[string]any{"prompt": "x"}}
	ctx := context.Background()
	if !lumilakeRequiresGPU(ctx, "office", b, "tok-1") {
		t.Fatal("requires_gpu true answered false")
	}
	data, _ := gotBody["data"].([]any)
	item, _ := data[0].(map[string]any)
	if gotPath != "/ll/office/api/v1/jobs/requires-gpu" || gotAuth != "Bearer tok-1" || gotFormat != "yaml" ||
		len(data) != 1 || item["workflow"] != b.Workflow || item["inputs"].(map[string]any)["prompt"] != "x" {
		t.Fatalf("asked %s auth=%q format=%q body=%v", gotPath, gotAuth, gotFormat, gotBody)
	}
	set := func(a string, st int, d time.Duration) {
		mu.Lock()
		answer, status, delay = a, st, d
		mu.Unlock()
	}
	for name, c := range map[string]struct {
		answer string
		status int
		delay  time.Duration
	}{
		"says no":       {`{"ok":true,"data":{"requires_gpu":false,"gpu_nodes":[]}}`, 200, 0},
		"server error":  {`{"detail":"boom"}`, 500, 0},
		"no route yet":  {`{"detail":"Not Found"}`, 404, 0},
		"not json":      {`<html>`, 200, 0},
		"no field":      {`{"ok":true,"data":{}}`, 200, 0},
		"field as text": {`{"ok":true,"data":{"requires_gpu":"yes"}}`, 200, 0},
		"too slow":      {`{"ok":true,"data":{"requires_gpu":true}}`, 200, 600 * time.Millisecond},
	} {
		set(c.answer, c.status, c.delay)
		start := time.Now()
		if lumilakeRequiresGPU(ctx, "office", b, "tok-1") {
			t.Errorf("%s: answered true", name)
		}
		if el := time.Since(start); el > 500*time.Millisecond {
			t.Errorf("%s: took %v, past the timeout", name, el)
		}
	}
	set(`{"ok":true,"data":{"requires_gpu":true}}`, 200, 0)
	if lumilakeRequiresGPU(ctx, "office", b, "") {
		t.Error("asked with no credential")
	}
}

// llGPUFake: a Lumilake at home whose requires-gpu answer the test sets.
type llGPUFake struct {
	mu     sync.Mutex
	gpu    string // "true" | "false" | "" (no route: 404)
	asks   int
	submit int
}

func (f *llGPUFake) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch p := r.URL.Path; {
	case r.Method == "POST" && p == "/ll/home/api/v1/jobs/requires-gpu" && f.gpu != "":
		f.asks++
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"requires_gpu":%s,"gpu_nodes":[]}}`, f.gpu)
	case r.Method == "POST" && p == "/ll/home/api/v1/jobs":
		f.submit++
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"job_id":"req-%012d","status":"pending"}}`, f.submit)
	default:
		if strings.HasSuffix(r.URL.Path, "/requires-gpu") {
			f.asks++
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"no route in fake"}`))
	}
}

// A Lumilake job with GPU ops and no hardware joins the site's GPU line; one
// Lumilake says is CPU, or that can't be asked, runs at once. lumid_job is
// kept on the row and echoed, both ways.
func TestFleetLumilakeAsksGPUAndKeepsLumidJob(t *testing.T) {
	_, owner, _, s := fleetLineSetup(t, 1, 1, 10)
	fake := &llGPUFake{gpu: "false"}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	t.Cleanup(srv.Close)
	t.Setenv("FLEET_BASE_URL", srv.URL)
	// One running job holds the only slot, so a GPU job must wait.
	sub := fleetUserSub(t, owner)
	hold := models.MeFleetJob{Site: "home", Kind: fleetKindFM, NativeID: "wfl-hold01", UserSub: sub,
		Format: fleetFormatFlowMesh, Status: "running", LineService: s.ID, LineID: "line-" + fleetLineNonce()}
	now := time.Now()
	hold.AdmittedAt = &now
	common.DB.Create(&hold)

	run := func(lumidJob string) map[string]any {
		t.Helper()
		body := `{"workflow":"name: g\ninputs: {prompt: hi}\nops:\n  - id: gen\n    op: llm\n","site":"home"`
		if lumidJob != "" {
			body += `,"lumid_job":"` + lumidJob + `"`
		}
		code, job := fleetCallAPI(t, "POST", "/api/v1/me/fleet/jobs", body+"}", owner)
		if code != http.StatusAccepted {
			t.Fatalf("run = %d %v", code, job)
		}
		return job
	}
	cpu := run("job-cpu-1")
	if cpu["waiting"] == true || !strings.HasPrefix(cpu["id"].(string), "home:ll:req-") || cpu["lumid_job"] != "job-cpu-1" {
		t.Fatalf("CPU (Lumilake says no GPU) = %v", cpu)
	}
	if fake.asks != 1 {
		t.Fatalf("asks = %d, want 1", fake.asks)
	}
	var row models.MeFleetJob
	common.DB.Where("user_sub = ? AND lumid_job = ?", sub, "job-cpu-1").First(&row)
	if row.ID == 0 {
		t.Fatal("lumid_job not stored on the row")
	}

	fake.mu.Lock()
	fake.gpu = "true"
	fake.mu.Unlock()
	gpu := run("job-gpu-1")
	if gpu["waiting"] != true || !strings.HasPrefix(gpu["id"].(string), "home:ll:line-") || gpu["lumid_job"] != "job-gpu-1" {
		t.Fatalf("GPU (Lumilake says GPU) should wait in line: %v", gpu)
	}
	if fake.submit != 1 {
		t.Fatalf("submits = %d, want 1 (the waiting job is not sent)", fake.submit)
	}

	// Lumilake without the route: fail open, run at once.
	fake.mu.Lock()
	fake.gpu = ""
	fake.mu.Unlock()
	open := run("")
	if open["waiting"] == true || open["lumid_job"] != nil {
		t.Fatalf("no requires-gpu route should run at once with no lumid_job: %v", open)
	}

	// A bad lumid_job is refused.
	if code, _ := fleetCallAPI(t, "POST", "/api/v1/me/fleet/jobs",
		`{"workflow":"ops: []\n","site":"home","lumid_job":"../x"}`, owner); code != http.StatusBadRequest {
		t.Fatalf("bad lumid_job = %d", code)
	}
	// A dry run never asks.
	before := fake.asks
	fleetCallAPI(t, "POST", "/api/v1/me/fleet/jobs", `{"workflow":"ops: []\n","site":"home","dry_run":true}`, owner)
	if fake.asks != before {
		t.Fatal("a dry run asked Lumilake")
	}
}
