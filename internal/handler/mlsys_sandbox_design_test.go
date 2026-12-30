package handler

import (
	"encoding/json"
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

// The sandbox images job design picks from: sandbox-v0.2.3 is the default.
const testSandboxV023 = "ghcr.io/mlsys-io/hello-mlsys-agent-sandbox@sha256:" +
	"2323232323232323232323232323232323232323232323232323232323232323"

func designSandboxEnv(t *testing.T) {
	t.Setenv("MEASURE_MLSYS_IMAGES", "vt="+testSimImage)
	t.Setenv("MEASURE_MLSYS_SANDBOX_IMAGES", "sandbox-v0.2.1="+testSandboxImage+",sandbox-v0.2.3="+testSandboxV023)
}

func designInputs(t *testing.T, extra string) map[string]any {
	t.Helper()
	var m map[string]any
	dec := json.NewDecoder(strings.NewReader(`{"job":"design","image":"` + testSimImage + `","task":"9.2",` +
		`"overrides":{"serving.max_concurrency":16},"workload":"development","profile":"protocol-v1.21",` +
		`"gpu":"RTX 5080","site":"office"` + extra + `}`))
	dec.UseNumber()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func designStages(t *testing.T, p measurePlan) map[string]map[string]any {
	t.Helper()
	var g map[string]any
	if err := json.Unmarshal([]byte(p.workflow), &g); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, s := range g["spec"].(map[string]any)["stages"].([]any) {
		st := s.(map[string]any)
		out[st["name"].(string)] = st
	}
	return out
}

func TestSandboxDesignPlanBuildsTheGraphItself(t *testing.T) {
	designSandboxEnv(t)
	p, err := mlsysSandboxPlan(designInputs(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if p.label != "sandbox-v0.2.3" || p.site != "office" || !strings.HasPrefix(p.version, "sha256:2323") {
		t.Fatalf("plan = %+v", p)
	}
	stages := designStages(t, p)
	prep, meas, score := stages["prepare"], stages["measure"], stages["score"]
	if prep == nil || meas == nil || score == nil || len(stages) != 3 {
		t.Fatalf("stages = %v", stages)
	}
	ps, ms, ss := prep["spec"].(map[string]any), meas["spec"].(map[string]any), score["spec"].(map[string]any)
	if ps["image"] != testSimImage || ss["image"] != testSimImage || ms["image"] != testSandboxV023 {
		t.Errorf("images: prepare %v, measure %v, score %v", ps["image"], ms["image"], ss["image"])
	}
	if ps["network"] != "none" || ss["network"] != "none" || ms["network"] != "bridge" {
		t.Errorf("networks: %v %v %v", ps["network"], ms["network"], ss["network"])
	}
	gpu := ms["resources"].(map[string]any)["hardware"].(map[string]any)["gpu"].(map[string]any)
	if gpu["type"] != "RTX 5080" || gpu["count"] != 1.0 {
		t.Errorf("gpu = %v", gpu)
	}
	if ms["timeoutSeconds"] != float64(sandboxDesignGPUS) {
		t.Errorf("measure timeout = %v", ms["timeoutSeconds"])
	}
	if d, _ := meas["dependsOn"].([]any); len(d) != 1 || d[0] != "prepare" {
		t.Errorf("measure dependsOn = %v", meas["dependsOn"])
	}
	if d, _ := score["dependsOn"].([]any); len(d) != 1 || d[0] != "measure" {
		t.Errorf("score dependsOn = %v", score["dependsOn"])
	}
	// No app code anywhere: the tool stages call the versioned entrypoints, the
	// GPU stage only the harness the sandbox image ships.
	pc, mc, sc := ps["code"].(string), ms["code"].(string), ss["code"].(string)
	if !strings.Contains(pc, "from mlab.service_gpu import prepare") || !strings.Contains(sc, "from mlab.service_gpu import score") ||
		!strings.Contains(mc, "harness.measure_many(designs, deadline_s=DEADLINE_S)") || !strings.Contains(mc, "def main(prepare):") {
		t.Errorf("stage code:\n%s\n%s\n%s", pc, mc, sc)
	}
	for _, want := range []string{`\"sandbox\":\"sandbox-v0.2.3\"`, `\"site\":\"office\"`, `\"gpu\":\"RTX 5080\"`,
		`\"serving.max_concurrency\":16`, `\"profile\":\"protocol-v1.21\"`} {
		if !strings.Contains(pc, want) {
			t.Errorf("prepare payload lacks %s:\n%s", want, pc)
		}
	}
	if p.material["job"] != "design" || p.material["gpu_words"] != "RTX 5080" {
		t.Errorf("material = %v", p.material)
	}
	p2, _ := mlsysSandboxPlan(designInputs(t, ""))
	if measureKey("mlsys-sandbox", p.version, p.material) == measureKey("mlsys-sandbox", p2.version, p2.material) {
		t.Error("two GPU runs share a key; a real measurement is never reused")
	}
	// A capacity ladder gets the GPU session's whole hour.
	pc2, err := mlsysSandboxPlan(designInputs(t, `,"capacity":{"max_x":8}`))
	if err != nil {
		t.Fatal(err)
	}
	if ms := designStages(t, pc2)["measure"]["spec"].(map[string]any); ms["timeoutSeconds"] != float64(sandboxDesignCapacityGPUS) ||
		!strings.Contains(ms["code"].(string), "DEADLINE_S = 3300") {
		t.Errorf("capacity measure = %v", ms["timeoutSeconds"])
	}
}

func TestSandboxDesignRefusesInWords(t *testing.T) {
	designSandboxEnv(t)
	for name, extra := range map[string]string{
		"unaccepted tool image": `,"image":"ghcr.io/x/y@sha256:` + strings.Repeat("9", 64) + `"`,
		"a gpu in no words":     `,"gpu":"RTX 5080; rm -rf"`,
		"an implausible size":   `,"gpu":"4096Gi"`,
		"capacity as a number":  `,"capacity":8`,
		"seed as text":          `,"seed":"x"`,
		"bad site":              `,"site":"Office!"`,
	} {
		if _, err := mlsysSandboxPlan(designInputs(t, extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := mlsysSandboxPlan(map[string]any{"job": "evaluate"}); err == nil ||
		!strings.Contains(err.Error(), "design") {
		t.Errorf("job evaluate = %v", err)
	}
	// An older sandbox image cannot replay a trace: refused, never measured wrong.
	t.Setenv("MEASURE_MLSYS_SANDBOX_DESIGN", "sandbox-v0.2.1")
	if _, err := mlsysSandboxPlan(designInputs(t, "")); err == nil || !strings.Contains(err.Error(), "predates traces") {
		t.Errorf("old sandbox = %v", err)
	}
}

func TestSandboxDesignUsesTheROCmImageOnTheAMDSite(t *testing.T) {
	const testSandboxROCm = "ghcr.io/mlsys-io/hello-mlsys-agent-sandbox-rocm@sha256:" +
		"2424242424242424242424242424242424242424242424242424242424242424"
	designSandboxEnv(t)
	t.Setenv("MEASURE_MLSYS_SANDBOX_IMAGES", "sandbox-v0.2.1="+testSandboxImage+",sandbox-v0.2.3="+testSandboxV023+
		",sandbox-v0.2.3-rocm="+testSandboxROCm)
	t.Setenv("MEASURE_MLSYS_SANDBOX_DESIGN", "sandbox-v0.2.3")
	t.Setenv("MEASURE_MLSYS_SANDBOX_DESIGN_AMD", "sandbox-v0.2.3-rocm")
	p, err := mlsysSandboxPlan(designInputs(t, `,"site":"amd","gpu":"Radeon 8060S"`))
	if err != nil {
		t.Fatal(err)
	}
	if p.label != "sandbox-v0.2.3-rocm" || p.site != "amd" || !strings.HasPrefix(p.version, "sha256:2424") {
		t.Fatalf("amd plan = %+v", p)
	}
	if ms := designStages(t, p)["measure"]["spec"].(map[string]any); ms["image"] != testSandboxROCm {
		t.Errorf("amd measure image = %v", ms["image"])
	}
	if !strings.Contains(designStages(t, p)["prepare"]["spec"].(map[string]any)["code"].(string),
		`\"sandbox\":\"sandbox-v0.2.3-rocm\"`) {
		t.Errorf("amd prepare payload lacks the ROCm tag")
	}
	// Every other site keeps the release default.
	p, err = mlsysSandboxPlan(designInputs(t, ""))
	if err != nil || p.label != "sandbox-v0.2.3" {
		t.Fatalf("office plan = %+v, %v", p, err)
	}
	// An AMD site without a ROCm image configured is refused in words, never measured on the CUDA one.
	t.Setenv("MEASURE_MLSYS_SANDBOX_DESIGN_AMD", "")
	if _, err := mlsysSandboxPlan(designInputs(t, `,"site":"amd"`)); err == nil {
		t.Error("amd site accepted the CUDA image")
	}
}

func TestSandboxGraphCallersAreMeasuredAsBefore(t *testing.T) {
	designSandboxEnv(t)
	// The line's default setup (the gpu_run offer) fills job and image into an
	// old caller's inputs; its graph still decides.
	in := sandboxInputs(sandboxGraph(testSandboxV023, testSimImage, 1), `,"job":"design","image":"`+testSimImage+`"`)
	p, err := mlsysSandboxPlan(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, isDesign := p.material["job"]; isDesign || p.material["graph"] == nil || p.label != "sandbox-v0.2.3" {
		t.Errorf("graph caller planned as %+v", p.material)
	}
}

func TestSandboxGPURequirementWords(t *testing.T) {
	cases := []struct {
		in    any
		typ   any
		mem   bool
		words string
	}{
		{"RTX 5080", "RTX 5080", false, "RTX 5080"},
		{"24Gi", nil, true, "at least 24 GB"},
		{"RTX 5090, 32Gi", "RTX 5090", true, "RTX 5090 with at least 32 GB"},
		{"any", nil, false, "any GPU"},
		{"", nil, false, "any GPU"},
		{nil, nil, false, "any GPU"},
		{map[string]any{"type": "RTX PRO 4000"}, "RTX PRO 4000", false, "RTX PRO 4000"},
	}
	for _, tc := range cases {
		req, words, err := sandboxGPURequirement(tc.in)
		if err != nil || req["type"] != tc.typ || (req["memory"] != nil) != tc.mem || words != tc.words ||
			req["count"] != json.Number("1") {
			t.Errorf("%v -> %v %q %v", tc.in, req, words, err)
		}
	}
	if req, _, _ := sandboxGPURequirement("16GB"); req["memory"] != json.Number("16664473108") {
		t.Errorf("16GB = %v (a 16 GB card reports 15.9 GiB)", req["memory"])
	}
	if !sandboxTagAtLeast("sandbox-v0.2.10", "sandbox-v0.2.2") || sandboxTagAtLeast("sandbox-v0.2.1", "sandbox-v0.2.2") ||
		sandboxTagAtLeast("latest", "sandbox-v0.2.2") || !sandboxTagAtLeast("sandbox-v0.2.3-rocm", "sandbox-v0.2.2") {
		t.Error("sandboxTagAtLeast")
	}
}

// exampleGPUAnswer is mlab.service_gpu score's answer for the 9.2 baseline at
// max_concurrency 16 (hello-mlsys-agent tests/test_service_gpu.py, the fake
// replay: 120 ms to first token, 12 ms per token, 1200 J over 6 s at 30 W idle).
const exampleGPUAnswer = `{"ttft_ms_p50": 120.0, "ttft_ms_p95": 120.0, "ttft_ms_p99": 120.0, "tpot_ms_p50": 12.0,
 "tpot_ms_p95": 12.0, "tpot_ms_p99": 12.0, "e2e_ms_p50": 876.0, "e2e_ms_p95": 3180.0, "e2e_ms_p99": 3180.0,
 "completion_rate": 1.0, "throughput_tok_s": 22.4, "goodput_tok_s": 22.4, "decode_tok_s": 83.33333333333333,
 "makespan_s": 4.22, "critical_path_s": 3.18, "vram_peak_gib": 13.0, "kv_peak_gib": 1.0, "meets_constraints": 1,
 "objective_value": 22.4, "energy_source": "nvml_counter", "energy_j": 1200.0, "energy_window_s": 6.0,
 "energy_j_per_req": 100.0, "energy_j_per_req_net": 85.0, "power_w_avg": 200.0, "power_w_idle": 30.0,
 "energy_j_per_tok": 0.89286, "energy_j_per_tok_net": 0.75893, "output_tokens": 1344, "requests": 12,
 "requests_completed": 12, "duration_s": 60.0, "schema": "mlab.service_gpu.v1", "task": "9.2",
 "design": "baseline_max_concurrency-16", "base": "baseline", "overrides": {"serving.max_concurrency": 16},
 "workload": "development", "objective": {"metric": "goodput_tok_s"}, "model": "Qwen/Qwen3-1.7B",
 "engine_args": "--dtype bfloat16 --max-model-len 16384 --gpu-memory-utilization 0.8 --max-num-seqs 16 --seed 0 --max-num-batched-tokens 16384 --no-enable-prefix-caching",
 "gpu_measured": 1, "status": "succeeded", "gpu": "NVIDIA GeForce RTX 5080", "vllm": "0.34.0",
 "constraints": [{"metric": "ttft_ms.p99", "op": "<", "value": 2000.0, "observed": 120.0, "met": true},
                 {"metric": "completion_rate", "op": ">=", "value": 0.99, "observed": 1.0, "met": true}],
 "measured_on": "vLLM on NVIDIA GeForce RTX 5080 at office (sandbox-v0.2.3) · task 9.2, development workload, seed 42"}`

func TestSandboxDesignSettlesOnTheScoreStage(t *testing.T) {
	var answer map[string]any
	if err := json.Unmarshal([]byte(exampleGPUAnswer), &answer); err != nil {
		t.Fatal(err)
	}
	st, v, why := sandboxDesignSettle(map[string]any{"prepare": map[string]any{"runs": 1}, "score": answer})
	if st != "succeeded" || why != "" || v["ttft_ms_p99"] != 120.0 || v["energy_j_per_tok"] != 0.89286 {
		t.Fatalf("settle = %s %v %q", st, v, why)
	}
	if w := measuredOnWords("mlsys-sandbox", "sandbox-v0.2.3", map[string]any{"value": v}); w != answer["measured_on"] {
		t.Errorf("measured_on = %q", w)
	}
	for _, tc := range []struct {
		values map[string]any
		status string
		words  string
	}{
		{map[string]any{"score": map[string]any{"status": "not_measured", "reason": "the GPU sandbox cannot reproduce this design: only BF16"}},
			"not_measured", "only BF16"},
		{map[string]any{"score": map[string]any{"status": "failed", "reason": "the GPU run failed: vLLM did not become ready"}},
			"failed", "did not become ready"},
		{map[string]any{"measure": map[string]any{}}, "failed", "returned no value"},
	} {
		st, _, why := sandboxDesignSettle(tc.values)
		if st != tc.status || !strings.Contains(why, tc.words) {
			t.Errorf("%v -> %s %q", tc.values, st, why)
		}
	}
	st, why = sandboxDesignFailure("prepare", "python task failed: NotMeasurable: the GPU sandbox cannot reproduce "+
		"this design: only BF16 weights and KV cache are available", "v0.1.9")
	if st != "not_measured" || why != "the GPU sandbox cannot reproduce this design: only BF16 weights and KV cache are available" {
		t.Errorf("prepare refusal = %s %q", st, why)
	}
	st, why = sandboxDesignFailure("prepare", "python task failed: ModuleNotFoundError: No module named 'mlab.service_gpu'", "v0.1.6")
	if st != "failed" || !strings.Contains(why, "v0.1.6 has no GPU service") {
		t.Errorf("old tool image = %s %q", st, why)
	}
	if st, why := sandboxDesignFailure("measure", "python task timed out after 1500s", "v0.1.9"); st != "failed" ||
		why != "the measure step failed: python task timed out after 1500s" {
		t.Errorf("measure failure = %s %q", st, why)
	}
}

// ── The full flow against a fake FlowMesh (needs TEST_MYSQL_DSN) ────────

type fakeDesignFM struct {
	mu       sync.Mutex
	state    string // workflow: PENDING | RUNNING | DONE | FAILED
	prepare  string // task statuses
	measure  string
	prepErr  string
	prepDone float64
	posts    int
	cancels  int
	graph    string
	score    string
}

func (f *fakeDesignFM) handler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	p := r.URL.Path
	switch {
	case r.Method == "GET" && p == "/fm/office/api/v1/workers":
		_, _ = w.Write([]byte(idle5080))
	case r.Method == "POST" && p == "/fm/office/api/v1/workflows":
		f.posts++
		f.graph = string(body) // the graph itself, as text
		_, _ = w.Write([]byte(`{"workflow_id":"wfl-dsg001","status":"PENDING"}`))
	case r.Method == "GET" && p == "/fm/office/api/v1/workflows/wfl-dsg001":
		_, _ = w.Write([]byte(`{"workflow_id":"wfl-dsg001","status":"` + f.state + `","task_ids":["tsk-p","tsk-m","tsk-s"]}`))
	case r.Method == "GET" && p == "/fm/office/api/v1/tasks":
		prepErr := "null"
		if f.prepErr != "" {
			b, _ := json.Marshal(f.prepErr)
			prepErr = string(b)
		}
		done, _ := json.Marshal(f.prepDone)
		_, _ = w.Write([]byte(`[{"task_id":"tsk-p","status":"` + f.prepare + `","error":` + prepErr + `,"finished_ts":` + string(done) +
			`,"task":{"metadata":{"name":"g:prepare"}},"usages":[{"runtime_sec":6,"hardware":{"gpu":{"devices":[]}}}]},` +
			`{"task_id":"tsk-m","status":"` + f.measure + `","task":{"metadata":{"name":"g:measure"},` +
			`"spec":{"resources":{"hardware":{"gpu":{"count":1,"type":"RTX 5080"}}}}},` +
			`"usages":[{"runtime_sec":275,"hardware":{"gpu":{"devices":[{"name":"NVIDIA GeForce RTX 5080"}]}}}]},` +
			`{"task_id":"tsk-s","status":"DONE","task":{"metadata":{"name":"g:score"}},` +
			`"usages":[{"runtime_sec":4,"hardware":{"gpu":{"devices":[]}}}]}]`))
	case r.Method == "GET" && p == "/fm/office/api/v1/results/tsk-p":
		_, _ = w.Write([]byte(`{"task_type":"python","value":{"label":"baseline","runs":{}}}`))
	case r.Method == "GET" && p == "/fm/office/api/v1/results/tsk-m":
		_, _ = w.Write([]byte(`{"task_type":"python","value":{"ok":true,"results":[]}}`))
	case r.Method == "GET" && p == "/fm/office/api/v1/results/tsk-s":
		_, _ = w.Write([]byte(`{"task_type":"python","value":` + f.score + `}`))
	case r.Method == "POST" && p == "/fm/office/api/v1/workflows/wfl-dsg001/cancel":
		f.cancels++
		_, _ = w.Write([]byte(`{"ok":true}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func designTestSetup(t *testing.T) (*fakeDesignFM, string) {
	t.Helper()
	_, owner, _ := fleetTestSetup(t)
	f := &fakeDesignFM{state: "RUNNING", prepare: "RUNNING", measure: "PENDING", score: exampleGPUAnswer}
	srv := httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	t.Setenv("FLEET_BASE_URL", srv.URL)
	designSandboxEnv(t)
	measureCleanup(t, subOf(t, owner))
	return f, owner
}

// The step a run's module engine sends: the CALLING app, workflow and run id.
func designBody(extra string) string {
	return `{"instrument":"mlsys-sandbox","app":"my-serving-lab","workflow":"gpu_run",` +
		`"run_id":"scheduled:my-serving-lab:gpu_run:1765700000","inputs":{"job":"design","image":"` + testSimImage +
		`","task":"9.2","overrides":{"serving.max_concurrency":16},"gpu":"RTX 5080","site":"office"` + extra + `}}`
}

func TestSandboxDesignRunsAsAServiceChargedToTheCallingApp(t *testing.T) {
	f, owner := designTestSetup(t)
	code, first := measureCall(t, "POST", "/api/v1/me/measure", designBody(""), owner)
	if code != http.StatusAccepted || first["status"] != "running" || f.posts != 1 {
		t.Fatalf("submit = %d %v", code, first)
	}
	if !strings.Contains(f.graph, `"name":"prepare"`) || !strings.Contains(f.graph, testSandboxV023) {
		t.Fatalf("graph submitted = %s", f.graph)
	}
	f.state, f.prepare, f.measure = "DONE", "DONE", "DONE"
	code, got := measureCall(t, "GET", "/api/v1/me/measure/"+first["key"].(string), "", owner)
	res, _ := got["result"].(map[string]any)
	value, _ := res["value"].(map[string]any)
	if code != 200 || got["status"] != "succeeded" || value["ttft_ms_p99"] != 120.0 || value["meets_constraints"] != 1.0 {
		t.Fatalf("settled = %d %v", code, got)
	}
	if res["measured_on"] != "vLLM on NVIDIA GeForce RTX 5080 at office (sandbox-v0.2.3) · task 9.2, development workload, seed 42" ||
		got["version_label"] != "sandbox-v0.2.3" {
		t.Errorf("measured_on = %v (%v)", res["measured_on"], got["version_label"])
	}
	if values, _ := res["values"].(map[string]any); len(values) != 1 || values["score"] == nil {
		t.Errorf("values = %v", res["values"])
	}
	use, _ := res["usage"].(map[string]any)
	if use["gpu_s"] != 275.0 || use["gpu_type"] != "RTX 5080" {
		t.Fatalf("usage = %v", use)
	}
	// The GPU time is the calling app's, not MLSys Research's.
	_, u := measureCall(t, "GET", "/api/v1/me/usage?app=my-serving-lab", "", owner)
	if used, _ := u["used"].(map[string]any); used["gpu_s"] != 275.0 || used["runs"] != 1.0 {
		t.Fatalf("/me/usage my-serving-lab = %v", u)
	}
	_, u = measureCall(t, "GET", "/api/v1/me/usage?app=mlsys-research", "", owner)
	if used, _ := u["used"].(map[string]any); used["gpu_s"] != nil && used["gpu_s"] != 0.0 {
		t.Fatalf("/me/usage mlsys-research = %v", u)
	}
	var req models.MeasureRequest
	common.DB.Where("mkey = ?", first["key"]).First(&req)
	if req.App != "my-serving-lab" || req.Workflow != "gpu_run" || !strings.HasPrefix(req.RunID, "scheduled:my-serving-lab") {
		t.Errorf("request labels = %+v", req)
	}
}

func TestSandboxDesignNotMeasuredSaysWhy(t *testing.T) {
	f, owner := designTestSetup(t)
	// prepare refused the design: no GPU was ever asked for.
	_, first := measureCall(t, "POST", "/api/v1/me/measure", designBody(""), owner)
	f.state, f.prepare, f.measure = "FAILED", "FAILED", "CANCELLED"
	f.prepErr = "python task failed: NotMeasurable: the GPU sandbox cannot reproduce this design: vLLM always batches continuously"
	code, got := measureCall(t, "GET", "/api/v1/me/measure/"+first["key"].(string), "", owner)
	if code != 200 || got["status"] != "not_measured" ||
		got["reason"] != "the GPU sandbox cannot reproduce this design: vLLM always batches continuously" {
		t.Fatalf("prepare refusal = %d %v", code, got)
	}
	// The harness refused it on the worker: score says so.
	f.state, f.prepare, f.measure, f.prepErr = "RUNNING", "RUNNING", "PENDING", ""
	_, second := measureCall(t, "POST", "/api/v1/me/measure", designBody(""), owner)
	f.state, f.prepare, f.measure = "DONE", "DONE", "DONE"
	f.score = `{"status":"not_measured","reason":"the design was not replayed: out of time in this GPU session","gpu_measured":0}`
	if _, got := measureCall(t, "GET", "/api/v1/me/measure/"+second["key"].(string), "", owner); got["status"] != "not_measured" ||
		!strings.Contains(got["reason"].(string), "out of time") {
		t.Fatalf("score not measured = %v", got)
	}
}

func TestSandboxDesignGPUWaitIsTimedFromPrepare(t *testing.T) {
	f, owner := designTestSetup(t)
	_, first := measureCall(t, "POST", "/api/v1/me/measure", designBody(`,"queue_timeout_s":120`), owner)
	key := first["key"].(string)
	ago := time.Now().Add(-10 * time.Minute)
	common.DB.Model(&models.MeasureResult{}).Where("mkey = ?", key).Updates(map[string]any{"claimed_at": ago, "admitted_at": ago})
	// Prepared a minute ago and waiting for a GPU since: still inside the 2 minutes.
	f.prepare, f.measure, f.prepDone = "DONE", "PENDING", float64(time.Now().Add(-time.Minute).Unix())
	if _, got := measureCall(t, "GET", "/api/v1/me/measure/"+key, "", owner); got["status"] != "running" || f.cancels != 0 {
		t.Fatalf("within the wait = %v", got)
	}
	// Measuring is not waiting, however long ago it started.
	f.measure = "RUNNING"
	f.prepDone = float64(time.Now().Add(-9 * time.Minute).Unix())
	if _, got := measureCall(t, "GET", "/api/v1/me/measure/"+key, "", owner); got["status"] != "running" || f.cancels != 0 {
		t.Fatalf("measuring = %v", got)
	}
	f.measure = "PENDING"
	code, got := measureCall(t, "GET", "/api/v1/me/measure/"+key, "", owner)
	if code != 200 || got["status"] != "not_measured" || f.cancels != 1 ||
		!strings.Contains(got["reason"].(string), "no GPU worker at office with RTX 5080 started the measurement within 2 minutes") {
		t.Fatalf("timed out = %d %v (cancels %d)", code, got, f.cancels)
	}
}
