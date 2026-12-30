package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// ── Helpers ──────────────────────────────────────────────────────────────

func dispatchRow(t *testing.T, sub, instrument, executor string, material any) *models.MeasureResult {
	t.Helper()
	key, _ := randHex(32)
	row := &models.MeasureResult{Key: key, Instrument: instrument, Version: "v-test", ShareScope: "tenant:" + sub,
		Status: "queued", Executor: executor, ExecutorSub: sub, ClaimedAt: time.Now()}
	row.Inputs, _ = canonicalJSON(material)
	if err := common.DB.Create(row).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		common.DB.Delete(&models.MeasureResult{}, "mkey = ?", key)
		common.DB.Where("measure = ?", key).Delete(&models.SandboxSession{})
		common.DB.Where("user_sub = ? AND action = ?", sub, serviceCommandAction).Delete(&models.MeAppIntent{})
	})
	return row
}

func waitSettled(t *testing.T, key string) models.MeasureResult {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var row models.MeasureResult
		common.DB.First(&row, "mkey = ?", key)
		if (row.Status != "queued" && row.Status != "running") || time.Now().After(deadline) {
			return row
		}
		if strings.HasPrefix(row.ExecutorRef, "intent:") || strings.HasPrefix(row.ExecutorRef, "home:fm:") {
			return row // fell back: the old path has it now
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func resultOf(t *testing.T, row models.MeasureResult) map[string]any {
	t.Helper()
	var res map[string]any
	if err := json.Unmarshal([]byte(row.Result), &res); err != nil {
		t.Fatalf("result %q: %v", row.Result, err)
	}
	return res
}

// commandTest: a command job of app "grader" whose bundle is files.
func commandTest(t *testing.T, owner string, files map[string]string, timeoutS int) (*models.MeasureResult, measurePlan) {
	t.Helper()
	t.Setenv("MEASURE_SBX_PERCENT_APP_COMMAND", "100")
	ref, _ := randHex(20)
	old := commandBundleFetch
	commandBundleFetch = func(_ context.Context, repo, r string) (map[string][]byte, error) {
		out := map[string][]byte{}
		for k, v := range files {
			out[k] = []byte(v)
		}
		return out, nil
	}
	t.Cleanup(func() { commandBundleFetch = old })
	job := &commandJob{Offer: "grader.grade", OwnerSub: owner, App: "grader", Module: "grade",
		Command: "commands/grade.py:grade", Bundle: ref, TimeoutS: timeoutS, Repo: owner + "/grader",
		CallerApp: "onboarding", CallerWorkflow: "solve_case", CallerRunID: "r-1"}
	row := dispatchRow(t, owner, "grader.grade", appCommandExecutor,
		map[string]any{"offer": "grader.grade", "bundle": ref, "command": job.Command, "inputs": map[string]any{"n": 3}})
	return row, measurePlan{command: job}
}

// ── Defaults: nothing changes ────────────────────────────────────────────

func TestMeasureDispatchIsOffByDefault(t *testing.T) {
	t.Setenv("SANDBOX_SESSION_SBX_KEY", "k")
	row := &models.MeasureResult{Key: strings.Repeat("a", 64), Executor: appCommandExecutor, Instrument: "mlsys-sandbox"}
	plan := measurePlan{command: &commandJob{Command: "grade"}, workflow: `{"spec":{"stages":[]}}`, site: "home"}
	if appCommandSbxEligible(row, plan) || gpuDispatchEligible(row, plan) || ownAppCommandsOn() || measureDispatchConfigured() {
		t.Fatal("with no env, no executor may move to a sandbox")
	}
	t.Setenv("MEASURE_SBX_PERCENT_APP_COMMAND", "100")
	if !appCommandSbxEligible(row, plan) {
		t.Fatal("100% must pick it")
	}
	t.Setenv("MEASURE_BACKEND", "fleet")
	if appCommandSbxEligible(row, plan) {
		t.Fatal("MEASURE_BACKEND=fleet is the kill switch")
	}
}

func TestParseCommandTargetMatchesLumidOS(t *testing.T) {
	for in, want := range map[string][2]string{
		"evaluate": {"evaluate", "run"}, "commands/evaluate.py:evaluate": {"evaluate", "evaluate"},
		"commands/evaluate.py evaluate": {"evaluate", "evaluate"}, "evaluate.score": {"evaluate", "score"},
	} {
		m, f, ok := parseCommandTarget(in)
		if !ok || m != want[0] || f != want[1] {
			t.Errorf("%q → %q %q %v", in, m, f, ok)
		}
	}
	if _, _, ok := parseCommandTarget("commands/sub/x.py"); ok {
		t.Error("a nested path is the scheduler's to resolve")
	}
}

func TestCommandSettleBody(t *testing.T) {
	b := commandSettleBody(map[string]any{"ok": true, "result": map[string]any{"score": json.Number("0.5"),
		"label": "x", "items_file": "items.jsonl"}}, func(n string) (string, bool) { return `{"a":1}` + "\n", n == "items.jsonl" })
	m, _ := b["metrics"].(map[string]any)
	o, _ := b["outputs"].(map[string]any)
	if b["ok"] != true || m["score"] == nil || m["label"] != nil || o["items_jsonl"] == nil || o["items_file"] != nil {
		t.Fatalf("body = %v", b)
	}
	if b := commandSettleBody(map[string]any{"ok": true, "result": map[string]any{"ok": false, "error": "no"}}, nil); b["ok"] != false {
		t.Fatalf("a refusal = %v", b)
	}
	if _, err := lastJSONLine("noise\n{\"ok\":true}\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := lastJSONLine("{\"ok\":true} trailing"); err == nil {
		t.Fatal("bad JSON must be refused")
	}
}

// ── app-command in a sandbox ─────────────────────────────────────────────

func TestAppCommandRunsInASandbox(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	logs := captureLog(t)
	row, plan := commandTest(t, owner, map[string]string{
		"commands/__init__.py": "",
		"commands/grade.py": "import os, stat\nprint('noise on stdout goes to stderr')\n" +
			"def grade(n):\n    p = os.environ['LUMID_PAT_FILE']\n" +
			"    return {'score': n * 2, 'pat_is_jwt': open(p).read().count('.') == 2,\n" +
			"            'pat_mode': oct(stat.S_IMODE(os.stat(p).st_mode)), 'run': os.environ['LUMID_RUN_ID']}\n",
	}, 60)
	if !appCommandSbxEligible(row, plan) {
		t.Fatal("not eligible")
	}
	if err := appCommandSubmit(row, plan); err != nil || !isDispatchRef(row.ExecutorRef) {
		t.Fatalf("submit: %v %q", err, row.ExecutorRef)
	}
	got := waitSettled(t, row.Key)
	if got.Status != "succeeded" {
		t.Fatalf("status %s: %s", got.Status, got.Error)
	}
	res := resultOf(t, got)
	value, _ := res["value"].(map[string]any)
	metrics, _ := res["metrics"].(map[string]any)
	if metrics["score"] != float64(6) || value["pat_is_jwt"] != true || value["pat_mode"] != "0o600" ||
		value["run"] != appCommandRunPrefix+row.Key {
		t.Fatalf("result = %v", res)
	}
	if fake.lastEnvs["LUMID_CALLER_APP"] != "onboarding" || fake.lastEnvs["LUMID_PAT_FILE"] == "" {
		t.Fatalf("envs = %v", fake.lastEnvs)
	}
	// The sandbox is ended and killed; the bearer was never logged.
	// (The row settles first; the session is ended and the kill is async.)
	var open int64
	kills := 0
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		common.DB.Model(&models.SandboxSession{}).Where("measure = ? AND ended_at IS NULL", row.Key).Count(&open)
		if _, kills = fake.counts(); open == 0 && kills == 1 {
			break
		}
	}
	if open != 0 || kills != 1 {
		t.Fatalf("open=%d kills=%d", open, kills)
	}
	pat, _ := os.ReadFile(filepath.Join(fake.root, "sb1", "home", "user", "lumid", "pat"))
	if len(pat) < 20 || strings.Contains(logs.String(), string(pat)) || strings.Contains(fake.lastCmd, string(pat)) {
		t.Fatal("the command bearer was logged or put on a command line (or never written)")
	}
	for k, v := range fake.lastEnvs {
		if strings.Contains(v, string(pat)) {
			t.Fatalf("the bearer is in env %s; it goes in a 0600 file only", k)
		}
	}
}

func TestAppCommandSandboxFailuresAreWords(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	newLocalSbx(t)
	for name, c := range map[string]struct {
		code  string
		tout  int
		words string
	}{
		"bad JSON":     {"import os\ndef grade(n):\n    os._exit(0)\n", 60, "printed no result"},
		"over 1 MiB":   {"import os\ndef grade(n):\n    os.write(1, b'a' * (2 << 20))\n    return {}\n", 60, "more than 1 MiB"},
		"timeout":      {"import time\ndef grade(n):\n    time.sleep(30)\n", 1, "did not finish within its limit"},
		"its own fail": {"def grade(n):\n    raise ValueError('no such case')\n", 60, "ValueError: no such case"},
	} {
		t.Run(name, func(t *testing.T) {
			row, plan := commandTest(t, owner, map[string]string{"commands/grade.py": c.code}, c.tout)
			if err := appCommandSubmit(row, plan); err != nil {
				t.Fatal(err)
			}
			got := waitSettled(t, row.Key)
			if got.Status != "failed" || !strings.Contains(got.Error, c.words) {
				t.Fatalf("status=%s error=%q, want %q", got.Status, got.Error, c.words)
			}
		})
	}
}

func TestAppCommandFallsBackToTheScheduler(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	// A refused create, and a template without the LumidOS sdk: both fall back.
	for name, setup := range map[string]func(){
		"create refused": func() { fake.refuse = 403 },
		"missing sdk":    func() { fake.refuse = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			setup()
			row, plan := commandTest(t, owner, map[string]string{
				"commands/grade.py": "import sdk.ops.measure\ndef grade(n):\n    return {'score': 1}\n"}, 60)
			if err := appCommandSubmit(row, plan); err != nil {
				t.Fatal(err)
			}
			got := waitSettled(t, row.Key)
			if got.Status != "running" || !strings.HasPrefix(got.ExecutorRef, "intent:") {
				t.Fatalf("status=%s ref=%q err=%q", got.Status, got.ExecutorRef, got.Error)
			}
			var in models.MeAppIntent
			if common.DB.First(&in, "id = ?", strings.TrimPrefix(got.ExecutorRef, "intent:")).Error != nil ||
				in.Action != serviceCommandAction {
				t.Fatalf("no scheduler intent: %+v", in)
			}
		})
	}
}

// ── Own-app modules ──────────────────────────────────────────────────────

func TestOwnAppCommandOffer(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	old := commandBundleOf
	var read []string // the repos lum.id read a bundle from
	commandBundleOf = func(o, r string) (string, error) { read = append(read, o+"/"+r); return "abcdef1", nil }
	t.Cleanup(func() { commandBundleOf = old })
	mod := appModule{ID: "grade", Command: "grade", Inputs: map[string]string{"answer": "?"}, Share: "everyone", Public: true}
	// A FAILED install of someone's private repo under this name must not make lum.id read that repo as its
	// owner (review of #364, 12-19): only a finished install names another owner's repo.
	failed := models.MeAppIntent{ID: fmt.Sprintf("i-own-failed-%d", time.Now().UnixNano()), UserSub: owner,
		Action: "install", Status: "failed", Payload: `{"slug":"victim/private","as":"tutorial"}`, CreatedAt: time.Now()}
	common.DB.Create(&failed)
	t.Cleanup(func() { common.DB.Delete(&models.MeAppIntent{}, "id = ?", failed.ID) })
	o, why := ownAppCommandOffer(owner, "tutorial.grade", mod)
	if len(read) != 1 || read[0] != owner+"/tutorial" || o.Repo != owner+"/tutorial" {
		t.Fatalf("read %v, repo %q: want the caller's own tutorial", read, o.Repo)
	}
	if why != nil || o.Module.Share != "you" || o.Module.Public || o.Bundle != "abcdef1" || o.Service.OwnerSub != owner {
		t.Fatalf("offer = %+v %v", o, why)
	}
	if inst := commandInstrument(o); inst.Share != "tenant" || measureScope(inst, owner) != "tenant:"+owner {
		t.Fatalf("share = %q: an own-app module is never shared", inst.Share)
	}
	p, err := commandPlan(o, map[string]any{"answer": "x"})
	if err != nil || p.command.Repo == "" || p.command.OwnerSub != owner {
		t.Fatalf("plan = %+v %v", p.command, err)
	}
	if _, why := ownAppCommandOffer(owner, "someone/tutorial.grade", mod); why == nil || why.code != http.StatusForbidden {
		t.Fatalf("another person's command module: %v", why)
	}
}

// ── Modules in a sandbox ─────────────────────────────────────────────────

const testModImage = "ghcr.io/x/mod@sha256:" + "3333333333333333333333333333333333333333333333333333333333333333"

func moduleTest(t *testing.T, owner, run string) (*models.MeasureResult, measurePlan) {
	t.Helper()
	t.Setenv("MEASURE_SBX_PERCENT_MODULE", "100")
	t.Setenv("MEASURE_SBX_MODULE_TEMPLATES", testModImage+"=mod-tpl")
	m := appModule{ID: "inc", Image: testModImage, Run: run, Limits: moduleLimits{CPU: 1, MemoryMi: 1024, TimeoutS: 30}}
	plan, err := modulePlan("tutorial.inc", m, map[string]any{"a": json.Number("41")})
	if err != nil {
		t.Fatal(err)
	}
	plan.site = "home"
	row := dispatchRow(t, owner, "tutorial.inc", "module", plan.material)
	return row, plan
}

func TestModuleRunsInASandbox(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	newLocalSbx(t)
	row, plan := moduleTest(t, owner, `python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps({'n': d['a']+1}))"`)
	if !moduleSbxEligible(row, plan) {
		t.Fatal("not eligible")
	}
	if err := moduleSbxSubmit(row, plan, owner, "tutorial"); err != nil {
		t.Fatal(err)
	}
	got := waitSettled(t, row.Key)
	if got.Status != "succeeded" || got.CPUS == nil {
		t.Fatalf("status=%s ref=%q err=%q", got.Status, got.ExecutorRef, got.Error)
	}
	if v, _ := resultOf(t, got)["value"].(map[string]any); v["n"] != float64(42) {
		t.Fatalf("value = %v", v)
	}
	// Its own failure, in the wrapper's words.
	row, plan = moduleTest(t, owner, `python3 -c "import sys; sys.exit(3)"`)
	_ = moduleSbxSubmit(row, plan, owner, "tutorial")
	if got := waitSettled(t, row.Key); got.Status != "failed" || !strings.Contains(got.Error, "exited with code 3") {
		t.Fatalf("status=%s err=%q", got.Status, got.Error)
	}
	// Bad JSON on stdout.
	row, plan = moduleTest(t, owner, `python3 -c "print('not json')"`)
	_ = moduleSbxSubmit(row, plan, owner, "tutorial")
	if got := waitSettled(t, row.Key); got.Status != "failed" || !strings.Contains(got.Error, "not ONE JSON object") {
		t.Fatalf("status=%s err=%q", got.Status, got.Error)
	}
}

func TestModuleFallsBackToTheFleet(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	fake := newLocalSbx(t)
	fake.refuse = 503
	row, plan := moduleTest(t, owner, `python3 -c "print('{}')"`)
	_ = moduleSbxSubmit(row, plan, owner, "tutorial")
	if got := waitSettled(t, row.Key); got.ExecutorRef != "home:fm:wfl-abc123" {
		t.Fatalf("status=%s ref=%q err=%q", got.Status, got.ExecutorRef, got.Error)
	}
}

// ── GPU measurements on sandbox-control ─────────────────────────────────

func gpuTest(t *testing.T, owner, measureCode string) (*models.MeasureResult, measurePlan) {
	t.Helper()
	t.Setenv("MEASURE_SBX_PERCENT_MLSYS_SANDBOX", "100")
	graph := map[string]any{"apiVersion": "flowmesh/v1", "kind": "Workflow", "spec": map[string]any{"stages": []any{
		map[string]any{"name": "prepare", "spec": map[string]any{"taskType": "python", "image": "tool@sha256:aa",
			"timeoutSeconds": 60, "code": "def main():\n    return {'x': 2, 'pad': 'a' * 1500000}\n"}},
		map[string]any{"name": "measure", "dependsOn": []any{"prepare"}, "spec": map[string]any{"taskType": "python",
			"image": "sbx@sha256:bb", "timeoutSeconds": 60, "code": measureCode, "env": map[string]any{"HF_HOME": "/tmp/hf"},
			"resources": map[string]any{"hardware": map[string]any{"gpu": map[string]any{"type": "RTX 5080"}}}}},
	}}}
	wf, _ := canonicalJSON(graph)
	material := map[string]any{"graph": graph, "site": "home", "gpu": map[string]any{"type": "RTX 5080"}}
	row := dispatchRow(t, owner, "mlsys-sandbox", "fleet", material)
	return row, measurePlan{workflow: wf, site: "home", material: material}
}

func TestGPUMeasurementRunsOnSandboxControl(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	ctl := newLocalCtl(t, "home")
	ctl.notRunning = 1
	row, plan := gpuTest(t, owner, "import os\ndef main(prepare):\n"+
		"    return {'y': prepare['x'] * 10, 'pad': len(prepare['pad']), 'hf': os.environ['HF_HOME']}\n")
	if !gpuDispatchEligible(row, plan) {
		t.Fatal("not eligible")
	}
	if err := gpuDispatchSubmit(row, plan, owner, "mlsys"); err != nil {
		t.Fatal(err)
	}
	got := waitSettled(t, row.Key)
	if got.Status != "succeeded" {
		t.Fatalf("status=%s err=%q", got.Status, got.Error)
	}
	res := resultOf(t, got)
	values, _ := res["values"].(map[string]any)
	m, _ := values["measure"].(map[string]any)
	if m["y"] != float64(20) || m["pad"] != float64(1500000) || m["hf"] != "/tmp/hf" {
		t.Fatalf("values = %v", m)
	}
	if got.GPUS == nil || *got.GPUS <= 0 || got.GPUType != "RTX 5080" {
		t.Fatalf("usage = %v %q", got.GPUS, got.GPUType)
	}
	gpuSpecs := 0
	for _, s := range ctl.specs {
		if s["gpu"] == float64(1) && s["gpu_product"] == "RTX 5080" {
			gpuSpecs++
		}
	}
	if len(ctl.specs) != 2 || gpuSpecs != 1 || len(ctl.deletes) != 2 {
		t.Fatalf("specs=%v deletes=%v", ctl.specs, ctl.deletes)
	}
	// A stage's own failure is the measurement's, in its words.
	row, plan = gpuTest(t, owner, "def main(prepare):\n    raise ValueError('vllm would not start')\n")
	_ = gpuDispatchSubmit(row, plan, owner, "mlsys")
	if got := waitSettled(t, row.Key); got.Status != "failed" || !strings.Contains(got.Error, "ValueError: vllm would not start") {
		t.Fatalf("status=%s err=%q", got.Status, got.Error)
	}
}

func TestGPUMeasurementFallsBackToTheFleet(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	ctl := newLocalCtl(t, "home")
	ctl.refuse = 409
	row, plan := gpuTest(t, owner, "def main(prepare):\n    return {}\n")
	_ = gpuDispatchSubmit(row, plan, owner, "mlsys")
	if got := waitSettled(t, row.Key); got.ExecutorRef != "home:fm:wfl-abc123" {
		t.Fatalf("status=%s ref=%q err=%q", got.Status, got.ExecutorRef, got.Error)
	}
}

// A sandbox run whose replica died is given up after its time, and its sandbox ended.
func TestDispatchAdvanceGivesUpAStaleRun(t *testing.T) {
	_, _, owner, _ := sessionTestSetup(t)
	newLocalSbx(t)
	row := dispatchRow(t, owner, "tutorial.inc", "module", map[string]any{})
	sid := newSessionID()
	_ = dispatchClaim(row, sid)
	openMeasureSession(sid, row, "cpu", sessionExecutorSbx, "", "sb-x", time.Hour, 1, 0)
	dispatchAdvance(row, dispatchStaleAfter(row))
	if row.Status != "running" {
		t.Fatal("a fresh run must be left alone")
	}
	past := time.Now().Add(-time.Hour)
	row.ClaimedAt = past
	dispatchAdvance(row, dispatchStaleAfter(row))
	var s models.SandboxSession
	common.DB.First(&s, "id = ?", sid)
	if row.Status != "failed" || s.EndedAt == nil {
		t.Fatalf("status=%s session ended=%v", row.Status, s.EndedAt)
	}
}

// ── The measure bearer reads the caller's own artifacts (coordinator, 12-19) ──

func TestMeasureBearerReadsOwnArtifactsOnly(t *testing.T) {
	ownerPAT, _, owner, other := sessionTestSetup(t)
	mine, _ := randHex(8)
	theirs, _ := randHex(8)
	mine, theirs = "art-"+mine, "art-"+theirs
	common.DB.Create(&models.MeArtifact{ID: mine, UserSub: owner, Kind: "text", Title: "deliverable", Content: "long patch"})
	common.DB.Create(&models.MeArtifact{ID: theirs, UserSub: other, Kind: "text", Title: "x", Content: "secret"})
	t.Cleanup(func() { common.DB.Delete(&models.MeArtifact{}, "id IN ?", []string{mine, theirs}) })
	var u models.User
	common.DB.First(&u, "id = ?", owner)
	row := dispatchRow(t, owner, "grader.grade", appCommandExecutor, map[string]any{"offer": "grader.grade"})
	bearer, _, err := commandBearerFor(&u, row.Key, 60, "onboarding", "solve_case")
	if err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET("/api/v1/me/artifacts/:id", MeArtifactGet)
	r.GET("/api/v1/me/artifacts", MeArtifactsList)
	r.POST("/api/v1/me/artifacts", MeArtifactCreate)
	r.DELETE("/api/v1/me/artifacts/:id", MeArtifactDelete)
	if w := fleetServe(t, r, "GET", "/api/v1/me/artifacts/"+mine, "", bearer); w.Code != 200 ||
		!strings.Contains(w.Body.String(), "long patch") {
		t.Fatalf("own artifact: %d %s", w.Code, w.Body.String())
	}
	if w := fleetServe(t, r, "GET", "/api/v1/me/artifacts/"+theirs, "", bearer); w.Code != 404 {
		t.Fatalf("another user's artifact: %d", w.Code)
	}
	// Read-only, this one route: listing, writing and deleting refuse it.
	for _, c := range [][3]string{{"GET", "/api/v1/me/artifacts", ""}, {"POST", "/api/v1/me/artifacts", `{"kind":"text","content":"x"}`},
		{"DELETE", "/api/v1/me/artifacts/" + mine, ""}} {
		if w := fleetServe(t, r, c[0], c[1], c[2], bearer); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s with the measure bearer: %d", c[0], c[1], w.Code)
		}
	}
	// The owner's own PAT still reads it.
	if w := fleetServe(t, r, "GET", "/api/v1/me/artifacts/"+mine, "", ownerPAT); w.Code != 200 {
		t.Fatalf("PAT: %d", w.Code)
	}
	// Once its measurement has settled, the command's bearer reads nothing.
	common.DB.Model(&models.MeasureResult{}).Where("mkey = ?", row.Key).Update("status", "succeeded")
	if w := fleetServe(t, r, "GET", "/api/v1/me/artifacts/"+mine, "", bearer); w.Code != http.StatusUnauthorized {
		t.Fatalf("a settled command's bearer: %d", w.Code)
	}
}
