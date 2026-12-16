package handler

import (
	"net/http"
	"net/http/httptest"

	"encoding/json"
	"github.com/gin-gonic/gin"
	"strings"
	"testing"
)

func decodeJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestOverridesOutOfRangeAreRefusedAtSubmit(t *testing.T) {
	const want = "Max concurrency must be between 1 and 64"
	for _, in := range []any{
		decodeJSON(t, `{"serving.max_concurrency": 999}`),
		decodeJSON(t, `{"serving.max_concurrency": "abc"}`),
		decodeJSON(t, `{"serving.max_concurrency": 0}`),
		`{"serving.max_concurrency": 65}`,
		decodeJSON(t, `{"deployments.model":"llm-0.6b","serving.max_concurrency": true}`),
	} {
		_, err := mlsysDesignPayload(map[string]any{"overrides": in})
		if err == nil || err.Error() != want {
			t.Fatalf("%v: err %v, want %q", in, err, want)
		}
	}
	for _, in := range []any{
		decodeJSON(t, `{"serving.max_concurrency": 64, "serving.gpu_memory_utilization": 0.5}`),
		decodeJSON(t, `{"serving.max_concurrency": "16"}`),
		`{"serving.max_concurrency": 1}`,
		decodeJSON(t, `{"deployments.model": "llm-0.6b", "something.new": "x"}`),
		`not json: left to the simulator`,
	} {
		if _, err := mlsysDesignPayload(map[string]any{"overrides": in}); err != nil {
			t.Fatalf("%v refused: %v", in, err)
		}
	}
	_, err := mlsysDesignPayload(map[string]any{"overrides": decodeJSON(t, `{"serving.gpu_memory_utilization": 0.99}`)})
	if err == nil || err.Error() != "GPU memory share must be between 0.5 and 0.95" {
		t.Fatalf("memory share: %v", err)
	}
	if err := mlsysCheckOverrides(decodeJSON(t, `{"deployments[1].context_tokens": 100}`)); err == nil {
		t.Fatal("an indexed deployment value is checked like the generic one")
	}
}

func TestGPUListHasGB10AndAMD(t *testing.T) {
	var sites = map[string]bool{}
	names := map[string]*mlsysGPU{}
	for i := range mlsysGPUs {
		sites[mlsysGPUs[i].Site] = true
		names[mlsysGPUs[i].Gpu] = &mlsysGPUs[i]
	}
	for _, g := range []string{"RTX 5080", "RTX 5090", "RTX PRO 4000", "GB10", "Radeon 8060S"} {
		if names[g] == nil {
			t.Fatalf("%s is not listed", g)
		}
	}
	if !sites["office"] || !sites["home"] || !sites["amd"] || names["GB10"].Site != "office" || names["Radeon 8060S"].Site != "amd" {
		t.Fatalf("sites: %v", sites)
	}
	if !names["GB10"].Unified || names["GB10"].MaxMemoryShare != 0.5 || names["RTX 5080"].MaxMemoryShare != 0.95 {
		t.Fatalf("memory limits: %+v", names["GB10"])
	}
}

// GB10 takes at most 0.5 of its memory; 0.7, 0.8 and 0.9 (the form's defaults) and an unset share
// (vLLM's 0.8) were refused only after the run.
func TestGB10MemoryShareIsCheckedBeforeSubmit(t *testing.T) {
	gb := mlsysGPUFor("GB10")
	if gb == nil || mlsysGPUFor("nvidia gb10") != gb || mlsysGPUFor("any") != nil || mlsysGPUFor("24Gi") != nil {
		t.Fatal("card lookup")
	}
	for _, share := range []string{"0.7", "0.8", "0.9"} {
		p := mlsysGPUProblems(gb, decodeJSON(t, `{"serving.gpu_memory_utilization": `+share+`}`))
		if len(p) != 1 || !strings.Contains(p[0]["message"].(string), "at most 0.5") || p[0]["max"] != 0.5 {
			t.Fatalf("%s: %v", share, p)
		}
	}
	if p := mlsysGPUProblems(gb, decodeJSON(t, `{}`)); len(p) != 1 || !strings.Contains(p[0]["message"].(string), "set GPU memory share to 0.5") {
		t.Fatalf("unset: %v", p)
	}
	if p := mlsysGPUProblems(gb, decodeJSON(t, `{"serving.gpu_memory_utilization": 0.5}`)); len(p) != 0 {
		t.Fatalf("0.5 is allowed: %v", p)
	}
	for _, other := range []string{"RTX 5080", "Radeon 8060S"} {
		if p := mlsysGPUProblems(mlsysGPUFor(other), decodeJSON(t, `{"serving.gpu_memory_utilization": 0.9}`)); len(p) != 0 {
			t.Fatalf("%s: %v", other, p)
		}
	}
}

func TestSandboxPlanRefusesGB10OverShareBeforeAnyGPU(t *testing.T) {
	designSandboxEnv(t)
	gb := func(overrides string) map[string]any {
		in := designInputs(t, "")
		in["gpu"] = "GB10"
		in["overrides"] = decodeJSON(t, overrides)
		return in
	}
	for _, o := range []string{`{"serving.max_concurrency": 16}`, `{"serving.gpu_memory_utilization": 0.8}`} {
		if _, err := mlsysSandboxPlan(gb(o)); err == nil || !strings.Contains(err.Error(), "GB10") {
			t.Fatalf("%s: %v", o, err)
		}
	}
	if _, err := mlsysSandboxPlan(gb(`{"serving.gpu_memory_utilization": 0.5}`)); err != nil {
		t.Fatalf("0.5 runs on a GB10: %v", err)
	}
	in := designInputs(t, "") // RTX 5080, share unset: no memory-share problem
	if _, err := mlsysSandboxPlan(in); err != nil {
		t.Fatal(err)
	}
	in["overrides"] = decodeJSON(t, `{"serving.max_concurrency": 999}`)
	if _, err := mlsysSandboxPlan(in); err == nil || err.Error() != "Max concurrency must be between 1 and 64" {
		t.Fatalf("999: %v", err)
	}
}

func TestGPUEndpointsNeedAUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for name, h := range map[string]gin.HandlerFunc{"gpus": MeMeasureGPUs, "check": MeMeasureGPUCheck} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/api/v1/me/measure/"+name, nil)
		h(c)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: code %d", name, w.Code)
		}
	}
}
