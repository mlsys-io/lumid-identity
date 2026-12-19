package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"

	"lumid_identity/internal/common"
	"lumid_identity/internal/config"
)

// testBearer mints a lum.id session JWT for user with a throwaway key ring
// (no DB: the JWT path of currentUserID never reads one).
func testBearer(t *testing.T, user string) string {
	t.Helper()
	if config.G == nil {
		config.G = &config.Config{}
		t.Cleanup(func() { config.G = nil })
	}
	if common.Keys.Active() == nil {
		cfg := &config.Config{}
		cfg.Signing.KeyDir = t.TempDir()
		if err := common.LoadKeys(cfg); err != nil {
			t.Fatalf("keys: %v", err)
		}
	}
	tok, _, _, err := common.IssueJWT(user, user+"@example.com", "user", nil)
	if err != nil {
		t.Fatalf("jwt: %v", err)
	}
	return tok
}

const chainDetailSpec = `name: stagey
title: Stagey
version: 0.1.0
modules:
  - {id: own, image: ghcr.io/a/b@sha256:1111111111111111111111111111111111111111111111111111111111111111, run: python -m x}
workflows:
  - id: prepare
    steps: {python: prepare}
  - id: score
    steps: {python: score}
  - id: pipeline
    title: Pipeline
    steps:
      workflows:
        - prepare
        - module: owner/mlsys-research.simulate
          inputs: {task: "9.2"}
        - {module: own, id: check}
        - use: score
          inputs: {days: 7}
`

// A v2 chain's stages reach the browser: GET /me/workflows/<app>:<wf> returns
// definition.engine.stages, in order, a {module: x} measure stage included.
func TestMeWorkflowDetailReturnsChainStages(t *testing.T) {
	gin.SetMode(gin.TestMode)
	home := t.TempDir()
	t.Setenv("LUMID_OPERATOR_HOME", home)
	user := "u-stages-detail"
	dir := filepath.Join(home, ".tenants", user, ".xp", "apps", "stagey")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".xpcloud.yaml"), []byte(chainDetailSpec), 0o644); err != nil {
		t.Fatal(err)
	}
	tok := testBearer(t, user)
	r := gin.New()
	r.GET("/api/v1/me/workflows/:slug", MeWorkflowDetail)

	get := func(slug string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/me/workflows/"+slug, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		var env struct {
			Data struct {
				Definition map[string]any `json:"definition"`
			} `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
			t.Fatalf("%s: body %q: %v", slug, w.Body.String(), err)
		}
		return w.Code, env.Data.Definition
	}

	code, def := get("stagey:pipeline")
	if code != 200 {
		t.Fatalf("code = %d", code)
	}
	eng := asMap(def["engine"])
	if eng["type"] != "chain" {
		t.Fatalf("engine = %v", eng)
	}
	stages := asList(eng["stages"])
	want := []map[string]any{
		{"loop": "prepare"},
		{"loop": "simulate", "module": "owner/mlsys-research.simulate", "inputs": map[string]any{"task": "9.2"}},
		{"loop": "check", "module": "own"},
		{"loop": "score", "inputs": map[string]any{"days": float64(7)}},
	}
	if len(stages) != len(want) {
		t.Fatalf("stages = %v", stages)
	}
	for i, w := range want {
		if got := asMap(stages[i]); !reflect.DeepEqual(got, w) {
			t.Errorf("stage %d = %v, want %v", i, got, w)
		}
	}

	// A workflow that is not a chain carries no stages key at all.
	code, def = get("stagey:prepare")
	if code != 200 {
		t.Fatalf("prepare: code = %d", code)
	}
	if _, has := asMap(def["engine"])["stages"]; has {
		t.Errorf("non-chain engine has stages: %v", def["engine"])
	}
}

// engine.stages decodes totally: a bare string is a stage (as the runner reads
// it), an odd entry is dropped, a non-list leaves none — and the rest of the
// loop still decodes, so no workflow vanishes from the list.
func TestChainStageListIsTolerant(t *testing.T) {
	src := `loops:
  - name: legacy
    engine:
      type: chain
      stages: [a, {loop: b, inputs: {1: x}}, 7, [nested], " "]
  - name: odd
    engine: {type: chain, stages: "not a list"}
`
	var doc struct {
		Loops []rawLoop `yaml:"loops"`
	}
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(doc.Loops) != 2 {
		t.Fatalf("loops = %v", doc.Loops)
	}
	b, err := json.Marshal(doc.Loops[0].Engine)
	if err != nil {
		t.Fatalf("a non-string key must not break JSON: %v", err)
	}
	var back struct {
		Stages []map[string]any `json:"stages"`
	}
	_ = json.Unmarshal(b, &back)
	want := []map[string]any{{"loop": "a"}, {"loop": "b", "inputs": map[string]any{"1": "x"}}}
	if !reflect.DeepEqual(back.Stages, want) {
		t.Errorf("stages = %v", back.Stages)
	}
	if doc.Loops[1].Engine.Stages != nil || doc.Loops[1].Engine.Type != "chain" {
		t.Errorf("odd = %+v", doc.Loops[1].Engine)
	}

	// JSON (manifest.json) reads the same way.
	var e rawEngine
	if err := json.Unmarshal([]byte(`{"type":"chain","stages":["a",{"loop":"b"},3]}`), &e); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual([]map[string]any(e.Stages), []map[string]any{{"loop": "a"}, {"loop": "b"}}) {
		t.Errorf("json stages = %v", e.Stages)
	}
	if err := json.Unmarshal([]byte(`{"type":"x","stages":{"a":1}}`), &e); err != nil || e.Type != "x" {
		t.Errorf("non-list stages failed the engine: %v %+v", err, e)
	}
}
