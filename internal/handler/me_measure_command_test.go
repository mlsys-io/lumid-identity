package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"gopkg.in/yaml.v3"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// ── Pure: the spec entry, the offer rule, compare, templates, agents ─────

func TestCommandModuleEntries(t *testing.T) {
	// S1's shape: executor app-command + a command name + the per_user supply.
	m, err := parseModuleEntry(map[string]any{"id": "evaluate", "executor": "app-command", "command": "evaluate",
		"inputs":  map[string]any{"agent": "the agent", "scope": "which cases"},
		"metrics": []any{map[string]any{"name": "coverage", "better": "higher"}},
		"supply":  map[string]any{"capacity": 8, "per_user": map[string]any{"running": 2, "line": 20}},
		"public":  true})
	if err != nil || m.Command != "evaluate" || m.Executor != "" || !m.Public || m.Share != "everyone" ||
		*m.Supply.Capacity != 8 || *m.Supply.Running != 2 || *m.Supply.Line != 20 ||
		m.Limits.TimeoutS != appCommandDefTimeoutS || len(m.Metrics) != 1 {
		t.Fatalf("parsed = %+v %v", m, err)
	}
	// The C6 spelling of supply, a path command, and executor alone (command = id).
	m, err = parseModuleEntry(map[string]any{"id": "propose_fix", "command": "commands/propose.py:propose",
		"inputs": map[string]any{"agent": "?"},
		"supply": map[string]any{"running": 2, "per_person_running": 1, "per_person_day": 20},
		"limits": map[string]any{"timeout_s": 20000}})
	if err != nil || *m.Supply.Capacity != 2 || *m.Supply.Running != 1 || *m.Supply.Daily != 20 ||
		m.Limits.TimeoutS != appCommandMaxTimeoutS || len(m.Notes) != 1 {
		t.Fatalf("parsed = %+v %v", m, err)
	}
	if m, err = parseModuleEntry(map[string]any{"id": "evaluate", "executor": "app-command",
		"inputs": map[string]any{"agent": "?"}}); err != nil ||
		m.Command != "evaluate" {
		t.Fatalf("executor alone: %+v %v", m, err)
	}
	for words, e := range map[string]map[string]any{
		"no image or run":          {"id": "x", "command": "x", "image": "a@sha256:" + strings.Repeat("0", 64)},
		"its executor is":          {"id": "x", "command": "x", "executor": "lqt-backtest"},
		"no leading /":             {"id": "x", "command": "/etc/passwd.py"},
		"must name one":            {"id": "x", "command": "../other/x.py"},
		"not a command service":    {"id": "x", "command": "x", "limits": map[string]any{"cpu": 4}, "inputs": map[string]any{"a": "?"}},
		"setup.colour is not one":  {"id": "x", "command": "x", "inputs": map[string]any{"a": "?"}, "setup": map[string]any{"colour": 1}},
		"supply.weekly is not":     {"id": "x", "command": "x", "supply": map[string]any{"weekly": 1}},
		"command is empty":         {"id": "x", "command": ""},
		"share is everyone or you": {"id": "x", "command": "x", "share": "all", "inputs": map[string]any{"a": "?"}},
		// Only declared inputs cross, so a command that declares none is not a service.
		"declares its inputs": {"id": "x", "command": "x"},
	} {
		if _, err := parseModuleEntry(e); err == nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%v: err = %v, want %q", e, err, words)
		}
	}
	// The listing shows it as a service on app-command, with no image.
	item := moduleListItem("mbb-consultant.evaluate", appModule{ID: "evaluate", Command: "evaluate",
		AppVersion: "0.10.14", Limits: moduleLimits{TimeoutS: 1800}})
	if item["executor"] != appCommandExecutor || item["kind"] != "service" || item["image"] != nil {
		t.Fatalf("listing = %v", item)
	}
}

func TestCommandOfferPublicOnlyFromAnAdmin(t *testing.T) {
	o := appOffer{ID: "evaluate", Title: "Evaluate an analyst", Executor: "app-command", Command: "evaluate",
		Inputs: map[string]string{"agent": "the agent"},
		Supply: map[string]any{"capacity": 8, "per_user": map[string]any{"running": 2, "line": 20}}}
	// Anyone's app may offer a command to its own workflows (onboarding v0.2's graders)…
	if id, _, _, why := offerRow("u-1", "onboarding", o, false, nil); why != "" || id != "onboarding.evaluate" {
		t.Fatalf("a non-admin's own-app command offer: %q %q", id, why)
	}
	// …but only an admin's may offer it to other apps.
	o.Public = true
	if _, _, _, why := offerRow("u-1", "mbb-consultant", o, false, nil); !strings.Contains(why, "only apps Lumid publishes") {
		t.Fatalf("a non-admin's public command offer: %q", why)
	}
	o.Public = false
	id, words, supply, why := offerRow("u-1", "mbb-consultant", o, true, nil)
	if why != "" || id != "mbb-consultant.evaluate" || words["executor"] != appCommandExecutor ||
		supply["capacity"] != 8 || supply["per_user_running"] != 2 || supply["per_user_line"] != 20 {
		t.Fatalf("admin offer = %q %v %v %q", id, words, supply, why)
	}
	o.Executor = ""
	o.Supply = nil
	if _, _, supply, why = offerRow("u-1", "mbb-consultant", o, true, nil); why != "" || supply["capacity"] != 2 {
		t.Fatalf("default supply = %v %q", supply, why)
	}
	o.Inputs = nil
	if _, _, _, why = offerRow("u-1", "mbb-consultant", o, true, nil); !strings.Contains(why, "declares its inputs") {
		t.Fatalf("an offer with no inputs: %q", why)
	}
}

func TestCommandPlanKeysVersionCommandAndInputs(t *testing.T) {
	o := commandOffer{Service: models.ServiceCatalog{ID: "mbb-consultant.evaluate", Title: "Evaluate", OwnerSub: "own"},
		App: "mbb-consultant", ID: "evaluate", Module: appModule{ID: "evaluate", Command: "evaluate",
			AppVersion: "0.10.14", Inputs: map[string]string{"agent": "", "scope": ""}, Limits: moduleLimits{TimeoutS: 900}},
		Bundle: "aaaa1111bbbb2222"}
	pa, err := commandPlan(o, decodeInputs(t, `{"agent":{"prompt":"p"},"scope":{"split":"first","n":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := commandPlan(o, decodeInputs(t, `{"scope":{"n":2,"split":"first"},"agent":{"prompt":"p"}}`))
	key := func(p measurePlan) string { return measureKey(appCommandExecutor, p.version, p.keyed()) }
	if key(pa) != key(pb) || pa.command == nil || pa.command.TimeoutS != 900 || pa.version != "mbb-consultant@0.10.14" ||
		pa.command.Bundle != "aaaa1111bbbb2222" {
		t.Fatalf("plans = %+v %+v", pa, pb)
	}
	// Edited code published under the same `version:` is another bundle: a new key.
	ob := o
	ob.Bundle = "cccc3333dddd4444"
	pbun, _ := commandPlan(ob, decodeInputs(t, `{"agent":{"prompt":"p"},"scope":{"split":"first","n":2}}`))
	if key(pbun) == key(pa) {
		t.Fatal("a new bundle with the same version reused the old bundle's result")
	}
	// No declared inputs, no call.
	on := o
	on.Module.Inputs = nil
	if _, err := commandPlan(on, decodeInputs(t, `{}`)); err == nil || !strings.Contains(err.Error(), "declares no inputs") {
		t.Fatalf("no inputs declared: %v", err)
	}
	o.Module.AppVersion = "0.10.15"
	pc, _ := commandPlan(o, decodeInputs(t, `{"agent":{"prompt":"p"},"scope":{"split":"first","n":2}}`))
	if key(pc) == key(pa) {
		t.Fatal("a new app version reused the old version's result")
	}
	if _, err := commandPlan(o, decodeInputs(t, `{"agent":{},"holdout_text":"x"}`)); err == nil ||
		!strings.Contains(err.Error(), "not holdout_text") {
		t.Fatalf("an undeclared input: %v", err)
	}
}

func cmpItems(scores map[string]float64, judge string) []map[string]any {
	var out []map[string]any
	for id, s := range scores {
		out = append(out, map[string]any{"id": id, "case": strings.SplitN(id, "/", 2)[0], "score": s,
			"type": "framework", "judge": judge})
	}
	return out
}

func TestPairedCompareBootstrapsByCase(t *testing.T) {
	a, b := map[string]float64{}, map[string]float64{}
	for c := 1; c <= 6; c++ {
		for q := 1; q <= 2; q++ {
			id := fmt.Sprintf("c%d/q%d", c, q)
			a[id] = 0.5
			b[id] = 0.5 + 0.1*float64(c%3) // +0, +0.1, +0.2 by case
		}
	}
	b["c9/q1"] = 1 // only in b
	out := pairedCompare(cmpItems(a, "j"), cmpItems(b, "j"), 1)
	if out["n_pairs"] != 12 || out["cases"] != 6 || out["only_b"] != 1 || out["wins"] != 8 || out["ties"] != 4 ||
		out["losses"] != 0 || out["paired_delta"] != 0.1 {
		t.Fatalf("compare = %v", out)
	}
	lo, hi := out["ci_low"].(float64), out["ci_high"].(float64)
	if !(lo <= 0.1 && hi >= 0.1 && lo >= 0 && hi <= 0.2) {
		t.Fatalf("interval = [%v, %v]", lo, hi)
	}
	again := pairedCompare(cmpItems(a, "j"), cmpItems(b, "j"), 1)
	if again["ci_low"] != lo || again["ci_high"] != hi {
		t.Fatal("the fixed seed did not give the same interval")
	}
	few := pairedCompare(cmpItems(map[string]float64{"c1/q1": 0.2}, "j"), cmpItems(map[string]float64{"c1/q1": 0.4}, "j"), 1)
	if few["ci_withheld"] != true || few["ci_low"] != nil || few["paired_delta"] != 0.2 {
		t.Fatalf("one case = %v", few)
	}
}

func TestJudgeIsModelAndRubric(t *testing.T) {
	j := func(model, sha string, panel int, extra map[string]any) judgeID {
		m := map[string]any{"model": model, "panel": panel}
		if sha != "" {
			m["prompt_sha"] = sha
		}
		for k, v := range extra {
			m[k] = v
		}
		return judgeOf(m, nil)
	}
	// prompt_sha (+ model) is the judge; run-specific fields never matter.
	a := j("claude-sonnet-4-6", "3f9a00112233", 1, map[string]any{"calls": 40, "cost_usd": 0.3, "at": "t1"})
	b := j("claude-sonnet-4-6", "3f9a00112233", 3, map[string]any{"calls": 12, "cost_usd": 0.1, "at": "t2"})
	if !sameJudge(a, b) || !strings.Contains(a.Words, "judge 3f9a0011") {
		t.Fatalf("same rubric, other run fields: %+v %+v", a, b)
	}
	if sameJudge(a, j("claude-sonnet-4-6", "77aa00112233", 1, nil)) {
		t.Fatal("another rubric compared")
	}
	if sameJudge(a, j("claude-haiku-4-5", "3f9a00112233", 1, nil)) {
		t.Fatal("another model compared")
	}
	// One with a prompt_sha and one without: different judges.
	if sameJudge(a, j("claude-sonnet-4-6", "", 1, nil)) {
		t.Fatal("a run with no prompt_sha compared with one that has it")
	}
	// Neither has one: model + panel, and nothing else.
	n1 := j("claude-sonnet-4-6", "", 1, map[string]any{"calls": 3})
	if !sameJudge(n1, j("claude-sonnet-4-6", "", 1, map[string]any{"calls": 9})) ||
		sameJudge(n1, j("claude-sonnet-4-6", "", 3, nil)) {
		t.Fatal("no prompt_sha: model + panel decide")
	}
	// From item labels: the model, and the sha after "judge" (a prefix of the full one).
	fl := judgeOf(nil, cmpItems(map[string]float64{"c1/q1": 1}, "claude-sonnet-4-6 · judge 3f9a0011"))
	if fl.Model != "claude-sonnet-4-6" || fl.Sha != "3f9a0011" || !sameJudge(fl, a) ||
		sameJudge(fl, j("claude-sonnet-4-6", "77aa00112233", 1, nil)) {
		t.Fatalf("label judge %+v vs %+v", fl, a)
	}
	mixed := judgeOf(nil, append(cmpItems(map[string]float64{"c1/q1": 1}, "claude-sonnet-4-6 · judge 3f9a0011"),
		cmpItems(map[string]float64{"c1/q2": 1}, "claude-sonnet-4-6 · judge 77aa0011")...))
	if !mixed.Mixed || sameJudge(mixed, fl) {
		t.Fatalf("mixed labels = %+v", mixed)
	}
	if none := judgeOf(nil, cmpItems(map[string]float64{"c1/q1": 1}, "")); none.fingerprint() != "" ||
		!sameJudge(none, judgeOf(nil, nil)) {
		t.Fatalf("no judge = %+v", none)
	}
}

func specDoc(t *testing.T, src string) map[string]any {
	t.Helper()
	var d map[string]any
	if err := yaml.Unmarshal([]byte(src), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSpecAgentsAndTemplatesAreCheckedOnSave(t *testing.T) {
	good := `
version: 0.10.14
agents:
  analyst:
    title: My analyst
    model: claude-sonnet-4-6
    prompt: agents/analyst/prompt.md
    cards: [agents/analyst/cards/structure.md, agents/analyst/cards/numbers.md]
    version: 1
modules:
  - {id: evaluate, executor: app-command, command: evaluate, public: true, inputs: {agent: the agent},
     supply: {capacity: 8, per_user: {running: 2, line: 20}}}
templates:
  - id: analyst-agent
    title: Analyst agent on MBB cases
    about: Build an analyst and grade it on MBB's cases.
    dir: templates/analyst-agent
    data: {dataset: mbb-casebook-cases}
    fields:
      - {name: agents.analyst.title, label: Agent name, default: My analyst}
      - {name: agents.analyst.model, label: Model, default: claude-sonnet-4-6, choices: [claude-sonnet-4-6]}
`
	if err := specV2ChainError(specDoc(t, good)); err != nil {
		t.Fatalf("good spec: %v", err)
	}
	for words, src := range map[string]string{
		"model is required":                "agents: {a: {prompt: p.md}}",
		"is not one the pooled model line": "agents: {a: {model: qwen3, prompt: p.md}}",
		"prompt is required":               "agents: {a: {model: claude-sonnet-4-6}}",
		"must be a path inside the app":    "agents: {a: {model: claude-sonnet-4-6, prompt: ../x.md}}",
		"listed twice":                     "agents: {a: {model: claude-sonnet-4-6, prompt: p.md, cards: [c.md, c.md]}}",
		"version is a whole number":        "agents: {a: {model: claude-sonnet-4-6, prompt: p.md, version: 0}}",
		"its id must be a short slug":      "agents: {My Agent: {model: claude-sonnet-4-6, prompt: p.md}}",
		"agents is a mapping":              "agents: [a]",
		"a title of 1 to 120":              "templates: [{id: t}]",
		"dir \"/abs\" must be a folder":    "templates: [{id: t, title: T, dir: /abs}]",
		"must be a spec key path":          "templates: [{id: t, title: T, fields: [{name: 'a b'}]}]",
		"choices is a list":                "templates: [{id: t, title: T, fields: [{name: a, choices: []}]}]",
		"declared twice":                   "templates: [{id: t, title: T}, {id: t, title: U}]",
		"command \"../x.py\" must name":    "modules: [{id: x, command: ../x.py}]",
	} {
		if err := specV2ChainError(specDoc(t, src)); err == nil || !strings.Contains(err.Error(), words) {
			t.Errorf("%q: err = %v, want %q", src, err, words)
		}
	}
}

func TestNewAppTemplateFieldsAreChecked(t *testing.T) {
	prev := publishedTemplates
	t.Cleanup(func() { publishedTemplates = prev })
	ts, err := specTemplates(specDoc(t, `
templates:
  - id: analyst-agent
    title: Analyst agent on MBB cases
    dir: templates/analyst-agent
    fields:
      - {name: agents.analyst.title, label: Agent name, default: My analyst}
      - {name: agents.analyst.model, label: Model, default: claude-sonnet-4-6, choices: [claude-sonnet-4-6, claude-haiku-4-5]}
      - {name: data.cases, label: Cases}
`))
	if err != nil {
		t.Fatal(err)
	}
	publishedTemplates = func() ([]publishedTemplate, gin.H) {
		return []publishedTemplate{{appTemplate: ts[0], App: "mbb-consultant", Owner: "admin-sub"}}, gin.H{}
	}
	body := func(src string) newAppTemplateBody {
		var b newAppTemplateBody
		if err := json.Unmarshal([]byte(src), &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	got, _, why := templateIntentFields(body(`{"template":{"app":"mbb-consultant","id":"analyst-agent"},
		"fields":{"agents.analyst.title":"  Ana  ","agents.analyst.model":"claude-haiku-4-5"}}`))
	tm, _ := got["template"].(map[string]any)
	fields, _ := got["fields"].(map[string]any)
	if why != "" || tm["owner"] != "admin-sub" || tm["id"] != "analyst-agent" || fields["agents.analyst.title"] != "Ana" ||
		fields["agents.analyst.model"] != "claude-haiku-4-5" || len(fields) != 2 {
		t.Fatalf("intent fields = %v %q", got, why)
	}
	got, _, _ = templateIntentFields(body(`{"template":{"app":"mbb-consultant","id":"analyst-agent"}}`))
	if f, _ := got["fields"].(map[string]any); f["agents.analyst.model"] != "claude-sonnet-4-6" || f["agents.analyst.title"] != "My analyst" {
		t.Fatalf("defaults = %v", got)
	}
	for words, src := range map[string]string{
		"is one of":                  `{"template":{"app":"mbb-consultant","id":"analyst-agent"},"fields":{"agents.analyst.model":"qwen3"}}`,
		"asks for no field":          `{"template":{"app":"mbb-consultant","id":"analyst-agent"},"fields":{"agents.analyst.prompt":"x"}}`,
		"plain text":                 `{"template":{"app":"mbb-consultant","id":"analyst-agent"},"fields":{"data.cases":{"a":1}}}`,
		"there is no template":       `{"template":{"app":"mbb-consultant","id":"nope"}}`,
		"only when the app starts":   `{"fields":{"a":1}}`,
		"there is no template other": `{"template":{"app":"mbb-consultant","id":"analyst-agent","owner":"someone"}}`,
	} {
		if _, _, why := templateIntentFields(body(src)); why == "" || !strings.Contains(why, strings.TrimSuffix(words, " other")) {
			t.Errorf("%s: why = %q, want %q", src, why, words)
		}
	}
	// The listing returns each template as declared, plus app and owner.
	l := publishedTemplate{appTemplate: ts[0], App: "mbb-consultant", Owner: "admin-sub"}.listing()
	if l["dir"] != "templates/analyst-agent" || l["app"] != "mbb-consultant" || l["owner"] != "admin-sub" || l["fields"] == nil {
		t.Fatalf("listing = %v", l)
	}
}

func TestCommandProgressFoldsIntoItsStep(t *testing.T) {
	p := map[string]any{"done": 3.0, "total": 8.0, "unit": "questions", "at": 200.0}
	steps := []any{map[string]any{"id": "prep", "status": "running"},
		map[string]any{"id": "grade", "status": "running", "service": "owner/mbb-consultant.evaluate"}}
	foldCommandProgress(steps, map[string]map[string]any{"mbb-consultant.evaluate": p})
	if steps[1].(map[string]any)["progress"] == nil || steps[0].(map[string]any)["progress"] != nil {
		t.Fatalf("by service: %v", steps)
	}
	// The step named for it; a newer own progress is kept.
	own := map[string]any{"done": 5.0, "at": 300.0}
	steps = []any{map[string]any{"id": "evaluate", "status": "running", "progress": own}}
	foldCommandProgress(steps, map[string]map[string]any{"mbb-consultant.evaluate": p})
	if steps[0].(map[string]any)["progress"].(map[string]any)["done"] != 5.0 {
		t.Fatalf("newer own progress replaced: %v", steps)
	}
	// The only running step, when nothing names it.
	steps = []any{map[string]any{"id": "x", "status": "running"}, map[string]any{"id": "y", "status": "done"}}
	foldCommandProgress(steps, map[string]map[string]any{"mbb-consultant.evaluate": p})
	if steps[0].(map[string]any)["progress"] == nil {
		t.Fatalf("only running step: %v", steps)
	}
}

func TestItemsJSONLAndSpillLimits(t *testing.T) {
	list, why := parseItemsJSONL("{\"id\":\"c1/q1\",\"score\":1}\n\n{\"id\":\"c1/q2\",\"score\":0.5}\n")
	if why != "" || len(list) != 2 {
		t.Fatalf("jsonl = %v %q", list, why)
	}
	if _, why := parseItemsJSONL("{\"id\":1}\nnot json\n"); !strings.Contains(why, "line 2") {
		t.Fatalf("bad line: %q", why)
	}
}

// ── DB-backed: the whole command service ─────────────────────────────────

const cmdTestSpec = `
name: %s
version: 0.10.14
modules:
  - id: evaluate
    title: Evaluate an analyst
    executor: app-command
    command: evaluate
    inputs: {agent: "the agent", scope: "which cases"}
    metrics: [{name: coverage, better: higher}]
    supply: {capacity: 4, per_user: {running: 1}}
    public: true
`

const cmdTestBundle = "0123456789abcdef0123456789abcdef01234567"

// cmdTestOffer registers app's evaluate offer (owner admin unless admin=false)
// and serves its spec without xp.io.
func cmdTestOffer(t *testing.T, owner, app string, supply map[string]any, admin bool) {
	t.Helper()
	role := "user"
	if admin {
		role = "admin"
	}
	common.DB.Exec("UPDATE users SET role = ? WHERE id = ?", role, owner)
	spec := []byte(fmt.Sprintf(cmdTestSpec, app))
	prevSrc := moduleSpecSource
	moduleSpecSource = func(sub, o, a string) ([]byte, bool) {
		if a == app {
			return spec, true
		}
		return prevSrc(sub, o, a)
	}
	prevBundle := commandBundleOf
	commandBundleOf = func(o, a string) (string, error) {
		if a == app {
			return cmdTestBundle, nil
		}
		return prevBundle(o, a)
	}
	prevIdx := publicModules
	publicModules = &publicModuleIndex{builtAt: time.Now(), triedAt: time.Now(), apps: map[string]publicApp{},
		byName: map[string]publicModule{}}
	if supply == nil {
		supply = map[string]any{"capacity": 4, "per_user": map[string]any{"running": 1}}
	}
	res, err := registerOffers(common.DB, owner, app, []appOffer{{ID: "evaluate", Title: "Evaluate an analyst",
		Executor: "app-command", Command: "evaluate", Supply: supply, Public: true,
		Inputs: map[string]string{"agent": "the agent", "scope": "which cases"}}}, true)
	if err != nil || len(res.Registered) != 1 {
		t.Fatalf("offer: %+v %v", res, err)
	}
	t.Cleanup(func() {
		moduleSpecSource, publicModules, commandBundleOf = prevSrc, prevIdx, prevBundle
		common.DB.Where("id = ?", app+".evaluate").Delete(&models.ServiceCatalog{})
		common.DB.Where("action = ?", serviceCommandAction).Delete(&models.MeAppIntent{})
		serviceCatalogCache.drop()
	})
}

func cmdRouter() *gin.Engine {
	r := measureRouter()
	r.GET("/api/v1/me/runs/measurements", MeRunMeasurements)
	r.GET("/api/v1/me/runs/items", MeRunItems)
	r.GET("/api/v1/me/apps/:app/compare", MeAppCompare)
	r.POST("/api/v1/internal/me-intents/claim", InternalMeIntentsClaim)
	r.POST("/api/v1/internal/me-intents/:id/result", InternalMeIntentResult)
	r.POST("/api/v1/internal/me-intents/:id/alive", InternalMeIntentAlive)
	r.POST("/api/v1/me/apps/:app/versions/keep", MeVersionKeep)
	r.POST("/api/v1/me/apps/:app/agents/:agent/keep", MeAgentKeep)
	r.POST("/api/v1/internal/service-commands/progress", InternalServiceCommandProgress)
	return r
}

func cmdCall(t *testing.T, method, path, body, tok string) (int, map[string]any, string) {
	t.Helper()
	w := fleetServe(t, cmdRouter(), method, path, body, tok)
	var env map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data, _ := env["data"].(map[string]any)
	msg, _ := env["message"].(string)
	return w.Code, data, msg
}

func cmdBody(app, inputs, runID string) string {
	return `{"instrument":"` + app + `.evaluate","app":"my-lab","workflow":"evaluate","run_id":"` + runID +
		`","inputs":` + inputs + `}`
}

// claimCommand claims intents until it finds the service_command for key.
func claimCommand(t *testing.T, key string) (string, map[string]any) {
	t.Helper()
	for range 5 {
		_, data, _ := cmdCall(t, "POST", "/api/v1/internal/me-intents/claim", "{}", "")
		list, _ := data["intents"].([]any)
		for _, x := range list {
			in, _ := x.(map[string]any)
			p, _ := in["payload"].(map[string]any)
			if in["action"] == serviceCommandAction && p["measurement"] == key {
				return in["intent_id"].(string), p
			}
		}
		if len(list) == 0 {
			break
		}
	}
	t.Fatalf("no service_command intent claimed for %s", key)
	return "", nil
}

func TestCommandServiceEndToEnd(t *testing.T) {
	_, ownerTok, callerTok := fleetTestSetup(t)
	owner, caller := subOf(t, ownerTok), subOf(t, callerTok)
	measureCleanup(t, owner, caller)
	withMiniRedis(t)
	app := fmt.Sprintf("r12cmd%d", time.Now().UnixNano()%1_000_000)
	cmdTestOffer(t, owner, app, nil, true)
	pool := &fakePool{model: "claude-sonnet-4-6"}
	srv := httptest.NewServer(http.HandlerFunc(pool.handler))
	defer srv.Close()
	t.Setenv("MEASURE_LLM_PROXY_URL", srv.URL)

	run := "scheduled:my-lab:evaluate:20261214T010203Z"
	inputs := `{"agent":{"prompt":"You are an analyst ` + t.Name() + `"},"scope":{"split":"first","n":2}}`
	code, first, msg := cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, inputs, run), callerTok)
	if code != http.StatusAccepted || first["status"] != "running" || first["instrument"] != app+".evaluate" {
		t.Fatalf("first = %d %v %s", code, first, msg)
	}
	key := first["key"].(string)
	var row models.MeasureResult
	common.DB.First(&row, "mkey = ?", key)
	if row.Executor != appCommandExecutor || row.Service != app+".evaluate" || row.AdmittedAt == nil ||
		!strings.HasPrefix(row.ExecutorRef, "intent:") {
		t.Fatalf("row = %+v", row)
	}

	// The scheduler claims it: the job, and the CALLER's bearer minted now.
	intentID, p := claimCommand(t, key)
	if p["command"] != "evaluate" || p["owner_sub"] != owner || p["app"] != app || p["caller_sub"] != caller ||
		p["caller_app"] != "my-lab" || p["run_id"] != run || p["llm_run_id"] != "cmd:"+key || p["version"] != "0.10.14" ||
		p["bundle"] != cmdTestBundle {
		t.Fatalf("payload = %v", p)
	}
	if in, _ := p["inputs"].(map[string]any); in["scope"] == nil {
		t.Fatalf("inputs = %v", p["inputs"])
	}
	bearer, _ := p["bearer"].(string)
	cl, err := common.VerifyJWTFor(bearer, appCommandBearerAudience)
	if err != nil || cl.Subject != caller || cl.RunID != "cmd:"+key || cl.App != "my-lab" || cl.Loop != "evaluate" {
		t.Fatalf("bearer claims = %+v %v", cl, err)
	}
	if _, err := common.VerifyJWTFor(bearer, common.IdentityAudiences...); err == nil {
		t.Fatal("the command's bearer works beyond the measure routes")
	}
	if code, _, _ := cmdCall(t, "GET", "/api/v1/me/runs/measurements?run_id="+run, "", bearer); code != http.StatusUnauthorized {
		t.Fatalf("the command's bearer read the caller's run page: %d", code)
	}
	// It lives timeout_s (1800 by default) + LumidOS's memory wait (480 s) +
	// 10 min, timeout_s never counted past 4 h.
	exp, _ := time.Parse(time.RFC3339, fmt.Sprint(p["bearer_expires_at"]))
	if d := time.Until(exp); d < 2870*time.Second || d > 2890*time.Second {
		t.Fatalf("bearer lives %v, want 48 min", d)
	}
	long := map[string]any{"measurement": key, "timeout_s": 99999}
	attachServiceCommandBearer(caller, long)
	exp, _ = time.Parse(time.RFC3339, fmt.Sprint(long["bearer_expires_at"]))
	if d := time.Until(exp); d < 4*time.Hour+17*time.Minute || d > 4*time.Hour+19*time.Minute {
		t.Fatalf("a long command's bearer lives %v, want 4 h 18 min", d)
	}
	var stored models.MeAppIntent
	common.DB.First(&stored, "id = ?", intentID)
	if stored.Bearer != "" || strings.Contains(stored.Payload, bearer) {
		t.Fatal("the caller's bearer was stored")
	}

	// The command calls the pooled model with it: charged to the caller, under
	// the caller's app and the command's run id, whatever its body says.
	llm := `{"instrument":"pooled-llm","app":"someone-else","run_id":"scheduled:x:y:z","inputs":{"model":"claude-sonnet-4-6",` +
		`"messages":[{"role":"user","content":"Answer ` + t.Name() + `"}],"max_tokens":300}}`
	code, lr, msg := cmdCall(t, "POST", "/api/v1/me/measure", llm, bearer)
	if code != http.StatusAccepted {
		t.Fatalf("model call = %d %v %s", code, lr, msg)
	}
	for i := 0; i < 50 && lr["status"] != "succeeded"; i++ {
		time.Sleep(20 * time.Millisecond)
		_, lr, _ = cmdCall(t, "GET", "/api/v1/me/measure/"+lr["key"].(string), "", bearer)
	}
	var req models.MeasureRequest
	common.DB.Where("mkey = ?", lr["key"]).First(&req)
	if req.UserSub != caller || req.App != "my-lab" || req.RunID != "cmd:"+key {
		t.Fatalf("model call labels = %+v", req)
	}
	// While its measurement is open, the alive ping says nothing about stopping.
	if code, d, _ := cmdCall(t, "POST", "/api/v1/internal/me-intents/"+intentID+"/alive", "{}", ""); code != 200 ||
		d["cancel"] != nil {
		t.Fatalf("alive while open = %d %v", code, d)
	}
	// It may not start another command service.
	if code, _, msg := cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, `{"agent":{}}`, run), bearer); code != http.StatusForbidden ||
		!strings.Contains(msg, "cannot start another command service") {
		t.Fatalf("nested command = %d %s", code, msg)
	}
	// The command says how far it is; unknown keys are 404, never an error to it.
	prog := `{"measurement":"` + key + `","intent_id":"` + intentID + `","progress":{"done":14,"total":36,"unit":"questions"}}`
	if code, d, msg := cmdCall(t, "POST", "/api/v1/internal/service-commands/progress", prog, ""); code != 200 || d["kept"] != true {
		t.Fatalf("progress = %d %v %s", code, d, msg)
	}
	if code, _, _ := cmdCall(t, "POST", "/api/v1/internal/service-commands/progress",
		strings.Replace(prog, key, strings.Repeat("0", 64), 1), ""); code != http.StatusNotFound {
		t.Fatalf("unknown key = %d", code)
	}
	// The caller's run is on its evaluate step (LumidOS's step snapshot, #294).
	snap, _ := json.Marshal(map[string]any{"steps": []any{map[string]any{"id": "agent", "status": "done"},
		map[string]any{"id": "evaluate", "status": "running", "service": app + ".evaluate"}}, "current": "evaluate"})
	common.Redis.HSet(context.Background(), runProgressKey(caller, "my-lab", "evaluate"), "20261214T010203Z", string(snap))
	// While it runs, the run page shows its progress and what its model calls cost so far.
	_, rm, _ := cmdCall(t, "GET", "/api/v1/me/runs/measurements?run_id="+run, "", callerTok)
	items, _ := rm["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("run measurements = %v", rm)
	}
	if e := items[0].(map[string]any); !strings.Contains(fmt.Sprint(e["where"]), "Command service") ||
		e["llm_so_far"].(map[string]any)["calls"] != 1.0 || e["progress"].(map[string]any)["done"] != 14.0 {
		t.Fatalf("running row = %v", e)
	}
	steps, _ := rm["steps"].([]any)
	if len(steps) != 2 || steps[1].(map[string]any)["progress"].(map[string]any)["unit"] != "questions" ||
		steps[0].(map[string]any)["progress"] != nil {
		t.Fatalf("steps = %v", rm["steps"])
	}

	// The scheduler posts the result: the measurement settles with its cost.
	result := `{"ok":true,"metrics":{"coverage":0.625,"questions":2,"label":"not a number"},"outputs":{` +
		`"items":[{"id":"c1/q1","case":"c1","q":"q1","type":"framework","score":0.75,"judge":"claude-sonnet-4-6 · judge 3f9a0011"},` +
		`{"id":"c1/q2","case":"c1","q":"q2","type":"quantitative","score":0.5,"judge":"claude-sonnet-4-6 · judge 3f9a0011"}],` +
		`"patterns":[{"id":"p1","words":"missed the profit equation","items":["c1/q2"],"cases":1}],` +
		`"judge":{"model":"claude-sonnet-4-6","prompt_sha":"3f9a00112233","panel":1}}}`
	if code, _, msg := cmdCall(t, "POST", "/api/v1/internal/me-intents/"+intentID+"/result", result, ""); code != 200 {
		t.Fatalf("result = %d %s", code, msg)
	}
	if code, _, _ := cmdCall(t, "POST", "/api/v1/internal/service-commands/progress", prog, ""); code != http.StatusConflict {
		t.Fatalf("progress after settling = %d", code)
	}
	// Settled, its bearer spends nothing more as the caller.
	if code, _, msg := cmdCall(t, "POST", "/api/v1/me/measure", llm, bearer); code != http.StatusConflict ||
		!strings.Contains(msg, "already ended") {
		t.Fatalf("model call after settling = %d %s", code, msg)
	}
	code, got, _ := cmdCall(t, "GET", "/api/v1/me/measure/"+key, "", callerTok)
	res, _ := got["result"].(map[string]any)
	value, _ := res["value"].(map[string]any)
	usage, _ := res["usage"].(map[string]any)
	if code != 200 || got["status"] != "succeeded" || value["coverage"] != 0.625 || value["label"] != nil ||
		value["patterns"] == nil || usage["cost_usd"] != 0.006 || usage["llm_calls"] != 1.0 || got["version_label"] != "0.10.14" {
		t.Fatalf("settled = %d %v", code, got)
	}
	// Its cost is the caller's model calls, counted once.
	if s := usageSpent(caller, "my-lab", "", time.Time{}); s.USD != 0.006 {
		t.Fatalf("caller spent %v, want 0.006 (no double count)", s.USD)
	}

	// The same request again, by someone else: reused, free, no new job.
	code, again, _ := cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, inputs, "scheduled:other:evaluate:20261214T020000Z"), ownerTok)
	ares, _ := again["result"].(map[string]any)
	au, _ := ares["usage"].(map[string]any)
	if code != 200 || ares["reused"] != true || au["cost_usd"] != 0.0 || au["saved_cost_usd"] != 0.006 {
		t.Fatalf("reuse = %d %v", code, again)
	}
	var n int64
	common.DB.Model(&models.MeAppIntent{}).Where("action = ? AND payload LIKE ?", serviceCommandAction, "%"+key+"%").Count(&n)
	if n != 1 {
		t.Fatalf("%d jobs for one measurement", n)
	}

	// The run's items, for its owner only.
	code, it, msg := cmdCall(t, "GET", "/api/v1/me/runs/items?app=my-lab&loop=evaluate&run=20261214T010203Z", "", callerTok)
	if code != 200 || it["count"] != 2.0 || it["source"] != "measurement" || it["judge"] == nil || it["cost_usd"] != 0.006 {
		t.Fatalf("items = %d %v %s", code, it, msg)
	}
	if code, _, _ := cmdCall(t, "GET", "/api/v1/me/runs/items?run_id="+run, "", ownerTok); code != http.StatusNotFound {
		t.Fatalf("another person's run items: %d", code)
	}
}

func TestCommandServiceRefusalsAndCaps(t *testing.T) {
	_, ownerTok, callerTok := fleetTestSetup(t)
	owner, caller := subOf(t, ownerTok), subOf(t, callerTok)
	measureCleanup(t, owner, caller)
	app := fmt.Sprintf("r12cap%d", time.Now().UnixNano()%1_000_000)
	cmdTestOffer(t, owner, app, map[string]any{"running": 4, "per_person_running": 1, "per_person_day": 2}, true)
	run := "scheduled:my-lab:evaluate:20261214T030000Z"
	in := func(n int) string { return fmt.Sprintf(`{"agent":{"prompt":"%s %d"}}`, t.Name(), n) }

	// One running per person: the second waits in line, held by its own quota.
	code, a, _ := cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, in(1), run), callerTok)
	if code != http.StatusAccepted || a["status"] != "running" {
		t.Fatalf("first = %d %v", code, a)
	}
	code, b, _ := cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, in(2), run), callerTok)
	line, _ := b["line"].(map[string]any)
	if code != http.StatusAccepted || b["status"] != "queued" || line["held"] != "your_quota" || line["position"] != 1.0 {
		t.Fatalf("second = %d %v", code, b)
	}
	// Two a day: the third is refused at the door, in words.
	code, c, msg := cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, in(3), run), callerTok)
	if code != http.StatusTooManyRequests || !strings.Contains(msg, "today's 2") {
		t.Fatalf("third = %d %v %s", code, c, msg)
	}
	// Inputs are only the declared names.
	if code, _, msg := cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, `{"agent":{},"holdout":true}`, run), callerTok); code != 400 ||
		!strings.Contains(msg, "not holdout") {
		t.Fatalf("undeclared input = %d %s", code, msg)
	}
	// A cancelled command is never started: its job fails at the next claim.
	if code, _, msg := cmdCall(t, "POST", "/api/v1/me/services/cancel", `{"key":"`+a["key"].(string)+`"}`, callerTok); code != 200 {
		t.Fatalf("cancel = %d %s", code, msg)
	}
	var job models.MeAppIntent
	common.DB.Where("action = ? AND payload LIKE ?", serviceCommandAction, "%"+a["key"].(string)+"%").First(&job)
	if job.Status != "failed" {
		t.Fatalf("cancelled job = %s", job.Status)
	}

	// An app whose owner is not an admin serves only its own app's workflows, in words.
	common.DB.Exec("UPDATE users SET role = 'user' WHERE id = ?", owner)
	code, _, msg = cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, in(4), run), callerTok)
	if code != http.StatusForbidden || !strings.Contains(msg, "works only inside the "+app+" app") {
		t.Fatalf("non-admin offer from another app = %d %s", code, msg)
	}
	own := strings.Replace(cmdBody(app, in(5), run), `"app":"my-lab"`, `"app":"`+app+`"`, 1)
	// The same app name is not enough: offer ids carry no owner, so someone who registered this name first
	// must not run their code for a caller whose app came from elsewhere (review of #364, 12-19).
	if code, _, msg = cmdCall(t, "POST", "/api/v1/me/measure", own, callerTok); code != http.StatusForbidden ||
		!strings.Contains(msg, "offered by another owner's app called "+app) {
		t.Fatalf("non-admin offer, caller's app not installed from its owner = %d %s", code, msg)
	}
	inst := models.MeAppIntent{ID: fmt.Sprintf("i-cmd-from-%d", time.Now().UnixNano()), UserSub: caller,
		Action: "install", Status: "done", Payload: `{"slug":"` + owner + `/` + app + `"}`, CreatedAt: time.Now()}
	common.DB.Create(&inst)
	t.Cleanup(func() { common.DB.Delete(&models.MeAppIntent{}, "id = ?", inst.ID) })
	if code, _, msg = cmdCall(t, "POST", "/api/v1/me/measure", own, callerTok); code == http.StatusForbidden ||
		strings.Contains(msg, "works only inside") {
		t.Fatalf("non-admin offer from its own app, installed from its owner = %d %s", code, msg)
	}
	res, err := registerOffers(common.DB, owner, app+"x",
		[]appOffer{{ID: "evaluate", Command: "evaluate", Public: true, Inputs: map[string]string{"a": "b"}}}, false)
	if err != nil || len(res.Registered) != 0 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "only apps Lumid publishes") {
		t.Fatalf("non-admin public publish = %+v %v", res, err)
	}
}

// seedRun records one measurement of run `runID` for sub whose result carries items.
func seedRun(t *testing.T, sub, runID string, items []map[string]any, judge map[string]any, cost float64) {
	t.Helper()
	value := map[string]any{"items": items, "patterns": []any{}, "coverage": 0.5}
	if judge != nil {
		value["judge"] = judge
	}
	out, _ := canonicalJSON(map[string]any{"value": value})
	now := time.Now()
	key := fmt.Sprintf("%064x", now.UnixNano())
	row := models.MeasureResult{Key: key, Instrument: "mbb-consultant.evaluate", Version: "mbb-consultant@1",
		ShareScope: "global", Status: "succeeded", Executor: appCommandExecutor, ExecutorSub: sub, ClaimedAt: now,
		SettledAt: &now, Result: out, CostUSD: &cost}
	if err := common.DB.Create(&row).Error; err != nil {
		t.Fatal(err)
	}
	req := models.MeasureRequest{UserSub: sub, Key: key, App: "lab", Workflow: "evaluate", RunID: runID, Outcome: "submitted"}
	common.DB.Create(&req)
	common.DB.Model(&row).Update("charged_request_id", req.ID)
	time.Sleep(time.Millisecond)
}

func TestCompareRunsAndRefuseAnotherJudge(t *testing.T) {
	_, ownerTok, otherTok := fleetTestSetup(t)
	sub, other := subOf(t, ownerTok), subOf(t, otherTok)
	measureCleanup(t, sub, other)
	a, b := map[string]float64{}, map[string]float64{}
	for c := 1; c <= 6; c++ {
		for q := 1; q <= 2; q++ {
			id := fmt.Sprintf("c%d/q%d", c, q)
			a[id], b[id] = 0.4, 0.4+0.05*float64(c%2)
		}
	}
	judge := map[string]any{"model": "claude-sonnet-4-6", "prompt_sha": "3f9a00112233", "panel": 1}
	seedRun(t, sub, "scheduled:lab:evaluate:20261214T000001Z", cmpItems(a, ""), judge, 0.31)
	seedRun(t, sub, "scheduled:lab:evaluate:20261214T000002Z", cmpItems(b, ""), judge, 0.12)
	seedRun(t, sub, "scheduled:lab:evaluate:20261214T000003Z", cmpItems(b, ""),
		map[string]any{"model": "claude-sonnet-4-6", "prompt_sha": "77aa00112233", "panel": 1}, 0.2)

	code, out, msg := cmdCall(t, "GET", "/api/v1/me/apps/lab/compare?a=20261214T000001Z&b=evaluate:20261214T000002Z", "", ownerTok)
	if code != 200 || out["n_pairs"] != 12.0 || out["cases"] != 6.0 || out["wins"] != 6.0 || out["ties"] != 6.0 ||
		out["paired_delta"] != 0.025 || out["ci_low"] == nil || out["cost_a"] != 0.31 || out["cost_b"] != 0.12 {
		t.Fatalf("compare = %d %v %s", code, out, msg)
	}
	code, _, msg = cmdCall(t, "GET", "/api/v1/me/apps/lab/compare?a=20261214T000001Z&b=20261214T000003Z", "", ownerTok)
	if code != http.StatusConflict || !strings.Contains(msg, "These two runs were graded by different judges") {
		t.Fatalf("another judge = %d %s", code, msg)
	}
	// Someone else's runs are not found.
	if code, _, _ := cmdCall(t, "GET", "/api/v1/me/apps/lab/compare?a=20261214T000001Z&b=20261214T000002Z", "", otherTok); code != http.StatusNotFound {
		t.Fatalf("another person's compare = %d", code)
	}
}

func TestLargeItemsAreKeptBesideTheResult(t *testing.T) {
	_, ownerTok, _ := fleetTestSetup(t)
	sub := subOf(t, ownerTok)
	measureCleanup(t, sub)
	var items []any
	for i := 0; i < 400; i++ {
		items = append(items, map[string]any{"id": fmt.Sprintf("c%d/q1", i), "score": 0.5,
			"answer": strings.Repeat("x", 1000)})
	}
	key := fmt.Sprintf("%064x", time.Now().UnixNano())
	t.Cleanup(func() { common.DB.Where("mkey = ?", key).Delete(&models.MeasureItems{}) })
	value, spill, why := appCommandValue(map[string]any{"items": items, "judge": map[string]any{"prompt_sha": "x"}},
		map[string]any{"coverage": 0.5})
	if why != "" || value["items"] != nil || value["items_file"] != "items.jsonl" || value["items_count"] != 400 ||
		value["coverage"] != 0.5 || spill == nil || spill.Count != 400 {
		t.Fatalf("value = %v %q", value["items_file"], why)
	}
	var n int64
	if common.DB.Model(&models.MeasureItems{}).Where("mkey = ?", key).Count(&n); n != 0 {
		t.Fatal("items were written before the settle")
	}
	out, _ := canonicalJSON(map[string]any{"value": value})
	now := time.Now()
	row := models.MeasureResult{Key: key, Instrument: "x.evaluate", Version: "x@1", ShareScope: "global",
		Status: "running", Executor: appCommandExecutor, ExecutorSub: sub, ClaimedAt: now}
	common.DB.Create(&row)
	if !appCommandSettleRowItems(&row, "succeeded", out, "", spill) {
		t.Fatal("the open row did not settle")
	}
	common.DB.Create(&models.MeasureRequest{UserSub: sub, Key: key, App: "lab", Workflow: "evaluate",
		RunID: "scheduled:lab:evaluate:20261214T000009Z", Outcome: "submitted"})
	got := readRunItems(sub, "scheduled:lab:evaluate:20261214T000009Z")
	if got.Source != "measurement" || len(got.Items) != 400 {
		t.Fatalf("read back %d items from %q (%s)", len(got.Items), got.Source, got.Note)
	}
	// A row that is no longer open (cancelled, settled) is not settled again,
	// and its items are left exactly as they were.
	_, other, _ := appCommandValue(map[string]any{"items": items[:300]}, nil)
	if appCommandSettleRowItems(&row, "succeeded", out, "", other) {
		t.Fatal("a settled row settled again")
	}
	var kept models.MeasureItems
	common.DB.First(&kept, "mkey = ?", key)
	if kept.Count != 400 {
		t.Fatalf("a late settle replaced the items: %d", kept.Count)
	}
}

func TestCommandIntentAndRowCommitTogether(t *testing.T) {
	_, ownerTok, callerTok := fleetTestSetup(t)
	owner, caller := subOf(t, ownerTok), subOf(t, callerTok)
	measureCleanup(t, owner, caller)
	key := fmt.Sprintf("%064x", time.Now().UnixNano())
	row := models.MeasureResult{Key: key, Instrument: "x.evaluate", Version: "x@1", ShareScope: "global",
		Status: "queued", Executor: appCommandExecutor, ExecutorSub: caller, ClaimedAt: time.Now(),
		Inputs: `{"inputs":{"agent":{}}}`}
	common.DB.Create(&row)
	t.Cleanup(func() {
		common.DB.Where("action = ? AND payload LIKE ?", serviceCommandAction, "%"+key+"%").Delete(&models.MeAppIntent{})
	})
	plan := measurePlan{command: &commandJob{Offer: "x.evaluate", OwnerSub: owner, App: "x", Module: "evaluate",
		Command: "evaluate", Bundle: cmdTestBundle, TimeoutS: 60}}
	if err := appCommandSubmit(&row, plan); err != nil {
		t.Fatal(err)
	}
	var in models.MeAppIntent
	common.DB.Where("action = ? AND payload LIKE ?", serviceCommandAction, "%"+key+"%").First(&in)
	var stored models.MeasureResult
	common.DB.First(&stored, "mkey = ?", key)
	if stored.ExecutorRef != "intent:"+in.ID || stored.Status != "running" || !strings.Contains(in.Payload, cmdTestBundle) {
		t.Fatalf("row %q/%s, intent %s", stored.ExecutorRef, stored.Status, in.ID)
	}
	// A fresh intent is never swept, even if its row did not point at it yet.
	common.DB.Model(&models.MeasureResult{}).Where("mkey = ?", key).Update("executor_ref", "")
	sweepCancelledServiceCommands()
	common.DB.First(&in, "id = ?", in.ID)
	if in.Status != "pending" {
		t.Fatalf("a fresh intent was swept: %s", in.Status)
	}
	// An old one whose row is not open is.
	common.DB.Model(&models.MeAppIntent{}).Where("id = ?", in.ID).Update("created_at", time.Now().Add(-2*time.Minute))
	sweepCancelledServiceCommands()
	common.DB.First(&in, "id = ?", in.ID)
	if in.Status != "failed" {
		t.Fatalf("an old orphan intent = %s", in.Status)
	}
}

func TestCommandCancelStopsSpendingAndTellsTheScheduler(t *testing.T) {
	_, ownerTok, callerTok := fleetTestSetup(t)
	owner, caller := subOf(t, ownerTok), subOf(t, callerTok)
	measureCleanup(t, owner, caller)
	withMiniRedis(t)
	app := fmt.Sprintf("r12cnl%d", time.Now().UnixNano()%1_000_000)
	cmdTestOffer(t, owner, app, nil, true)
	run := "scheduled:my-lab:evaluate:20261214T040000Z"
	code, a, msg := cmdCall(t, "POST", "/api/v1/me/measure", cmdBody(app, `{"agent":{"prompt":"`+t.Name()+`"}}`, run), callerTok)
	if code != http.StatusAccepted {
		t.Fatalf("start = %d %s", code, msg)
	}
	key := a["key"].(string)
	intentID, p := claimCommand(t, key)
	bearer, _ := p["bearer"].(string)
	if code, _, msg := cmdCall(t, "POST", "/api/v1/me/services/cancel", `{"key":"`+key+`"}`, callerTok); code != 200 {
		t.Fatalf("cancel = %d %s", code, msg)
	}
	// The scheduler's next alive ping is told to stop, in words.
	code, d, _ := cmdCall(t, "POST", "/api/v1/internal/me-intents/"+intentID+"/alive", "{}", "")
	if code != 200 || d["cancel"] != true || !strings.Contains(fmt.Sprint(d["why"]), "cancelled") {
		t.Fatalf("alive after cancel = %d %v", code, d)
	}
	// And its bearer spends nothing more, in words.
	llm := `{"instrument":"pooled-llm","inputs":{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"x"}]}}`
	if code, _, msg := cmdCall(t, "POST", "/api/v1/me/measure", llm, bearer); code != http.StatusConflict ||
		!strings.Contains(msg, "was cancelled") {
		t.Fatalf("model call after cancel = %d %s", code, msg)
	}
}

func TestIntentResultOverTheCapFailsInWords(t *testing.T) {
	_, ownerTok, callerTok := fleetTestSetup(t)
	owner, caller := subOf(t, ownerTok), subOf(t, callerTok)
	measureCleanup(t, owner, caller)
	withMiniRedis(t)
	app := fmt.Sprintf("r12big%d", time.Now().UnixNano()%1_000_000)
	cmdTestOffer(t, owner, app, nil, true)
	code, a, msg := cmdCall(t, "POST", "/api/v1/me/measure",
		cmdBody(app, `{"agent":{"prompt":"`+t.Name()+`"}}`, "scheduled:my-lab:evaluate:20261214T050000Z"), callerTok)
	if code != http.StatusAccepted {
		t.Fatalf("start = %d %s", code, msg)
	}
	key := a["key"].(string)
	intentID, _ := claimCommand(t, key)
	big := `{"ok":true,"outputs":{"blob":"` + strings.Repeat("x", intentResultMax) + `"}}`
	code, _, msg = cmdCall(t, "POST", "/api/v1/internal/me-intents/"+intentID+"/result", big, "")
	if code != http.StatusRequestEntityTooLarge || !strings.Contains(msg, "the results were too large to keep: 15.0 MB") {
		t.Fatalf("big result = %d %s", code, msg)
	}
	var in models.MeAppIntent
	common.DB.First(&in, "id = ?", intentID)
	var row models.MeasureResult
	common.DB.First(&row, "mkey = ?", key)
	if in.Status != "failed" || len(in.Result) > 1000 || row.Status != "failed" ||
		!strings.Contains(row.Error, "too large to keep") {
		t.Fatalf("intent %s (%d bytes), measurement %s %q", in.Status, len(in.Result), row.Status, row.Error)
	}
}

func TestVersionKeepNeedsBaseSHA(t *testing.T) {
	_, ownerTok, _ := fleetTestSetup(t)
	sub := subOf(t, ownerTok)
	sha := strings.Repeat("ab", 32)
	t.Cleanup(func() {
		common.DB.Where("user_sub = ? AND action = ?", sub, "version_keep").Delete(&models.MeAppIntent{})
	})
	code, d, msg := cmdCall(t, "POST", "/api/v1/me/apps/my-lab/versions/keep",
		`{"experiment":"exp-1","version":"v2","base_sha":"`+sha+`"}`, ownerTok)
	if code != http.StatusAccepted || d["intent_id"] == nil {
		t.Fatalf("keep = %d %v %s", code, d, msg)
	}
	var in models.MeAppIntent
	common.DB.First(&in, "id = ?", d["intent_id"])
	var p map[string]any
	_ = json.Unmarshal([]byte(in.Payload), &p)
	if in.Action != "version_keep" || in.UserSub != sub || p["app"] != "my-lab" || p["experiment"] != "exp-1" ||
		p["version"] != "v2" || p["base_sha"] != sha || p["agent"] != nil {
		t.Fatalf("intent = %s %v", in.Action, p)
	}
	code, d, _ = cmdCall(t, "POST", "/api/v1/me/apps/my-lab/agents/analyst/keep",
		`{"experiment":"exp-1","version":"v2","base_sha":"`+sha+`"}`, ownerTok)
	var ain models.MeAppIntent
	common.DB.First(&ain, "id = ?", d["intent_id"])
	var ap map[string]any
	_ = json.Unmarshal([]byte(ain.Payload), &ap)
	if code != http.StatusAccepted || ain.Action != "version_keep" || ap["agent"] != "analyst" || ap["base_sha"] != sha {
		t.Fatalf("agent keep = %d %s %v", code, ain.Action, ap)
	}
	for words, body := range map[string]string{
		"needs base_sha":      `{"experiment":"exp-1","version":"v2"}`,
		"64 hex":              `{"experiment":"exp-1","version":"v2","base_sha":"abc"}`,
		"Name the experiment": `{"version":"v2","base_sha":"` + sha + `"}`,
	} {
		if code, _, msg := cmdCall(t, "POST", "/api/v1/me/apps/my-lab/versions/keep", body, ownerTok); code != 400 ||
			!strings.Contains(msg, words) {
			t.Errorf("%s: %d %s", body, code, msg)
		}
	}
	if code, _, _ := cmdCall(t, "POST", "/api/v1/me/apps/my-lab/versions/keep", `{}`, ""); code != http.StatusUnauthorized {
		t.Fatalf("anonymous keep = %d", code)
	}
}
