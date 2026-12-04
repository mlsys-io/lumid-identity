package handler

import (
	"fmt"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The operator's own example (2026-11-30): "a workflow to get weather today, and
// then use a model to predict if I need an umbrella or not" — Singapore, on request.
func umbrellaArgs() map[string]any {
	return map[string]any{
		"title": "Umbrella check",
		"about": "Today's Singapore weather, then a model says whether to take an umbrella.",
		"app":   "my-serving-lab",
		"steps": []any{
			map[string]any{"id": "weather", "op": "LambdaOp", "inputs": []any{"forecast"}, "note": "read today's forecast",
				"params": map[string]any{"fn_name": "fetch", "code": "def fetch(inputs):\n    import json\n    d = json.loads(inputs[0])\n    return json.dumps({'rain': max(d['daily']['precipitation_probability_max'])})\n"}},
			map[string]any{"id": "decide", "op": "LLMChatOp", "inputs": []any{"weather"},
				"params": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "Given weather, answer yes or no: do I need an umbrella today?"}}}},
		},
		"fetch":    map[string]any{"forecast": "https://api.open-meteo.com/v1/forecast?latitude=1.29&longitude=103.85&daily=precipitation_probability_max&timezone=Asia%2FSingapore"},
		"feedback": []any{map[string]any{"name": "rain_prob", "better": "lower"}},
	}
}

func TestDraftWorkflowRendersStepsAndSavesNothing(t *testing.T) {
	out, ok := toolDraftWorkflow(umbrellaArgs())
	if !ok {
		t.Fatalf("not ok: %v", out)
	}
	if out["kind"] != "workflow_draft" || out["saved"] != false || out["app"] != "my-serving-lab" {
		t.Fatalf("shape: %v", out)
	}
	if p, has := out["problems"]; has {
		t.Fatalf("unexpected problems: %v", p)
	}
	y := out["steps_yaml"].(string)
	var doc struct {
		Inputs  map[string][]string `yaml:"inputs"`
		Ops     []map[string]any    `yaml:"ops"`
		Outputs []map[string]string `yaml:"outputs"`
	}
	if err := yaml.Unmarshal([]byte(y), &doc); err != nil {
		t.Fatalf("steps file isn't YAML: %v\n%s", err, y)
	}
	if f := doc.Inputs["forecast"]; len(f) != 1 || !strings.HasPrefix(f[0], "fetch:https://api.open-meteo.com/") {
		t.Fatalf("the web input is a fetch: row: %v", doc.Inputs)
	}
	// It reads a Python step, which lum.id/llm can't take: a fleet model.
	if cfg, _ := doc.Ops[1]["config"].(map[string]any); cfg["model"] != draftFleetModel || cfg["api"] != nil {
		t.Fatalf("a model step reading Python runs on the fleet: %v", doc.Ops[1])
	}
	if len(doc.Ops) != 2 || doc.Ops[0]["id"] != "weather" || doc.Ops[1]["op"] != "LLMChatOp" || doc.Ops[0]["fn_name"] != "fetch" {
		t.Fatalf("ops: %#v", doc.Ops)
	}
	if len(doc.Outputs) != 1 || doc.Outputs[0]["ref"] != "decide" {
		t.Fatalf("the run returns the last step by default: %v", doc.Outputs)
	}
	if !strings.HasPrefix(y, "# Umbrella check") || strings.Index(y, "id: decide") > strings.Index(y, "messages:") {
		t.Fatalf("id/op/inputs should lead each step:\n%s", y)
	}
	fb := out["feedback"].([]map[string]any)
	if len(fb) != 1 || fb[0]["step"] != "score" {
		t.Fatalf("bare metrics wrap into one step: %v", fb)
	}
}

func TestDraftWorkflowSaysWhatIsWrong(t *testing.T) {
	args := umbrellaArgs()
	steps := args["steps"].([]any)
	steps[0].(map[string]any)["params"] = map[string]any{"fn_name": "fetch", "code": "print(1)"}
	steps[1].(map[string]any)["params"] = map[string]any{"prompt": "umbrella?"}
	steps = append(steps, map[string]any{"id": "decide", "op": "HttpOp"})
	args["steps"] = steps
	out, ok := toolDraftWorkflow(args)
	if !ok {
		t.Fatalf("problems are returned, not refused: %v", out)
	}
	p := strings.Join(problemList(out["problems"]), " | ")
	for _, want := range []string{"def fetch", "needs messages", `two steps are called "decide"`, `"HttpOp" isn't a step kind`} {
		if !strings.Contains(p, want) {
			t.Errorf("missing %q in %s", want, p)
		}
	}
	if _, ok := toolDraftWorkflow(map[string]any{"steps": []any{}}); ok {
		t.Fatal("no title / no steps must be refused")
	}
}

func problemList(v any) []string {
	s, _ := v.([]string)
	return s
}

func TestDraftWorkflowIsListedAndComposeIsNot(t *testing.T) {
	def := draftWorkflowToolDef()
	if def["name"] != "draft_workflow" || !strings.Contains(def["description"].(string), "LambdaOp") {
		t.Fatalf("def: %v", def["name"])
	}
	if destructiveTools["draft_workflow"] {
		t.Fatal("a draft writes nothing — it must not ask for approval")
	}
}

func TestViewingContextCarriesTheOpenDraft(t *testing.T) {
	// The open canvas comes first and says what it is (2026-12-03: on Edit
	// workflow → Umbrella check a chat kept redrafting a variant from earlier
	// in the thread). The UI's first line names it ("open: Edit workflow — …").
	got := renderViewingContext(map[string]any{"app": "my-serving-lab", "workflow_draft": "open: Edit workflow — the SAVED workflow \"umbrella\" (Umbrella check).\ntitle: Umbrella check\nops: []"})
	for _, want := range []string{"OPEN ON THE PERSON'S SCREEN NOW", "comes first", "SAVED workflow being edited", "set no parent", "draft_workflow", "the SAVED workflow \"umbrella\"", "draft_try"} {
		if !strings.Contains(got, want) {
			t.Fatalf("context lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(renderViewingContext(map[string]any{"app": "x"}), "OPEN ON THE PERSON'S SCREEN") {
		t.Fatal("no draft, no draft block")
	}
}

func TestDraftWorkflowFlagsAnOutputLumilakeRefuses(t *testing.T) {
	args := umbrellaArgs()
	steps := args["steps"].([]any)
	args["steps"] = append(steps, map[string]any{"id": "words", "op": "FormatOp", "inputs": []any{"decide"}, "params": map[string]any{"template": "{decide}"}})
	out, _ := toolDraftWorkflow(args)
	if !strings.Contains(strings.Join(problemList(out["problems"]), " | "), "an output must be a model") {
		t.Fatalf("a FormatOp output should be flagged: %v", out["problems"])
	}
}

func TestFleetInputsFor(t *testing.T) {
	if got := fleetInputsFor(map[string]any{"city": []any{"SG"}}, "ops: []"); got["city"] == nil {
		t.Fatalf("caller wins: %v", got)
	}
	if got := fleetInputsFor(nil, "inputs:\n  city: [SG]\nops: []\n"); got["city"] == nil {
		t.Fatalf("declared defaults next: %v", got)
	}
	got := fleetInputsFor(nil, "ops:\n  - {id: a, op: LambdaOp}\n")
	if rows, ok := got["run"].([]any); !ok || len(rows) != 1 {
		t.Fatalf("no inputs at all → one row: %v", got)
	}
}

// Caught on the operator's umbrella run (2026-11-30): the steps fetched the web
// from a LambdaOp (fleet workers have no DNS), the DataOp held dict rows and the
// model step named no model. The draft says or fixes each.
func TestDraftWorkflowFleetRules(t *testing.T) {
	out, _ := toolDraftWorkflow(map[string]any{
		"title": "t",
		"steps": []any{
			map[string]any{"id": "places", "op": "DataOp", "params": map[string]any{"data": []any{map[string]any{"City": "Singapore", "lat": 1.29}}}},
			map[string]any{"id": "web", "op": "LambdaOp", "inputs": []any{"places"},
				"params": map[string]any{"fn_name": "f", "code": "import urllib.request\ndef f(inputs):\n    return urllib.request.urlopen('https://x.org').read()\n"}},
		},
		"fetch": map[string]any{"bad": "http://plain.example.com/", "inner": "https://10.0.0.5/x"},
	})
	probs := strings.Join(problemList(out["problems"]), "\n")
	for _, want := range []string{"step web uses urllib", "fetch bad: http://plain.example.com/ must be https", "fetch inner: https://10.0.0.5/x only public"} {
		if !strings.Contains(probs, want) {
			t.Fatalf("missing %q in:\n%s", want, probs)
		}
	}
	var doc struct {
		Ops []struct {
			ID   string   `yaml:"id"`
			Data []string `yaml:"data"`
		} `yaml:"ops"`
	}
	if err := yaml.Unmarshal([]byte(out["steps_yaml"].(string)), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Ops[0].Data) != 1 || doc.Ops[0].Data[0] != `{"City":"Singapore","lat":1.29}` {
		t.Fatalf("DataOp rows are strings: %#v", doc.Ops[0])
	}
}

// 2026-12-01: the drafter knows every op the engine accepts, and checks them.
func TestDraftWorkflowOpCatalogChecks(t *testing.T) {
	out, _ := toolDraftWorkflow(map[string]any{
		"title": "t",
		"steps": []any{
			map[string]any{"id": "city", "op": "DataOp", "params": map[string]any{"data": []any{"Singapore"}}},
			map[string]any{"id": "geo", "op": "HttpFetchOp", "params": map[string]any{"url": "https://geocoding-api.open-meteo.com/v1/search?name={query}", "query": "city"}},
			map[string]any{"id": "nourl", "op": "HttpFetchOp", "params": map[string]any{"url": "https://x.org/a", "query": "city"}},
			map[string]any{"id": "look", "op": "LLMVisionOp", "params": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "x"}}}},
			map[string]any{"id": "find", "op": "DataRetrievalOp", "params": map[string]any{"data_spec": map[string]any{"mode": "agent"}}},
			map[string]any{"id": "say", "op": "LLMChatOp", "inputs": []any{"geo"}, "params": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "geo"}}}},
		},
	})
	probs := strings.Join(problemList(out["problems"]), "\n")
	for _, want := range []string{"step nourl: put {query}", "step look: LLMVisionOp needs image_source", "step find: agent mode needs data_spec.description"} {
		if !strings.Contains(probs, want) {
			t.Fatalf("missing %q in:\n%s", want, probs)
		}
	}
	if strings.Contains(probs, "step geo") {
		t.Fatalf("a good HttpFetchOp was flagged:\n%s", probs)
	}
	var doc struct {
		Ops []map[string]any `yaml:"ops"`
	}
	if err := yaml.Unmarshal([]byte(out["steps_yaml"].(string)), &doc); err != nil {
		t.Fatal(err)
	}
	for _, o := range doc.Ops {
		switch o["id"] {
		case "geo": // its query REF is added to inputs
			if in, _ := o["inputs"].([]any); len(in) != 1 || in[0] != "city" {
				t.Fatalf("geo inputs: %v", o["inputs"])
			}
		case "say": // reads a Web request step → a fleet GPU, not lum.id/llm
			cfg, _ := o["config"].(map[string]any)
			if cfg["model"] != draftFleetModel || cfg["api"] != nil {
				t.Fatalf("say config: %v", cfg)
			}
		case "find":
			if ds, _ := o["data_spec"].(map[string]any); ds["type"] != "lumid" {
				t.Fatalf("data_spec type: %v", o["data_spec"])
			}
		}
	}
}

// API mode can't read a Python / Web request step (home Lumilake, 2026-12-01):
// such a model step drafts onto a fleet GPU.
func TestDraftWorkflowModelAfterPythonRunsOnTheFleet(t *testing.T) {
	out, _ := toolDraftWorkflow(map[string]any{
		"title": "t",
		"fetch": map[string]any{"forecast": "https://api.open-meteo.com/v1/forecast?latitude=1.29"},
		"steps": []any{
			map[string]any{"id": "weather", "op": "LambdaOp", "inputs": []any{"forecast"}, "params": map[string]any{"fn_name": "f", "code": "def f(inputs):\n    return inputs[0]\n"}},
			map[string]any{"id": "brief", "op": "LLMChatOp", "inputs": []any{"weather"}, "params": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "weather"}}}},
			map[string]any{"id": "hello", "op": "LLMChatOp", "inputs": []any{"forecast"}, "params": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "forecast"}}}},
		},
	})
	if p := problemList(out["problems"]); len(p) != 0 {
		t.Fatalf("a default placement isn't a problem: %v", p)
	}
	var doc struct {
		Ops []map[string]any `yaml:"ops"`
	}
	if err := yaml.Unmarshal([]byte(out["steps_yaml"].(string)), &doc); err != nil {
		t.Fatal(err)
	}
	for _, o := range doc.Ops {
		cfg, _ := o["config"].(map[string]any)
		switch o["id"] {
		case "brief":
			if cfg["api"] != nil || cfg["model"] != draftFleetModel {
				t.Fatalf("brief reads Python → fleet: %v", cfg)
			}
		case "hello":
			if cfg["api"] == nil || cfg["model"] != draftDefaultModel {
				t.Fatalf("hello reads an input → lum.id/llm: %v", cfg)
			}
		}
	}
}

// A variant drafted in the chat (2026-12-03): Make a variant → "Describe it"
// asked for one and no tool could draft it, so the model searched the sandbox
// filesystem for ~60 steps and the turn died. draft_workflow now carries
// `parent`, and the chat path checks it against the app's real workflows.
func TestDraftWorkflowCarriesParent(t *testing.T) {
	args := map[string]any{
		"title":  "Sunglasses check",
		"app":    "run-view-scratch",
		"parent": "umbrella",
		"steps":  []any{map[string]any{"id": "decide", "op": "LambdaOp", "params": map[string]any{"fn_name": "f", "code": "def f():\n    return {'ok': 1}"}}},
	}
	out, ok := toolDraftWorkflow(args)
	if !ok || out["parent"] != "umbrella" {
		t.Fatalf("ok=%v parent=%v (out=%v)", ok, out["parent"], out["error"])
	}
	delete(args, "parent")
	if out, _ := toolDraftWorkflow(args); out["parent"] != nil {
		t.Fatalf("a new workflow got a parent: %v", out["parent"])
	}
}

func TestDraftAppWorkflowIDs(t *testing.T) {
	simple := []byte("name: lab\npages: []\nworkflows:\n  - id: umbrella\n    title: Umbrella check\n    run: manual\n  - id: sunglasses\n    parent: umbrella\n    run: manual\n")
	if got := draftAppWorkflowIDs(simple); strings.Join(got, ",") != "umbrella,sunglasses" {
		t.Fatalf("simple scheme ids = %v", got)
	}
	legacy := []byte("loops:\n- name: backtest\n  schedule: '@trigger'\n")
	if got := draftAppWorkflowIDs(legacy); strings.Join(got, ",") != "backtest" {
		t.Fatalf("legacy ids = %v", got)
	}
	if draftAppWorkflowIDs(nil) != nil {
		t.Fatal("an unreadable spec must not block a draft (nil)")
	}
}

func TestAgentDraftWorkflowParentNeedsApp(t *testing.T) {
	out, ok := agentDraftWorkflow("u1", map[string]any{"title": "x", "parent": "umbrella", "steps": []any{map[string]any{"id": "a", "op": "LambdaOp"}}})
	if ok || !strings.Contains(fmt.Sprint(out["error"]), "parent needs app") {
		t.Fatalf("ok=%v out=%v", ok, out)
	}
}

func TestStoppedMidTurnWords(t *testing.T) {
	if got := stoppedMidTurnWords(3); got != "The agent stopped with an internal error." {
		t.Fatalf("short turn: %q", got)
	}
	if got := stoppedMidTurnWords(61); !strings.Contains(got, "after 61 steps") || !strings.Contains(got, "new chat") {
		t.Fatalf("long turn: %q", got)
	}
}

// workflow_get named no steps file and said step_count 0 for every step graph,
// so a chat concluded Umbrella check had no steps and drafted it from scratch.
func TestLoopStepsFile(t *testing.T) {
	spec := []byte("name: lab\npages: []\nworkflows:\n  - id: umbrella\n    run: manual\n    steps: {dag: umbrella}\n  - id: sim\n    run: manual\n    steps: {python: simulate}\n")
	loops, err := readYamlLoopsBytes(spec)
	if err != nil || len(loops) != 2 {
		t.Fatalf("loops %v %d", err, len(loops))
	}
	got := map[string]string{}
	for _, l := range loops {
		got[l.Name] = loopStepsFile(l.Engine)
	}
	if got["umbrella"] != "workflows/umbrella.yaml" || got["sim"] != "commands/simulate.py" {
		t.Fatalf("steps files = %v", got)
	}
	if loopStepsFile(rawEngine{}) != "" {
		t.Fatal("an inline runner has no steps file")
	}
}
