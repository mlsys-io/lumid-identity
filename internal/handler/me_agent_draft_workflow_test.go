package handler

import (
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
			map[string]any{"id": "weather", "op": "LambdaOp", "note": "fetch today's forecast",
				"params": map[string]any{"fn_name": "fetch", "code": "def fetch(inputs):\n    import json, urllib.request\n    return json.load(urllib.request.urlopen('https://api.open-meteo.com/v1/forecast?latitude=1.29&longitude=103.85&daily=precipitation_probability_max&timezone=Asia%2FSingapore'))\n"}},
			map[string]any{"id": "decide", "op": "LLMChatOp", "inputs": []any{"weather"},
				"params": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "Given weather, answer yes or no: do I need an umbrella today?"}}}},
		},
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
		Ops     []map[string]any    `yaml:"ops"`
		Outputs []map[string]string `yaml:"outputs"`
	}
	if err := yaml.Unmarshal([]byte(y), &doc); err != nil {
		t.Fatalf("steps file isn't YAML: %v\n%s", err, y)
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
	got := renderViewingContext(map[string]any{"app": "my-serving-lab", "workflow_draft": "title: Umbrella check\nops: []"})
	if !strings.Contains(got, "UNSAVED draft") || !strings.Contains(got, "Umbrella check") || !strings.Contains(got, "draft_workflow") {
		t.Fatalf("draft not in context:\n%s", got)
	}
	if strings.Contains(renderViewingContext(map[string]any{"app": "x"}), "UNSAVED") {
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
