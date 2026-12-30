package handler

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// A lum.id/llm model step that reads a Python step is moved to the fleet model;
// one that reads a web request step stays (Lumilake renders the fetch rows).
func TestDraftTryMovesAPIModelStepsThatReadPython(t *testing.T) {
	wf := "inputs:\n  city: [Singapore]\nops:\n- id: weather\n  op: HttpFetchOp\n  inputs: [city]\n  query: city\n  url: https://wttr.in/{query}\n" +
		"- id: parse\n  op: LambdaOp\n  inputs: [weather]\n  fn_name: f\n  code: 'def f(i): return str(i[0])'\n" +
		"- id: answer\n  op: LLMChatOp\n  inputs: [parse]\n  messages: [{role: user, content: parse}]\n  config: {api: {}, model: qwen3.8-27b}\n" +
		"- id: direct\n  op: LLMChatOp\n  inputs: [weather]\n  messages: [{role: user, content: weather}]\n  config: {api: {}, model: qwen3.8-27b}\n"
	out, moved := draftTryFixAPIReads(wf)
	if len(moved) != 1 || moved[0] != "answer" {
		t.Fatalf("moved = %v", moved)
	}
	if !strings.Contains(out, draftFleetModel) || strings.Count(out, "api:") != 1 {
		t.Fatalf("answer should run on the fleet; direct stays on lum.id/llm:\n%s", out)
	}
	if same, none := draftTryFixAPIReads("ops: []\n"); none != nil || same != "ops: []\n" {
		t.Fatal("nothing to move must leave the draft alone")
	}
}

// One turn gets a few tries; then it is told to stop and report.
func TestDraftTryStopsAfterAFewTriesInOneTurn(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	var last map[string]any
	for i := 0; i <= draftTryMaxPerTurn; i++ {
		last, _ = toolDraftTry(c, c, "u-1", map[string]any{
			"steps_yaml": "ops:\n- {id: a, op: LambdaOp, fn_name: f, code: 'def f(i): return 1'}\noutputs: [{name: a, ref: a}]\n",
			"inputs":     map[string]any{"n": i}, // a different try each time
			"site":       "not a site!",          // stops each try before the fleet
		})
	}
	if e, _ := last["error"].(string); !strings.Contains(e, "stop here") {
		t.Fatalf("try %d: %v", draftTryMaxPerTurn+1, last)
	}
}

// The exact draft that failed is not sent again in the same turn.
func TestDraftTryRefusesAnExactRepeatOfAFailure(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	args := map[string]any{"steps_yaml": "ops:\n- {id: a, op: LambdaOp, fn_name: f, code: 'def f(i): return 1'}\noutputs: [{name: a, ref: a}]\n"}
	wf, _ := draftTryFixAPIReads(strings.TrimSpace(args["steps_yaml"].(string)))
	failures := turnFailures(c)
	// What toolDraftTry records after a fleet failure for these args.
	key := draftTryKey(wf, nil)
	failures[key] = "HTTP 500"
	got, _ := toolDraftTry(c, c, "u-1", args)
	if e, _ := got["error"].(string); !strings.Contains(e, "already failed this turn") {
		t.Fatalf("got %v", got)
	}
}

func TestPreloadedImportsAreDropped(t *testing.T) {
	code := "def f(inputs):\n    import json\n    import re, math\n    import requests\n    return json.dumps(inputs)\n"
	got := stripPreloadedImports(code)
	if strings.Contains(got, "import json") || strings.Contains(got, "import re, math") || !strings.Contains(got, "import requests") {
		t.Fatalf("got:\n%s", got)
	}
	wf := "ops:\n- id: p\n  op: LambdaOp\n  fn_name: f\n  code: |\n    def f(inputs):\n        import json\n        return json.dumps(inputs)\n"
	out, changed := dropPreloadedImports(wf)
	if !changed || strings.Contains(out, "import json") {
		t.Fatalf("changed=%v:\n%s", changed, out)
	}
}
