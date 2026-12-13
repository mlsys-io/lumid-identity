package handler

import (
	"reflect"
	"strings"
	"testing"
)

func TestFleetFillAddressFromInputs(t *testing.T) {
	in := map[string]any{"city": []any{"New York"}, "weather": []any{"fetch:https://wttr.in/{city}?format=j1"}}
	if got := fleetFillAddress("https://wttr.in/{city}?format=j1", in); !reflect.DeepEqual(got, []string{"https://wttr.in/New+York?format=j1"}) {
		t.Fatalf("got %v", got)
	}
	many := map[string]any{"city": []any{"Paris", "Oslo"}, "units": "m"}
	if got := fleetFillAddress("https://x.test/{city}?u={units}", many); !reflect.DeepEqual(got, []string{"https://x.test/Paris?u=m", "https://x.test/Oslo?u=m"}) {
		t.Fatalf("one row per value: %v", got)
	}
	if got := fleetFillAddress("https://x.test/plain", in); !reflect.DeepEqual(got, []string{"https://x.test/plain"}) {
		t.Fatalf("no placeholders: %v", got)
	}
}

// A model step may read a web request step directly (Lumilake v0.1.12, #203).
func TestModelStepReadingAWebRequestIsNotFlagged(t *testing.T) {
	res, _ := toolDraftWorkflow(map[string]any{
		"title":  "Weather brief",
		"inputs": map[string]any{"city": "Singapore"},
		"steps": []any{
			map[string]any{"id": "wx", "op": "HttpFetchOp", "inputs": []any{"city"}, "params": map[string]any{"url": "https://wttr.in/{query}?format=j1", "query": "city"}},
			map[string]any{"id": "say", "op": "LLMChatOp", "inputs": []any{"wx"}, "params": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "wx"}}}},
		},
	})
	probs, _ := res["problems"].([]string)
	for _, p := range probs {
		if strings.Contains(p, "web request") {
			t.Fatalf("flagged: %v", res["problems"])
		}
	}
}

// A fetch address naming {city} declares city as an input.
func TestDraftFetchTemplateDeclaresItsInput(t *testing.T) {
	res, _ := toolDraftWorkflow(map[string]any{
		"title":  "Umbrella",
		"inputs": map[string]any{"city": "Singapore"},
		"fetch":  map[string]any{"weather": "https://wttr.in/{city}?format=j1"},
		"steps": []any{
			map[string]any{"id": "brief", "op": "LambdaOp", "inputs": []any{"weather"}, "params": map[string]any{"fn_name": "f", "code": "def f(inputs):\n    return str(inputs[0])[:200]\n"}},
		},
	})
	yml, _ := res["steps_yaml"].(string)
	if !strings.Contains(yml, "city:") || !strings.Contains(yml, "fetch:https://wttr.in/{city}?format=j1") {
		t.Fatalf("steps_yaml:\n%s\nproblems: %v", yml, res["problems"])
	}
	if p, _ := res["problems"].([]string); len(p) > 0 {
		t.Fatalf("problems: %v", p)
	}
}

// A LambdaOp a model step reads runs inline: try/except and imports are caught
// before the fleet refuses them.
func TestInlineLambdaRulesAreCheckedUpFront(t *testing.T) {
	res, _ := toolDraftWorkflow(map[string]any{
		"title": "Umbrella",
		"fetch": map[string]any{"weather": "https://wttr.in/{city}?format=j1"},
		"steps": []any{
			map[string]any{"id": "summary", "op": "LambdaOp", "inputs": []any{"weather"}, "params": map[string]any{"fn_name": "f",
				"code": "def f(inputs):\n    try:\n        d = json.loads(inputs[0])\n    except Exception:\n        d = {}\n    return json.dumps(d)\n"}},
			map[string]any{"id": "answer", "op": "LLMChatOp", "inputs": []any{"summary"}, "params": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "summary"}}}},
			map[string]any{"id": "side", "op": "LambdaOp", "inputs": []any{"weather"}, "params": map[string]any{"fn_name": "g",
				"code": "def g(inputs):\n    try:\n        return 'x'\n    except Exception:\n        return 'y'\n"}},
		},
	})
	probs, _ := res["problems"].([]string)
	joined := strings.Join(probs, " | ")
	if !strings.Contains(joined, "step summary feeds a model step") || strings.Contains(joined, "step side feeds") {
		t.Fatalf("problems: %v", probs)
	}
}

// lum.id/llm models reason first: a small max_tokens comes back null.
func TestLumidLLMStepsGetAReasoningBudget(t *testing.T) {
	o := map[string]any{"op": "LLMChatOp", "config": map[string]any{"api": map[string]any{}, "max_tokens": 200}}
	if !raiseReasoningBudget(o) || o["config"].(map[string]any)["max_tokens"] != reasoningMaxTokensFloor {
		t.Fatalf("got %v", o)
	}
	fleet := map[string]any{"op": "LLMChatOp", "config": map[string]any{"model": "Qwen/Qwen2.5-7B-Instruct", "max_tokens": 200}}
	if raiseReasoningBudget(fleet) {
		t.Fatal("a fleet model step keeps its budget")
	}
	if got := emptyOutputs(map[string]any{"outputs": map[string]any{"graph_0": map[string]any{"verdict": []any{"null"}, "ok": []any{"x"}}}}); len(got) != 1 || got[0] != "verdict" {
		t.Fatalf("empty = %v", got)
	}
}
