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

// The fleet fails any graph with a model step downstream of a web request.
func TestModelStepDownstreamOfWebRequestIsFlagged(t *testing.T) {
	ops := []map[string]any{
		{"id": "geo", "op": "HttpFetchOp", "inputs": []string{"city"}},
		{"id": "parse", "op": "LambdaOp", "inputs": []string{"geo"}},
		{"id": "advise", "op": "LLMChatOp", "inputs": []string{"parse"}},
		{"id": "other", "op": "LLMChatOp", "inputs": []string{"city"}},
	}
	if got := llmDownstreamOfHTTPFetch(ops); !reflect.DeepEqual(got, []string{"advise"}) {
		t.Fatalf("got %v", got)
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
