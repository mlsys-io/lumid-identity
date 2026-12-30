package handler

import (
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A step that reads "city" makes city an input of the workflow, declared at the
// top of the steps file with its default — so a run can set it (2026-12-01:
// the saved umbrella_check read city but declared it nowhere).
func TestDraftDeclaresTheInputsItsStepsRead(t *testing.T) {
	res, _ := toolDraftWorkflow(map[string]any{
		"title":  "City coords",
		"inputs": map[string]any{"city": "Singapore"},
		"steps": []any{
			map[string]any{"id": "geocode", "op": "HttpFetchOp", "inputs": []any{"city"},
				"params": map[string]any{"query": "city", "url": "https://geocoding-api.open-meteo.com/v1/search?name={query}&count=1"}},
			map[string]any{"id": "coords", "op": "LambdaOp", "inputs": []any{"geocode"},
				"params": map[string]any{"fn_name": "pick", "code": "def pick(inputs):\n    return str(inputs[0])\n"}},
		},
	})
	yml, _ := res["steps_yaml"].(string)
	var doc struct {
		Inputs map[string][]string `yaml:"inputs"`
	}
	if err := yaml.Unmarshal([]byte(yml), &doc); err != nil {
		t.Fatalf("steps_yaml: %v\n%s", err, yml)
	}
	if !reflect.DeepEqual(doc.Inputs["city"], []string{"Singapore"}) {
		t.Fatalf("city not declared with its default: %v\n%s", doc.Inputs, yml)
	}
	// An input is information, not a problem (the canvas shows it).
	if in, _ := res["inputs"].(map[string]string); in["city"] != "Singapore" {
		t.Fatalf("inputs = %v", res["inputs"])
	}
	probs, _ := res["problems"].([]string)
	if strings.Contains(strings.Join(probs, " | "), "city") {
		t.Fatalf("city must not be a problem: %v", probs)
	}
}

// Given inputs are merged over the graph's declared ones (given wins per name):
// setting only city must keep the graph's other inputs, e.g. a fetch: default.
func TestFleetInputsForMergesGivenOverDeclared(t *testing.T) {
	wf := "inputs:\n  city: [Paris]\n  forecast: ['fetch:https://x']\nops: []\n"
	got := fleetInputsFor(map[string]any{"city": []any{"Singapore"}}, wf)
	if !reflect.DeepEqual(got["city"], []any{"Singapore"}) || got["forecast"] == nil {
		t.Fatalf("got %v", got)
	}
	if got := fleetInputsFor(nil, "ops: []\n"); !reflect.DeepEqual(got, map[string]any{"run": []any{"1"}}) {
		t.Fatalf("nothing declared or given: %v", got)
	}
}
