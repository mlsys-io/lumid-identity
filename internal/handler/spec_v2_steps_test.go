package handler

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// testdata/spec_v2_dag.yaml and .expected.json are byte copies of LumidOS
// tests/fixtures/ (test_chain_dag.py reads them too): both translators must
// read the same step nodes from one spec.
func TestStepGraphFixtureMatchesLumidOS(t *testing.T) {
	src, err := os.ReadFile("testdata/spec_v2_dag.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(src, &doc); err != nil {
		t.Fatal(err)
	}
	if err := specV2ChainError(doc); err != nil {
		t.Fatalf("the fixture is a valid spec: %v", err)
	}
	got := map[string]any{}
	for _, w := range asList(doc["workflows"]) {
		wm := asMap(w)
		stages, ok := chainStages(wm)
		if !ok {
			t.Fatalf("workflow %v has no steps.workflows", wm["id"])
		}
		got[specStr(wm["id"])] = stages
	}
	// Through JSON on both sides, so int vs float64 doesn't matter.
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var gotJ, want any
	_ = json.Unmarshal(b, &gotJ)
	wb, err := os.ReadFile("testdata/spec_v2_dag.expected.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(wb, &want); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotJ, want) {
		pretty, _ := json.MarshalIndent(gotJ, "", "  ")
		t.Fatalf("Go chainStages differs from LumidOS:\n%s", pretty)
	}
}

func TestStepNodeOpsAreDraftOps(t *testing.T) {
	for _, op := range stepNodeOps {
		if _, refs := draftRefFields[op]; !draftOpKnown(op) && !refs {
			t.Errorf("%s is a node op identity doesn't know", op)
		}
	}
}

func TestAnOldChainHasNoGraphSettings(t *testing.T) {
	doc := parseSpecForTest(t, `
workflows:
  - {id: a, steps: {python: a}}
  - {id: b, steps: {python: b}}
  - id: both
    steps: {workflows: [a, {use: b, inputs: {x: 1}}]}
`)
	stages, _ := chainStages(asMap(asList(doc["workflows"])[2]))
	want := []map[string]any{{"loop": "a"}, {"loop": "b", "inputs": map[string]any{"x": 1}}}
	if !reflect.DeepEqual(stages, want) {
		t.Fatalf("stages = %#v", stages)
	}
	if err := specV2ChainError(doc); err != nil {
		t.Fatal(err)
	}
}

func TestStepGraphRefusals(t *testing.T) {
	const head = `
workflows:
  - {id: other, steps: {python: other}}
  - id: g
    steps:
      workflows:
`
	cases := []struct{ name, nodes, want string }{
		{"two forms", `      - {id: x, python: a, dag: b}`, "not python and dag"},
		{"unknown key", `      - {id: x, python: a, timeout: 5}`, "has timeout, which a python step doesn't take"},
		{"timeout on use", `      - {use: other, timeout_s: 30}`, "can't be timed out"},
		{"op without id", `      - {op: {op: LLMChatOp}}`, "needs an id"},
		{"lone lambda", `      - {id: x, op: {op: LambdaOp}}`, `op "LambdaOp" can't run as a step on its own`},
		{"python name", `      - {id: x, python: "a-b"}`, "names commands/<name>.py"},
		{"timeout range", `      - {id: x, python: a, timeout_s: 0}`, "timeout_s is seconds, 1 to 3600"},
		{"retries range", `      - {id: x, python: a, retries: 4}`, "retries is 0 to 3"},
		{"on_failure", `      - {id: x, python: a, on_failure: ignore}`, "on_failure is one of stop, skip, continue"},
		{"needs shape", `      - {id: x, python: a, needs: x}`, "needs is a list of step ids"},
		{"duplicate", "      - {id: x, python: a}\n      - {id: x, dag: b}", "two steps are called x"},
		{"same workflow twice", "      - other\n      - other", "two steps are called other"},
		{"unknown parent", `      - {id: x, python: a, needs: [y]}`, `step "x" needs "y", which is not a step`},
		{"circle", "      - {id: x, python: a, needs: [y]}\n      - {id: y, python: b, needs: [x]}", "in a circle: x → y"},
		{"bare prev in text", `      - {id: x, python: a, inputs: {v: "see {{ prev }}"}}`, `reads {{ prev }} — say what`},
		{"later step in text", "      - {id: x, python: a, inputs: {v: 'n={{ steps.y.n }}'}}\n      - {id: y, python: b}", `reads step "y", which doesn't run before it`},
		{"prev on fan-in", "      - {id: x, python: a}\n      - {id: y, python: b, needs: []}\n      - {id: z, python: c, needs: [x, y], inputs: {v: '{{ prev.n }}'}}", "has 2 steps before it"},
		{"not an ancestor", "      - {id: x, python: a}\n      - {id: y, python: b, needs: [], inputs: {v: '{{ steps.x.n }}'}}", `reads step "x", which doesn't run before it`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := specV2ChainError(parseSpecForTest(t, head+c.nodes+"\n"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestStepGraphBranchesAreValid(t *testing.T) {
	doc := parseSpecForTest(t, `
workflows:
  - {id: other, steps: {python: other}}
  - id: g
    steps:
      workflows:
        - {id: a, python: a}
        - {id: b, op: {op: LLMChatOp}, needs: [], retries: 2, on_failure: continue}
        - {id: c, dag: workflows/c.yaml, needs: [a, b], timeout_s: 60, inputs: {v: "{{ steps.a.n }}", w: "{{ steps.b.result }}"}}
        - {use: other, needs: [c], on_failure: skip}
        - {id: d, python: d, needs: [a], inputs: {v: "{{ prev.n }}"}}
`)
	if err := specV2ChainError(doc); err != nil {
		t.Fatal(err)
	}
	stages, _ := chainStages(asMap(asList(doc["workflows"])[1]))
	order, err := stageOrder(stages)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, i := range order {
		ids = append(ids, stageID(stages[i]))
	}
	if strings.Join(ids, ",") != "a,b,c,other,d" {
		t.Fatalf("order = %v", ids)
	}
	if stages[2]["dag"] != "c" || stages[2]["timeout_s"] != 60 {
		t.Fatalf("dag node = %v", stages[2])
	}
}

// Steps after the measurement (2026-12-09, "Summarize the run"): a node may
// need the measurement's step id, and read it — inside text too.
func TestStepsAfterTheMeasurement(t *testing.T) {
	const head = `
workflows:
  - id: g
    feedback: [{module: a3f48236/mlsys-research.simulate, metrics: [{name: goodput}]}]
    steps:
      workflows:
        - {id: workload, module: a3f48236/mlsys-research.workload}
`
	ok := `        - {id: summary, op: {op: LLMChatOp}, needs: [simulate], on_failure: continue, inputs: {prompt: "W {{ steps.workload }} S {{ steps.simulate }} g={{ steps.simulate.goodput }}"}}`
	if err := specV2ChainError(parseSpecForTest(t, head+ok+"\n")); err != nil {
		t.Fatalf("a summary after the measurement is valid: %v", err)
	}
	stages, _ := chainStages(asMap(asList(parseSpecForTest(t, head+ok+"\n")["workflows"])[0]))
	w := asMap(asList(parseSpecForTest(t, head+ok+"\n")["workflows"])[0])
	ms := feedbackMeasureStages(w)
	full := chainWithMeasures(stages, ms, measuredAfter(stages, ms))
	var got []string
	for _, st := range full {
		got = append(got, fmt.Sprintf("%s<%v", stageID(st), st["needs"]))
	}
	if want := "workload<[] simulate<[workload] summary<[simulate]"; strings.Join(got, " ") != want {
		t.Fatalf("graph = %s, want %s", strings.Join(got, " "), want)
	}
	cases := []struct{ name, nodes, want string }{
		{"read before it runs", `        - {id: early, python: e, inputs: {v: "{{ steps.simulate.goodput }}"}}`, `reads step "simulate", which doesn't run before it`},
		{"circle after it", "        - {id: a, python: a, needs: [simulate, b]}\n        - {id: b, python: b, needs: [a]}", "in a circle: a → b"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := specV2ChainError(parseSpecForTest(t, head+c.nodes+"\n"))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestACircleNamesOnlyTheStepsOnIt(t *testing.T) {
	err := specV2ChainError(parseSpecForTest(t, `
workflows:
  - id: g
    steps:
      workflows:
        - {id: a, python: a, needs: [c]}
        - {id: c, python: c, needs: [a]}
        - {id: hi, python: h, needs: [a]}
`))
	if err == nil || !strings.HasSuffix(err.Error(), "in a circle: a → c") {
		t.Fatalf("err = %v", err)
	}
}
