package handler

import (
	"strings"
	"testing"
)

// A measure step inside a workflow (2026-12-06): a chain stage may be a service
// — {module, id?, inputs?} — mirroring LumidOS spec_v2.chain_stages /
// modules_errors (tests/apps/test_chain_measure_stage.py).

const measureStageImage = "ghcr.io/a/b@sha256:1111111111111111111111111111111111111111111111111111111111111111"

func TestChainStagesReadAMeasureStep(t *testing.T) {
	doc := parseSpecForTest(t, `
workflows:
  - id: screen
    steps:
      workflows:
        - prepare
        - module: owner/mlsys-research.simulate
          inputs: {task: "9.2"}
        - {module: trace_stats, id: trace}
`)
	w := asMap(asList(doc["workflows"])[0])
	stages, ok := chainStages(w)
	if !ok || len(stages) != 3 {
		t.Fatalf("stages = %v %v", stages, ok)
	}
	if stages[0]["loop"] != "prepare" || stages[0]["module"] != nil {
		t.Errorf("workflow stage = %v", stages[0])
	}
	if stages[1]["loop"] != "simulate" || stages[1]["module"] != "owner/mlsys-research.simulate" || asMap(stages[1]["inputs"])["task"] != "9.2" {
		t.Errorf("measure stage = %v", stages[1])
	}
	if stages[2]["loop"] != "trace" || stages[2]["module"] != "trace_stats" {
		t.Errorf("named measure stage = %v", stages[2])
	}
	eng := engineForWorkflow(w, nil, nil)
	if eng["type"] != "chain" || asMap(asList(eng["stages"])[1])["module"] != "owner/mlsys-research.simulate" {
		t.Errorf("engine = %v", eng)
	}
}

func TestChainMeasureStepsAreCheckedOnSave(t *testing.T) {
	good := parseSpecForTest(t, `
modules:
  - {id: own, image: `+measureStageImage+`, run: python -m x}
workflows:
  - id: prepare
    steps: {python: prepare}
  - id: screen
    steps:
      workflows:
        - prepare
        - {module: own}
        - {module: owner/mlsys-research.simulate}
`)
	if err := specV2ChainError(good); err != nil {
		t.Fatalf("a chain with measure steps is valid: %v", err)
	}
	for name, tc := range map[string]struct{ stages, want string }{
		"not this app's module": {`[{module: nope}]`, `measures with "nope", which is not a module of this app`},
		"bad id":                {`[{module: owner/x.sim, id: "Bad Id"}]`, `must be a short slug`},
		"inputs not a mapping":  {`[{module: owner/x.sim, inputs: x}]`, `inputs is a mapping`},
		"same id twice":         {`[{module: owner/x.sim}, {module: other/y.sim}]`, `both called "sim"`},
		"empty service":         {`[{module: ""}]`, ``},
	} {
		doc := parseSpecForTest(t, "workflows:\n  - id: screen\n    steps:\n      workflows: "+tc.stages+"\n")
		err := specV2ChainError(doc)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A chain workflow's own inputs ride on its engine as every step's defaults
// (LumidOS test_a_chain_workflows_inputs_ride_on_its_engine).
func TestChainWorkflowInputsRideOnItsEngine(t *testing.T) {
	doc := parseSpecForTest(t, `
workflows:
  - id: sim
    inputs: {task: "9.2", workload: development, profile: protocol-v1.21}
    steps:
      workflows:
        - {module: owner/mlsys-research.workload, id: workload, inputs: {workload: "{{ args.workload }}"}}
        - {module: owner/mlsys-research.simulate}
`)
	eng := engineForWorkflow(asMap(asList(doc["workflows"])[0]), nil, nil)
	in := asMap(eng["inputs"])
	if eng["type"] != "chain" || in["task"] != "9.2" || in["profile"] != "protocol-v1.21" || len(asList(eng["stages"])) != 2 {
		t.Fatalf("engine = %v", eng)
	}
}
