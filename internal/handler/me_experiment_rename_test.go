package handler

import "testing"

func TestWorkflowRunQueueUsesExperimentAndVersion(t *testing.T) {
	name, out, err := resolveCanonicalTool("workflow_run", map[string]any{
		"mode": "queue", "agent": "app", "experiment": "exp1", "version": "v2", "samples": 3})
	if err != nil || name != "dispatch_experiment_arm" || out["experiment"] != "exp1" || out["arm"] != "v2" || out["app"] != "app" {
		t.Fatalf("new shape = %s %v %v", name, out, err)
	}
}

func TestWorkflowRunQueueLegacyStudyAliasStillWorks(t *testing.T) {
	name, out, err := resolveCanonicalTool("workflow_run", map[string]any{
		"mode": "queue", "agent": "app", "study": "exp1", "experiment": "armA"})
	if err != nil || name != "dispatch_experiment_arm" || out["experiment"] != "exp1" || out["arm"] != "armA" {
		t.Fatalf("legacy shape = %s %v %v", name, out, err)
	}
	if _, _, err := resolveCanonicalTool("workflow_run", map[string]any{"mode": "queue", "agent": "app", "experiment": "x"}); err == nil {
		t.Fatal("missing version accepted")
	}
}
