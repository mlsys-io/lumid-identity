package handler

// An experiment written under `versions` (the simple scheme) must behave exactly
// like one written under `arms` for every reader and every rewrite.
//
// Round 15: LumidOS patch_experiment now writes `versions: [{id, about, inputs}]`
// for a simple-scheme workflow. Identity reads the spec through the simple-scheme
// normalizer (readSpecAware), which turns versions into arms, so the list, the
// detail and the carry-forward helpers below see arms. These tests pin that: the
// carry paths exist because a rewrite once erased both arms of a finished
// 52-row experiment, and a `versions` entry must not be able to repeat that.

import (
	"os"
	"path/filepath"
	"testing"
)

func writeVersionsFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	spec := "name: demo\n" +
		"workflows:\n" +
		"- id: simulate\n" +
		"  steps: {python: simulate}\n" +
		"experiments:\n" +
		"- id: sla\n" +
		"  workflow: simulate\n" +
		"  metric: {name: goodput, higher_is_better: true}\n" +
		"  dataset_id: d1\n" +
		"  versions:\n" +
		"  - id: c8\n" +
		"    about: Concurrency 8\n" +
		"    inputs:\n" +
		"      max_concurrency: 8\n" +
		"      overrides: {serving.max_concurrency: 8}\n" +
		"  - id: c16\n" +
		"    inputs: {max_concurrency: 16}\n"
	if err := os.WriteFile(filepath.Join(dir, ".xpcloud.yaml"), []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func versionsRow(t *testing.T) map[string]any {
	t.Helper()
	rows := loadAppExperimentsFor("", "", writeVersionsFixture(t))
	for _, r := range rows {
		if r["id"] == "sla" {
			return r
		}
	}
	t.Fatalf("experiment sla not listed: %#v", rows)
	return nil
}

func TestVersionsFormListsAsDeclaredArms(t *testing.T) {
	arms, _ := versionsRow(t)["arms"].([]map[string]any)
	if len(arms) != 2 {
		t.Fatalf("a versions entry listed %d arms, want 2", len(arms))
	}
	if arms[0]["id"] != "c8" || arms[1]["id"] != "c16" {
		t.Fatalf("ids: %#v", arms)
	}
	if arms[0]["description"] != "Concurrency 8" {
		t.Errorf("about did not become the description: %#v", arms[0])
	}
	if arms[0]["max_concurrency"] != 8 || arms[1]["max_concurrency"] != 16 {
		t.Errorf("inputs were not flattened onto the arm: %#v", arms)
	}
	if _, nested := arms[0]["inputs"]; nested {
		t.Errorf("inputs must be flattened, not nested: %#v", arms[0])
	}
	if ov, _ := arms[0]["overrides"].(map[string]any); ov["serving.max_concurrency"] != 8 {
		t.Errorf("an object input must stay one object: %#v", arms[0]["overrides"])
	}
	if versionsRow(t)["kind"] != "arms" {
		t.Errorf("kind = %v, want arms", versionsRow(t)["kind"])
	}
}

func TestVersionsFormDetailCarriesTheArms(t *testing.T) {
	detail, found := loadExperimentDetailFor("", "", writeVersionsFixture(t), "sla")
	if !found {
		t.Fatal("experiment sla not found in detail")
	}
	if arms, _ := detail["arms"].([]map[string]any); len(arms) != 2 {
		t.Fatalf("detail dropped the versions: %#v", detail["arms"])
	}
}

// A PATCH that does not mention versions must not erase them.
func TestPatchWithoutVersionsCarriesThem(t *testing.T) {
	body := experimentWriteBody{ID: "sla", Criteria: "best_n >= 5"}
	hydratePatchBody(&body, versionsRow(t))
	if len(body.Arms) != 2 {
		t.Fatalf("a PATCH erased a versions entry's arms: got %d", len(body.Arms))
	}
	payload := map[string]any{}
	experimentCarryOnto(payload, versionsRow(t))
	if arms, _ := payload["arms"].([]map[string]any); len(arms) != 2 {
		t.Fatalf("the chat path's carry dropped them: %#v", payload["arms"])
	}
}

// A POST with no arms on an entry that declares versions would replace the whole
// definition and delete them: the guard counts them like arms.
func TestPostGuardCountsVersions(t *testing.T) {
	decl := versionsRow(t)
	existing, _ := decl["arms"].([]map[string]any)
	if len(existing) == 0 {
		t.Fatal("the POST guard would see no arms on a versions entry and let it be wiped")
	}
}
