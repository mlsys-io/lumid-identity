package handler

import (
	"strings"
	"testing"
)

func TestSessionGPUImagesAddTheChemistrySimulatorOnlyToSessions(t *testing.T) {
	t.Setenv("SANDBOX_SESSION_GPU_IMAGES", "")
	t.Setenv("MEASURE_MLSYS_SANDBOX_IMAGES", "")
	chem := "ghcr.io/mlsys-io/hello-mlsys-agent-sandbox@sha256:c536bc9155ca53055792b14515e886b2dd87d069fdf5c3c073eb5c4cef52577a"

	tag, ref, ok := sessionGPUImage(chem)
	if !ok || tag != "onb-chem-sim-0.1.0" || ref != chem {
		t.Fatalf("session by ref: got %q %q %v", tag, ref, ok)
	}
	if _, _, ok := sessionGPUImage("onb-chem-sim-0.1.0"); !ok {
		t.Fatal("session by tag: refused")
	}
	for _, r := range sandboxImages() {
		if strings.Contains(r, "c536bc9155ca") {
			t.Fatal("measurement must not accept the chemistry simulator image")
		}
	}
	// Asking for nothing still gives the design sandbox, not the simulator.
	if tag, _, ok := sessionGPUImage(""); !ok || tag != sandboxDesignTag {
		t.Fatalf("default: got %q %v", tag, ok)
	}
	// An unlisted digest stays refused.
	if _, _, ok := sessionGPUImage("ghcr.io/mlsys-io/hello-mlsys-agent-sandbox@sha256:" + strings.Repeat("0", 64)); ok {
		t.Fatal("unlisted digest accepted")
	}
}
