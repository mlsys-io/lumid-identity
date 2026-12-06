package handler

import (
	"strings"
	"testing"
)

// A workflow's feedback can measure with a service (2026-12-06); the save check
// mirrors LumidOS spec_v2.modules_errors.
func TestSpecFeedbackMeasure(t *testing.T) {
	const sim = "a3f48236/mlsys-research.simulate"
	mod := map[string]any{"id": "own", "image": "ghcr.io/a/b@sha256:" + strings.Repeat("1", 64), "run": "python -m x"}
	wf := func(id string, fb ...map[string]any) map[string]any {
		l := []any{}
		for _, f := range fb {
			l = append(l, f)
		}
		return map[string]any{"id": id, "steps": map[string]any{"python": "x"}, "feedback": l}
	}
	doc := func(ws ...any) map[string]any { return map[string]any{"modules": []any{mod}, "workflows": ws} }

	ok := doc(wf("ok", map[string]any{"module": "own"}, map[string]any{"module": sim, "inputs": map[string]any{"task": "9.2"}, "gate": "meets_constraints >= 1"}),
		wf("label", map[string]any{"step": "sim", "service": "mlsys-simulator"}))
	if err := specModulesError(ok); err != nil {
		t.Fatalf("a good spec was refused: %v", err)
	}
	cases := []struct {
		doc  map[string]any
		want string
	}{
		{doc(wf("w", map[string]any{"module": "nope"})), "not a module of this app"},
		{doc(wf("w", map[string]any{"module": sim, "inputs": "task=9.2"})), "inputs is a mapping"},
		{doc(wf("w", map[string]any{"step": "Two Words", "module": sim})), "short slug"},
		{doc(wf("w", map[string]any{"module": sim}, map[string]any{"module": sim})), `both called "simulate"`},
		{doc(map[string]any{"id": "c", "steps": map[string]any{"workflows": []any{map[string]any{"module": sim}}}, "feedback": []any{map[string]any{"module": sim}}}), `both called "simulate"`},
		{doc(wf("m", map[string]any{"module": sim}), map[string]any{"id": "m__steps", "steps": map[string]any{"python": "y"}}), `"m__steps" is kept for its steps`},
	}
	for i, c := range cases {
		err := specModulesError(c.doc)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("case %d: want %q, got %v", i, c.want, err)
		}
	}
}
