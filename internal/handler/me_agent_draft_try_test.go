package handler

import (
	"reflect"
	"strings"
	"testing"
)

// The chat ran a saved workflow with {city: Singapore}; it took no city, the
// value was ignored and the chat said it was used. Now the run is refused, in
// words that point at draft_try.
func TestInputProblemWordsRefusesArgumentsTheWorkflowDoesNotTake(t *testing.T) {
	got := inputProblemWords("umbrella", map[string]bool{"forecast": true}, map[string]any{"city": "Singapore"})
	for _, want := range []string{"Nothing was run", `"umbrella" takes only forecast, not city`, "draft_try"} {
		if !strings.Contains(got, want) {
			t.Fatalf("%q missing %q", got, want)
		}
	}
	if got := inputProblemWords("umbrella", map[string]bool{}, map[string]any{"city": "x"}); !strings.Contains(got, "takes no inputs") {
		t.Fatalf("no-inputs wording: %q", got)
	}
	if got := inputProblemWords("umbrella", map[string]bool{"city": true}, map[string]any{"city": "Singapore", "variant": "v2", "cases": "a"}); got != "" {
		t.Fatalf("a declared input (and run-shaping keys) must pass: %q", got)
	}
}

func TestDraftTryInputsMergesDefaultsAndMakesRows(t *testing.T) {
	wf := "inputs:\n  city: [Paris]\n  units: [metric]\nops: []\n"
	got := draftTryInputs(map[string]any{"city": "Singapore"}, wf)
	want := map[string]any{"city": []any{"Singapore"}, "units": []any{"metric"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := draftTryInputs(nil, "ops: []\n"); !reflect.DeepEqual(got, map[string]any{"run": []any{"1"}}) {
		t.Fatalf("no inputs at all → one row: %v", got)
	}
	if got := draftTryInputs(map[string]any{"n": 3.0, "cities": []any{"A", "B"}}, "ops: []\n"); !reflect.DeepEqual(got, map[string]any{"n": []any{"3"}, "cities": []any{"A", "B"}}) {
		t.Fatalf("scalars become one row, lists stay: %v", got)
	}
}

func TestDraftTryToolTakesTheDraftAndItsInputs(t *testing.T) {
	props := draftTryToolDef()["input_schema"].(map[string]any)["properties"].(map[string]any)
	for _, k := range []string{"steps", "fetch", "outputs", "steps_yaml", "inputs", "job_id"} {
		if _, ok := props[k]; !ok {
			t.Fatalf("draft_try has no %q", k)
		}
	}
}

// The empty-answer nudge keeps roles alternating: it joins the last user
// message (after tool results), or follows an assistant one.
func TestAppendUserTextKeepsRolesAlternating(t *testing.T) {
	msgs := []map[string]any{{"role": "user", "content": []map[string]any{{"type": "tool_result", "tool_use_id": "x"}}}}
	got := appendUserText(msgs, "answer now")
	if len(got) != 1 {
		t.Fatalf("joined, not appended: %d messages", len(got))
	}
	c := got[0]["content"].([]map[string]any)
	if len(c) != 2 || c[1]["text"] != "answer now" || c[0]["type"] != "tool_result" {
		t.Fatalf("content = %v", c)
	}
	if len(msgs[0]["content"].([]map[string]any)) != 1 {
		t.Fatal("the original message was changed in place")
	}
	got = appendUserText([]map[string]any{{"role": "user", "content": "hi"}}, "answer now")
	if got[0]["content"] != "hi\n\nanswer now" {
		t.Fatalf("string content: %v", got[0]["content"])
	}
	got = appendUserText([]map[string]any{{"role": "assistant", "content": "x"}}, "answer now")
	if len(got) != 2 || got[1]["role"] != "user" {
		t.Fatalf("after an assistant message: %v", got)
	}
}
