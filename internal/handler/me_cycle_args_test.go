package handler

import (
	"reflect"
	"testing"
)

func TestRunArgsFromKeepsSmallStringMaps(t *testing.T) {
	got := runArgsFrom(map[string]any{"city": "Singapore", "cities": []any{"A", "B"}, "bad": map[string]any{}})
	if !reflect.DeepEqual(got, map[string]any{"city": "Singapore", "cities": []any{"A", "B"}}) {
		t.Fatalf("got %v", got)
	}
	if runArgsFrom(nil) != nil || runArgsFrom("x") != nil || runArgsFrom(map[string]any{}) != nil {
		t.Fatal("nothing to show must be nil")
	}
	big := map[string]any{}
	for _, k := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m"} {
		big[k] = "x"
	}
	if runArgsFrom(big) != nil {
		t.Fatal("more than 12 names is not shown")
	}
}
