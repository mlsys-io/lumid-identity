package handler

import "testing"

func TestCyclesLimit(t *testing.T) {
	for in, want := range map[string]int{"": 50, "x": 50, "-3": 50, "0": 50, "100": 100, "5000": 1000} {
		if got := cyclesLimit(in); got != want {
			t.Errorf("cyclesLimit(%q)=%d want %d", in, got, want)
		}
	}
}

func TestFilterCyclesOfStudy(t *testing.T) {
	rows := []cycleListItem{
		{Ts: "1", Args: map[string]any{"study": "e1"}, BranchLabel: "a"},
		{Ts: "2", Args: map[string]any{"study": "e2"}, BranchLabel: "a"},
		{Ts: "3", BranchLabel: "a"},
		{Ts: "4", BranchLabel: "z"},
	}
	got := filterCyclesOfStudy(rows, "e1", "a,b")
	if len(got) != 2 || got[0].Ts != "1" || got[1].Ts != "3" {
		t.Fatalf("got %+v", got)
	}
	if n := len(filterCyclesOfStudy(rows, "", "a")); n != 4 {
		t.Fatalf("no study must keep all, got %d", n)
	}
}
