package handler

import "testing"

func TestCyclesLimit(t *testing.T) {
	for in, want := range map[string]int{"": 50, "x": 50, "-3": 50, "0": 50, "100": 100, "5000": 1000} {
		if got := cyclesLimit(in); got != want {
			t.Errorf("cyclesLimit(%q)=%d want %d", in, got, want)
		}
	}
}
