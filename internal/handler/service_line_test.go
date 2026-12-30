package handler

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"lumid_identity/models"
)

var t0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func at(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }

func TestAdmitIsFirstComeFirstServedUpToCapacity(t *testing.T) {
	rows := []lineRow{
		{Key: "c", Sub: "u3", Arrived: at(3)},
		{Key: "a", Sub: "u1", Arrived: at(1)},
		{Key: "b", Sub: "u2", Arrived: at(2)},
	}
	if got := admit(rows, lineSupply{Capacity: 2, PerUserRunning: 1}); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("admit = %v, want [a b]", got)
	}
	// One slot already busy: only the first waiting one starts.
	rows[1].Admitted = true
	if got := admit(rows, lineSupply{Capacity: 2, PerUserRunning: 1}); !reflect.DeepEqual(got, []string{"b"}) {
		t.Fatalf("admit with one busy = %v, want [b]", got)
	}
}

// Quota first: a user at their running quota waits, and the next person goes ahead.
func TestAdmitPassesOverAUserAtTheirQuota(t *testing.T) {
	rows := []lineRow{
		{Key: "a1", Sub: "A", Arrived: at(1), Admitted: true},
		{Key: "a2", Sub: "A", Arrived: at(2)},
		{Key: "a3", Sub: "A", Arrived: at(3)},
		{Key: "b1", Sub: "B", Arrived: at(4)},
	}
	if got := admit(rows, lineSupply{Capacity: 2, PerUserRunning: 1}); !reflect.DeepEqual(got, []string{"b1"}) {
		t.Fatalf("admit = %v, want [b1]", got)
	}
	// With a quota of 2, A's next one is first again (arrival order).
	if got := admit(rows, lineSupply{Capacity: 3, PerUserRunning: 2}); !reflect.DeepEqual(got, []string{"a2", "b1"}) {
		t.Fatalf("admit quota 2 = %v, want [a2 b1]", got)
	}
}

func TestAdmitNothingWhilePausedOrWithNoCapacity(t *testing.T) {
	rows := []lineRow{{Key: "a", Sub: "u1", Arrived: at(1)}}
	if got := admit(rows, lineSupply{Capacity: 2, PerUserRunning: 1, Paused: true}); got != nil {
		t.Errorf("paused admitted %v", got)
	}
	if got := admit(rows, lineSupply{Capacity: 0, PerUserRunning: 1}); got != nil {
		t.Errorf("capacity 0 admitted %v", got)
	}
	// Capacity lowered under what is running: nobody new starts.
	busy := []lineRow{{Key: "x", Sub: "u1", Arrived: at(0), Admitted: true}, {Key: "y", Sub: "u2", Arrived: at(0), Admitted: true},
		{Key: "z", Sub: "u3", Arrived: at(1)}}
	if got := admit(busy, lineSupply{Capacity: 1, PerUserRunning: 1}); got != nil {
		t.Errorf("over capacity admitted %v", got)
	}
}

func TestLineViewSaysPlaceHoldAndETA(t *testing.T) {
	rows := []lineRow{
		{Key: "a1", Sub: "A", Arrived: at(1), Admitted: true},
		{Key: "a2", Sub: "A", Arrived: at(2)},
		{Key: "b1", Sub: "B", Arrived: at(3)},
	}
	med := 120.0
	s := lineSupply{Capacity: 1, PerUserRunning: 1}
	v := lineView(rows, s, "b1", &med)
	if v.Position != 2 || v.Ahead != 1 || v.Busy != 1 || v.Waiting != 2 || v.Held != "" || v.Admitted {
		t.Fatalf("b1 = %+v", v)
	}
	if v.ETAS == nil || *v.ETAS != 240 {
		t.Errorf("b1 eta = %v, want 240", v.ETAS)
	}
	if a2 := lineView(rows, s, "a2", nil); a2.Position != 1 || a2.Held != "your_quota" || a2.ETAS != nil {
		t.Errorf("a2 = %+v", a2)
	}
	if a1 := lineView(rows, s, "a1", &med); !a1.Admitted || a1.Position != 0 {
		t.Errorf("a1 = %+v", a1)
	}
	s.Paused = true
	if p := lineView(rows, s, "b1", &med); p.Held != "paused" || p.ETAS != nil {
		t.Errorf("paused = %+v", p)
	}
}

func TestMedianNeedsThreeSamples(t *testing.T) {
	if medianOf([]float64{10, 20}) != nil {
		t.Error("a median from two samples")
	}
	if m := medianOf([]float64{30, 10, 20}); m == nil || *m != 20 {
		t.Errorf("median = %v", m)
	}
	if m := medianOf([]float64{10, 20, 30, 40}); m == nil || *m != 25 {
		t.Errorf("even median = %v", m)
	}
}

func TestAliasesMatchNamesAndPublicModules(t *testing.T) {
	al := "mlsys-simulator,mlsys-research.simulate"
	for name, want := range map[string]bool{
		"mlsys-simulator":                       true,
		"mlsys-research.simulate":               true,
		"a3f48236-ffe9/mlsys-research.simulate": true,
		"mlsys-research.compose":                false,
		"x-mlsys-simulator":                     false,
		"my-mlsys-research.simulate":            false,
	} {
		if got := aliasMatches(al, name); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

func TestServicePatchValidatesInWords(t *testing.T) {
	s := models.ServiceCatalog{ID: "x", Tier: "app"}
	n := func(v int) *int { return &v }
	tr, fa := true, false
	reason := "maintenance until 3 pm"
	if _, why := servicePatch(s, n(65), nil, nil, nil, nil, nil, nil); !strings.Contains(why, "capacity must be from 0 to 64") {
		t.Errorf("capacity 65: %q", why)
	}
	if _, why := servicePatch(s, nil, n(0), nil, nil, nil, nil, nil); why == "" {
		t.Error("per-user running 0 accepted")
	}
	if _, why := servicePatch(s, nil, nil, nil, nil, nil, nil, json.RawMessage(`[1]`)); !strings.Contains(why, "JSON object") {
		t.Errorf("setup array: %q", why)
	}
	upd, why := servicePatch(s, n(3), n(2), nil, nil, &tr, &reason, json.RawMessage(`{"b":1,"a":"x"}`))
	if why != "" || upd["capacity"] != 3 || upd["paused"] != true || upd["paused_reason"] != reason ||
		upd["default_setup"] != `{"a":"x","b":1}` {
		t.Fatalf("patch = %v %q", upd, why)
	}
	// Resuming clears the reason.
	if upd, _ := servicePatch(models.ServiceCatalog{Paused: true}, nil, nil, nil, nil, &fa, nil, nil); upd["paused_reason"] != "" {
		t.Errorf("resume kept the reason: %v", upd)
	}
}

func TestServiceLineWords(t *testing.T) {
	eta := 360
	cases := map[string]lineInfo{
		"#3 in line for Backtest · about 6 min":                        {Title: "Backtest", Position: 3, ETAS: &eta},
		"waiting for your earlier Backtest run to finish (#1 in line)": {Title: "Backtest", Position: 1, Held: "your_quota"},
		"Backtest is paused: upgrading the worker":                     {Title: "Backtest", Position: 1, Held: "paused", PausedReason: "upgrading the worker"},
		"Backtest is paused by its owner":                              {Title: "Backtest", Position: 1, Held: "paused"},
	}
	for want, l := range cases {
		if got := serviceLineWords(l); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
