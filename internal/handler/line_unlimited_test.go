package handler

import "testing"

// An admin is passed over by no per-person running quota; everyone else still is.
func TestAdmitSkipsQuotaForAdmins(t *testing.T) {
	prev := lineUnlimited
	defer func() { lineUnlimited = prev }()
	lineUnlimited = func(sub string) bool { return sub == "admin" }
	rows := []lineRow{
		{Key: "a1", Sub: "admin", Admitted: true}, {Key: "a2", Sub: "admin"}, {Key: "a3", Sub: "admin"},
		{Key: "u1", Sub: "user", Admitted: true}, {Key: "u2", Sub: "user"},
	}
	got := admit(rows, lineSupply{Capacity: 8, PerUserRunning: 1})
	want := map[string]bool{"a2": true, "a3": true}
	if len(got) != len(want) {
		t.Fatalf("admitted %v, want a2 a3 only", got)
	}
	for _, k := range got {
		if !want[k] {
			t.Fatalf("admitted %v, want a2 a3 only", got)
		}
	}
}

// measureQuota answers an admin before it reads anything.
func TestMeasureQuotaSkipsAdmins(t *testing.T) {
	prev := lineUnlimited
	defer func() { lineUnlimited = prev }()
	lineUnlimited = func(sub string) bool { return sub == "admin" }
	if why, _ := measureQuota("admin", true, false); why != "" {
		t.Fatalf("admin refused: %s", why)
	}
}
