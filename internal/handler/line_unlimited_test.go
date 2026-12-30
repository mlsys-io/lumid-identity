package handler

import "testing"

func withScale(t *testing.T, f func(string) int) {
	prev := lineScale
	t.Cleanup(func() { lineScale = prev })
	lineScale = f
}

// Operator 2026-12-14: super_admin has no per-person limit, admin has 2x.
func TestRoleLimitScale(t *testing.T) {
	for role, want := range map[string]int{"super_admin": 0, "admin": 2, "user": 1, "": 1} {
		if got := roleLimitScale(role); got != want {
			t.Fatalf("%q: %d, want %d", role, got, want)
		}
	}
	withScale(t, func(sub string) int { return roleLimitScale(sub) })
	if personLimit("super_admin", 4) != 0 || personLimit("admin", 4) != 8 || personLimit("user", 4) != 4 {
		t.Fatal("personLimit does not scale 0/2x/1x")
	}
	if personLimit("admin", 0) != 0 {
		t.Fatal("an unset limit stays unset")
	}
}

// admit: a super_admin is passed over by no running quota, an admin at 2x, a user at 1x.
func TestAdmitScalesQuotaByRole(t *testing.T) {
	withScale(t, func(sub string) int { return roleLimitScale(sub) })
	rows := []lineRow{
		{Key: "s1", Sub: "super_admin", Admitted: true}, {Key: "s2", Sub: "super_admin"}, {Key: "s3", Sub: "super_admin"},
		{Key: "a1", Sub: "admin", Admitted: true}, {Key: "a2", Sub: "admin"}, {Key: "a3", Sub: "admin"},
		{Key: "u1", Sub: "user", Admitted: true}, {Key: "u2", Sub: "user"},
	}
	got := admit(rows, lineSupply{Capacity: 16, PerUserRunning: 1})
	want := map[string]bool{"s2": true, "s3": true, "a2": true}
	if len(got) != len(want) {
		t.Fatalf("admitted %v, want s2 s3 a2", got)
	}
	for _, k := range got {
		if !want[k] {
			t.Fatalf("admitted %v, want s2 s3 a2", got)
		}
	}
}

// measureQuota answers a super_admin before it reads anything.
func TestMeasureQuotaSkipsSuperAdmin(t *testing.T) {
	withScale(t, func(sub string) int { return roleLimitScale(sub) })
	if why, _ := measureQuota("super_admin", true, false); why != "" {
		t.Fatalf("super_admin refused: %s", why)
	}
}
