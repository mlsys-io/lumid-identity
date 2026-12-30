package handler

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestRedactQuotaLeaksNothing(t *testing.T) {
	in := []quotaResult{
		{Email: "secret-b@corp.com", Label: "denmark", PoolID: "vip", Error: "boom token=abc", Severity: "ok", FiveHourPct: 10},
		{Email: "secret-a@corp.com", PoolID: "default", RevokeReason: "invalid_grant", FiveHourPct: 20},
	}
	out := redactQuota(in)
	b, _ := json.Marshal(out)
	for _, bad := range []string{"secret", "corp.com", "denmark", "vip", "boom", "invalid_grant"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("redacted output leaks %q: %s", bad, b)
		}
	}
	if out[0].Name != "Account 1" || out[0].FiveHourPct != 20 {
		t.Fatalf("unexpected order/naming: %+v", out)
	}
}
