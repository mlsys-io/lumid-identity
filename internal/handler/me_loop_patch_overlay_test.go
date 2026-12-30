package handler

import (
	"testing"
	"time"

	"lumid_identity/models"
)

func TestLoopPatchesFromAppliedIntents(t *testing.T) {
	at := func(m int) *time.Time { x := time.Date(2026, 11, 29, 6, m, 0, 0, time.UTC); return &x }
	rows := []models.MeAppIntent{ // newest first
		{Payload: `{"app":"quant-research","loop":"kol_backtests","enabled":false}`, Result: `{"ok":true}`, CompletedAt: at(44)},
		{Payload: `{"app":"quant-research","loop":"screen","schedule":"0 * * * *"}`, Result: `{"ok":false,"error":"bad cron"}`, CompletedAt: at(40)},
		{Payload: `{"app":"quant-research","loop":"kol_backtests","enabled":true,"schedule":"35 */3 * * *"}`, CompletedAt: at(30)},
		{Payload: `{"app":"quant-research-e2e","loop":"kol_backtests","enabled":true}`, CompletedAt: at(20)},
	}
	got := loopPatchesFrom(rows, nil, "quant-research")
	k := got["kol_backtests"]
	if k.Enabled == nil || *k.Enabled || k.Schedule == nil || *k.Schedule != "35 */3 * * *" {
		t.Fatalf("kol_backtests = %+v", k)
	}
	if _, ok := got["screen"]; ok {
		t.Fatalf("a failed patch must not overlay: %+v", got["screen"])
	}
	// A reinstall after the patches: the spec's values again.
	reinstall := []models.MeAppIntent{{CompletedAt: at(50)}}
	if n := len(loopPatchesFrom(rows, reinstall, "quant-research")); n != 0 {
		t.Fatalf("after a reinstall: %d patches", n)
	}
}
