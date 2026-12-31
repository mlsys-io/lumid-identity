package handler

import (
	"testing"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

func claudeAnchors(sub string, seven time.Time) []models.ClaudePoolWindow {
	return []models.ClaudePoolWindow{{UserSub: sub, FiveHourAnchor: seven, SevenDayAnchor: seven}}
}

func TestClaudeAnchorSignature(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	from := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	sig := func(at time.Time) string { return claudeAnchorSignature(now, claudeAnchors("u", at), from, to) }
	if a, b := sig(from.Add(-time.Hour)), sig(from.Add(-30*time.Hour)); a != b || a != "u=all" {
		t.Errorf("an anchor before the day must not matter where it is: %q %q", a, b)
	}
	for name, at := range map[string]time.Time{"after the day": to, "expired": now.Add(-8 * 24 * time.Hour)} {
		if got := sig(at); got != "u=none" {
			t.Errorf("%s: %q, want u=none", name, got)
		}
	}
	if a, b := sig(from.Add(time.Hour)), sig(from.Add(2*time.Hour)); a == b {
		t.Errorf("two anchors inside the day cut it differently, got %q for both", a)
	}
}

// TEST_MYSQL_DSN=... go test ./internal/handler -run ClaudeUsageSlices
//
// A finished day comes from memory, until a window that cuts it moves.
func TestClaudeUsageSlicesKeepFinishedDays(t *testing.T) {
	db := setupAdminClaudeUsageDB(t)
	sub := "00000000-0000-4000-8000-00000000a0b1"
	clear := func() {
		db.Where("user_sub = ?", sub).Delete(&models.UsageEvent{})
		db.Where("user_sub = ?", sub).Delete(&models.ClaudePoolWindow{})
	}
	clear()
	t.Cleanup(clear)
	now := time.Now().UTC()
	old := now.Add(-3 * 24 * time.Hour).Truncate(24 * time.Hour).Add(12 * time.Hour) // the middle of a finished day
	add := func(at time.Time, tokens int) {
		t.Helper()
		if err := db.Create(&models.UsageEvent{UserSub: sub, Ts: at, Kind: "claude_proxy", Model: "claude-sonnet-5", InputTokens: tokens}).Error; err != nil {
			t.Fatal(err)
		}
	}
	db.Create(&models.ClaudePoolWindow{UserSub: sub, FiveHourAnchor: now.Add(-time.Hour), SevenDayAnchor: now.Add(-6 * 24 * time.Hour)})
	add(old, 100)
	add(now.Add(-time.Minute), 10)

	read := func() (seven, trailing int) {
		t.Helper()
		var anchors []models.ClaudePoolWindow
		if err := common.DB.Find(&anchors).Error; err != nil {
			t.Fatal(err)
		}
		slices, err := claudeUsageSlices(now, anchors)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range slices {
			if s.UserSub != sub {
				continue
			}
			trailing += s.raw()
			if s.InSeven {
				seven += s.raw()
			}
		}
		return
	}
	if seven, trailing := read(); seven != 110 || trailing != 110 {
		t.Fatalf("first read: 7d window %d, trailing %d, want 110 and 110", seven, trailing)
	}
	add(old, 1000)                  // finished day: not read again
	add(now.Add(-2*time.Second), 5) // open day: read every time
	if seven, trailing := read(); seven != 115 || trailing != 115 {
		t.Fatalf("second read: 7d window %d, trailing %d, want 115 and 115", seven, trailing)
	}
	// The window rolls to an hour after the old events: that day is read again.
	db.Model(&models.ClaudePoolWindow{}).Where("user_sub = ?", sub).Update("seven_day_anchor", old.Add(time.Hour))
	if seven, trailing := read(); seven != 15 || trailing != 1115 {
		t.Fatalf("after the window moved: 7d window %d, trailing %d, want 15 and 1115", seven, trailing)
	}
}
