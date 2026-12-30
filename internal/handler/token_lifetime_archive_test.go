package handler

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"testing"
	"time"

	"lumid_identity/models"
)

type fakeArchive map[string][]byte

func (f fakeArchive) ListArchive(string) ([]string, error) {
	var ks []string
	for k := range f {
		ks = append(ks, k)
	}
	return ks, nil
}
func (f fakeArchive) GetArchive(k string) ([]byte, error) { return f[k], nil }

func archiveGz(t *testing.T, rows ...map[string]any) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	enc := json.NewEncoder(zw)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	zw.Close()
	return buf.Bytes()
}

func ue(id int, ts time.Time, kind, model string, in, cr, out int) map[string]any {
	return map[string]any{"id": id, "ts": ts, "kind": kind, "model": model, "user_sub": "u",
		"input_tokens": in, "cache_read_tokens": cr, "cache_creation_tokens": 0, "output_tokens": out}
}

func TestTokenLifetimeArchiveBackfill(t *testing.T) {
	db := lifetimeTestDB(t)
	db.Migrator().DropTable(&models.UsageEvent{})
	if err := db.AutoMigrate(&models.UsageEvent{}); err != nil {
		t.Fatal(err)
	}
	cut := time.Date(2026, 11, 9, 3, 32, 0, 0, time.UTC)
	db.Create(&models.ModelUsageMinute{Source: "claude", Model: "claude-opus-5-5", Minute: cut, Requests: 1, InTokens: 10, OutTokens: 1})
	db.Create(&models.SocKeyUsage{KeyID: 1, Model: "deepseek-v4.1-flash", Minute: cut.Add(time.Hour), Requests: 1, InTokens: 20, OutTokens: 2})
	if err := EnsureTokenLifetimeSeed(db); err != nil {
		t.Fatal(err)
	}
	var seeded models.TokenLifetime
	db.Where("source = ? AND model = ?", lifetimeMetaSource, lifetimeMetaModel).First(&seeded)

	aug := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	arch := fakeArchive{
		"usage_events/20260920T000000Z-1-3.ndjson.gz": archiveGz(t,
			ue(1, aug, "claude_proxy", "claude-opus-5-5", 100, 1000, 7),
			ue(2, aug.Add(time.Hour), "chat", "claude-opus-5-5", 5, 0, 5), // not claude_proxy
			ue(3, aug.Add(2*time.Hour), "claude_proxy", "x-test-2", 40, 0, 4)),
		// The same range archived again after a failed delete: must not count twice.
		"usage_events/20260920T060000Z-1-3.ndjson.gz": archiveGz(t,
			ue(1, aug, "claude_proxy", "claude-opus-5-5", 100, 1000, 7)),
	}
	// Live rows: one before the claude cutoff, one after (already in the minute table),
	// and a non-claude row between the claude and soc cutoffs (before soc's: counted).
	db.Create(&models.UsageEvent{ID: 10, UserSub: "u", Ts: cut.Add(-time.Hour), Kind: "claude_proxy", Model: "claude-sonnet-5-5", InputTokens: 3, CacheReadTokens: 30, OutputTokens: 2})
	db.Create(&models.UsageEvent{ID: 11, UserSub: "u", Ts: cut.Add(time.Minute), Kind: "claude_proxy", Model: "claude-sonnet-5-5", InputTokens: 9, OutputTokens: 9})
	db.Create(&models.UsageEvent{ID: 12, UserSub: "u", Ts: cut.Add(30 * time.Minute), Kind: "claude_proxy", Model: "deepseek-v4.1-flash-1017", InputTokens: 50, OutputTokens: 5})
	db.Create(&models.UsageEvent{ID: 13, UserSub: "u", Ts: cut.Add(2 * time.Hour), Kind: "claude_proxy", Model: "deepseek-v4.1-flash-1017", InputTokens: 70, OutputTokens: 7})

	for i := 0; i < 2; i++ { // a second pass (boot / replica) is a no-op
		if err := backfillLifetimeFromArchive(db, arch); err != nil {
			t.Fatal(err)
		}
	}
	if r := lifetimeOf(t, db, "claude", "claude-opus-5-5"); r.Requests != 2 || r.InTokens != 1110 || r.OutTokens != 8 || !r.Since.Equal(aug) {
		t.Fatalf("claude opus %+v", r)
	}
	if r := lifetimeOf(t, db, "claude", "claude-sonnet-5-5"); r.Requests != 1 || r.InTokens != 33 || r.OutTokens != 2 {
		t.Fatalf("claude sonnet %+v", r)
	}
	if r := lifetimeOf(t, db, lifetimeProxySource, "x-test-2"); r.Requests != 1 || r.InTokens != 40 {
		t.Fatalf("proxy x-test-2 %+v", r)
	}
	if r := lifetimeOf(t, db, lifetimeProxySource, "deepseek-v4.1-flash-1017"); r.Requests != 1 || r.InTokens != 50 {
		t.Fatalf("proxy deepseek %+v", r)
	}

	var rows []models.TokenLifetime
	db.Find(&rows)
	sum := summarizeLifetime(rows)
	if cs := sum["counting_since"].(*time.Time); cs == nil || !cs.Equal(seeded.Since) {
		t.Fatalf("counting_since = %v, want the seed time %v (the archive marker must not move it)", cs, seeded.Since)
	}
	if s := sum["since"].(*time.Time); s == nil || !s.Equal(aug) {
		t.Fatalf("since = %v, want %v", s, aug)
	}
}
