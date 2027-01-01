package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func resetLoopsMemo() { loopsMemo.Lock(); loopsMemo.doc = nil; loopsMemo.Unlock() }

func withLoopsRedis(t *testing.T) {
	t.Helper()
	withMiniRedis(t)
	resetLoopsMemo()
	t.Cleanup(resetLoopsMemo)
}

func publishLoops(t *testing.T, index, count int, at time.Time, loops ...map[string]any) {
	t.Helper()
	doc := map[string]any{"generated_at": at.UTC().Format(time.RFC3339), "loops": loops,
		"apps": []map[string]any{{"app": "ops"}}}
	if count > 0 {
		doc["shard_index"], doc["shard_count"] = index, count
	}
	b, _ := json.Marshal(doc)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(b))
	InternalLoopsSummary(c)
	if w.Code != http.StatusOK {
		t.Fatalf("publish: %d %s", w.Code, w.Body)
	}
	resetLoopsMemo()
}

func loop(sub, name string, extra ...any) map[string]any {
	m := map[string]any{"app": "ops", "loop": name, "schedule": "0 7 * * *", "tenant_sub": sub}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i].(string)] = extra[i+1]
	}
	return m
}

// Three parts of the scheduler used to overwrite each other's loops.
func TestEveryShardIsKept(t *testing.T) {
	withLoopsRedis(t)
	now := time.Now()
	for i := 0; i < 3; i++ {
		publishLoops(t, i, 3, now, loop(fmt.Sprintf("user-%d", i), "bugs"))
	}
	publishLoops(t, 1, 3, now, loop("user-1", "bugs"), loop("user-1", "speed"))
	doc, ok := loadLoopsSummary(context.Background())
	if !ok || len(doc.Loops) != 4 {
		t.Fatalf("want 4 loops from 3 parts, got %d", len(doc.Loops))
	}
	if len(doc.Apps) != 1 {
		t.Fatalf("one app, listed %d times", len(doc.Apps))
	}
}

func TestOldSchedulerAndScaleDown(t *testing.T) {
	withLoopsRedis(t)
	now := time.Now()
	publishLoops(t, 0, 0, now, loop("user-0", "bugs"))
	if doc, ok := loadLoopsSummary(context.Background()); !ok || len(doc.Loops) != 1 {
		t.Fatalf("a scheduler that names no part must still be read: %v %d", ok, len(doc.Loops))
	}
	publishLoops(t, 0, 3, now.Add(-time.Minute), loop("user-0", "bugs"))
	publishLoops(t, 2, 3, now.Add(-time.Hour), loop("user-2", "bugs"))
	doc, _ := loadLoopsSummary(context.Background())
	if len(doc.Loops) != 2 {
		t.Fatalf("the old key must not double the new ones: %d", len(doc.Loops))
	}
	if time.Since(doc.GeneratedAt) < 30*time.Minute {
		t.Fatal("one silent part must make the joined report stale")
	}
	publishLoops(t, 0, 2, now, loop("user-0", "bugs"), loop("user-2", "bugs"))
	doc, _ = loadLoopsSummary(context.Background())
	if len(doc.Loops) != 2 || time.Since(doc.GeneratedAt) > time.Minute {
		t.Fatalf("parts of the former size must be dropped: %d, %s", len(doc.Loops), doc.GeneratedAt)
	}
}

func TestApplyScheduleState(t *testing.T) {
	withLoopsRedis(t)
	now := time.Now()
	why := "commands/bugs.py import failed — No module named 'sdk'"
	rejected := []any{"schedule_problem", "rejected", "schedule_problem_reason", why}
	publishLoops(t, 0, 2, now,
		loop("me", "bugs", rejected...), loop("me", "paused", rejected...),
		loop("me", "speed", "next_run_ts", 1.8e9), loop("", "shared", rejected...),
		loop("other", "infra", rejected...))
	publishLoops(t, 1, 2, now.Add(-time.Hour), loop("me", "silent", rejected...))
	row := func(name string, tenant, enabled bool) WorkflowRow {
		return WorkflowRow{Kind: "scheduled", App: "ops", Name: name, Tenant: tenant, Enabled: enabled}
	}
	rows := []WorkflowRow{row("bugs", true, true), row("paused", true, false), row("speed", true, true),
		row("shared", false, true), row("infra", true, true), row("silent", true, true)}
	applyScheduleState(context.Background(), "me", rows, now)

	want := []struct {
		kind, reason string
		next         float64
	}{{"rejected", why, 0}, {"", "", 0}, {"", "", 1.8e9}, {"rejected", "", 0}, {"", "", 0}, {"", "", 0}}
	for i, w := range want {
		r := rows[i]
		if r.ScheduleProblem != w.kind || r.ScheduleProblemReason != w.reason || r.NextRunTS != w.next {
			t.Errorf("%s: got %q %q %v, want %+v", r.Name, r.ScheduleProblem, r.ScheduleProblemReason, r.NextRunTS, w)
		}
	}
}

// A refused loop that once ran fine must not read "ok" on the health list.
func TestHealthListSaysARefusedLoopFails(t *testing.T) {
	withLoopsRedis(t)
	now := time.Now()
	publishLoops(t, 0, 1, now, loop("me", "bugs", "last_run_ts", float64(now.Unix()),
		"schedule_problem", "rejected", "schedule_problem_reason", "no such module"))
	for range 2 { // the joined doc is shared: reading it must not change it
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		c.Set(loopsTenantScopeKey, "me")
		if !adminLoopsFromCache(c) {
			t.Fatal("no cached doc")
		}
		var out struct {
			Data struct{ Loops []loopRow }
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		l := out.Data.Loops
		if len(l) != 1 || l[0].Status != "failing" || len(l[0].LastErrors) != 1 || l[0].LastErrors[0].Error != "no such module" {
			t.Fatalf("got %+v", l)
		}
	}
	if doc, _ := loadLoopsSummary(context.Background()); doc.Loops[0].Status != "" {
		t.Fatal("a reader changed the shared doc")
	}
}
