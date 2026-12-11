package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
)

// Only what the run page shows survives: known statuses, short text, at most 6 numbers; outputs never.
func TestCleanProgressSteps(t *testing.T) {
	in := []map[string]any{
		{"id": "gpu", "status": "running", "started_at": 100.5, "outputs": map[string]any{"x": 1}},
		{"id": "sim", "status": "done", "duration_s": 3.2, "measured_on": strings.Repeat("m", 500),
			"metrics": map[string]any{"a": 1.0, "b": 2.0, "c": 3.0, "d": 4.0, "e": 5.0, "f": 6.0, "g": 7.0, "s": "text"}},
		{"id": "bad", "status": "exploded"},
		{"status": "done"},
	}
	out := cleanProgressSteps(in)
	if len(out) != 2 {
		t.Fatalf("kept %d steps, want 2: %v", len(out), out)
	}
	if _, has := out[0]["outputs"]; has || out[0]["started_at"] != 100.5 || out[0]["status"] != "running" {
		t.Fatalf("running step = %v", out[0])
	}
	if len(out[1]["measured_on"].(string)) != 300 || len(out[1]["metrics"].(map[string]any)) != 6 {
		t.Fatalf("done step = %v", out[1])
	}
	many := make([]map[string]any, 100)
	for i := range many {
		many[i] = map[string]any{"id": "s", "status": "pending"}
	}
	if n := len(cleanProgressSteps(many)); n != runProgressMaxSteps {
		t.Fatalf("kept %d, want %d", n, runProgressMaxSteps)
	}
}

// A running step's progress inside it is kept, cleaned; junk is dropped.
func TestCleanProgressStepsKeepsStepProgress(t *testing.T) {
	out := cleanProgressSteps([]map[string]any{
		{"id": "a", "status": "running", "progress": map[string]any{
			"done": 12.0, "total": 40.0, "unit": strings.Repeat("u", 50),
			"text": strings.Repeat("·", 200), "at": 1765440000.5, "secret": "x"}},
		{"id": "b", "status": "running", "progress": map[string]any{"done": -1.0, "unit": "x"}},
		{"id": "c", "status": "running", "progress": "12 of 40"},
	})
	p, ok := out[0]["progress"].(map[string]any)
	if !ok || p["done"] != 12.0 || p["total"] != 40.0 || p["at"] != 1765440000.5 || p["secret"] != nil {
		t.Fatalf("progress = %v", out[0]["progress"])
	}
	if len(p["unit"].(string)) != 24 || !utf8.ValidString(p["text"].(string)) || len(p["text"].(string)) > 300 {
		t.Fatalf("unit/text not clipped cleanly: %q %q", p["unit"], p["text"])
	}
	if _, has := out[1]["progress"]; has {
		t.Fatalf("negative done + bare unit kept: %v", out[1])
	}
	if _, has := out[2]["progress"]; has {
		t.Fatalf("non-object progress kept: %v", out[2])
	}
}

func postProgress(t *testing.T, body any) *httptest.ResponseRecorder {
	t.Helper()
	gin.SetMode(gin.TestMode)
	b, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/internal/app-run-progress", bytes.NewReader(b))
	c.Request.Header.Set("Content-Type", "application/json")
	InternalAppRunProgress(c)
	return w
}

// The runner's snapshot is kept per run, the newest wins, it expires, and a pressed moment finds the run.
func TestRunProgressRoundTrip(t *testing.T) {
	mr := withMiniRedis(t)
	ctx := context.Background()
	w := postProgress(t, gin.H{"user_sub": "u1", "app": "my-serving-lab", "loop": "gpu_check", "run_ts": "20261211T074643Z",
		"current": "gpu", "at": 1.0, "steps": []gin.H{{"id": "sim", "status": "done"}, {"id": "gpu", "status": "running"}}})
	if w.Code != http.StatusOK {
		t.Fatalf("post = %d %s", w.Code, w.Body.String())
	}
	postProgress(t, gin.H{"user_sub": "u1", "app": "my-serving-lab", "loop": "gpu_check", "run_ts": "20261211T074643Z",
		"current": "", "at": 2.0, "steps": []gin.H{{"id": "sim", "status": "done"}, {"id": "gpu", "status": "done"}}})
	p := runProgressOf(ctx, "u1", "scheduled:my-serving-lab:gpu_check:20261211T074643Z")
	if p == nil || p["at"] != 2.0 {
		t.Fatalf("newest snapshot = %v", p)
	}
	if steps := p["steps"].([]any); steps[1].(map[string]any)["status"] != "done" {
		t.Fatalf("steps = %v", steps)
	}
	if runProgressOf(ctx, "u2", "scheduled:my-serving-lab:gpu_check:20261211T074643Z") != nil {
		t.Fatal("another person's run must not read")
	}
	ids := runProgressRunIDs(ctx, "u1", "my-serving-lab", "gpu_check")
	pressed, _ := runTS("20261211T074641Z")
	if near := nearestRunID(ids, pressed); near != "scheduled:my-serving-lab:gpu_check:20261211T074643Z" {
		t.Fatalf("nearest = %q from %v", near, ids)
	}
	if ttl := mr.TTL(runProgressKey("u1", "my-serving-lab", "gpu_check")); ttl <= 0 || ttl > runProgressTTL {
		t.Fatalf("ttl = %v", ttl)
	}
	mr.FastForward(runProgressTTL + time.Minute)
	if runProgressOf(ctx, "u1", "scheduled:my-serving-lab:gpu_check:20261211T074643Z") != nil {
		t.Fatal("expired snapshot still read")
	}
}

func TestRunProgressRefusesBadBodiesAndDropsWithoutRedis(t *testing.T) {
	withMiniRedis(t)
	for _, b := range []gin.H{
		{"user_sub": "u1", "app": "a", "loop": "b", "run_ts": "yesterday"},
		{"user_sub": "", "app": "a", "loop": "b", "run_ts": "20261211T074643Z"},
		{"user_sub": "u1", "app": "a b", "loop": "b", "run_ts": "20261211T074643Z"},
	} {
		if w := postProgress(t, b); w.Code != http.StatusBadRequest {
			t.Fatalf("%v → %d", b, w.Code)
		}
	}
	old := common.Redis
	common.Redis = nil
	defer func() { common.Redis = old }()
	w := postProgress(t, gin.H{"user_sub": "u1", "app": "a", "loop": "b", "run_ts": "20261211T074643Z", "steps": []gin.H{}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"kept":false`) {
		t.Fatalf("without redis = %d %s", w.Code, w.Body.String())
	}
}
