package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func resetLLMLineCache(t *testing.T) {
	t.Helper()
	reset := func() {
		llmLineCache.mu.Lock()
		llmLineCache.at, llmLineCache.val = time.Time{}, nil
		llmLineCache.mu.Unlock()
	}
	reset()
	t.Cleanup(reset)
}

// The relay's pools are summed into the LLM row's line, read once per TTL;
// an unreadable relay (down, 5xx, another shape) leaves the row without one.
func TestLLMRowLine(t *testing.T) {
	var hits atomic.Int32
	answer := `{"pools":[{"pool":"soc","capacity":96,"busy":90,"waiting":7,"oldest_wait_s":12.5},` +
		`{"pool":"soc-b","capacity":48,"busy":41,"waiting":0,"oldest_wait_s":0}],"as_of":"2026-12-11T04:00:00Z"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/line" {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	t.Setenv("LLM_LINE_URL", srv.URL+"/line")
	resetLLMLineCache(t)

	item := gin.H{"id": "llm"}
	withLLMLine(context.Background(), item)
	line, _ := item["line"].(gin.H)
	if line == nil || line["capacity"] != 144 || line["busy"] != 131 || line["waiting"] != 7 ||
		line["words"] != "131 of 144 busy · 7 waiting" {
		t.Fatalf("line = %v", item["line"])
	}
	withLLMLine(context.Background(), gin.H{})
	if hits.Load() != 1 {
		t.Fatalf("relay read %d times within the TTL, want 1", hits.Load())
	}
	if w := llmLineWords(llmLine{Capacity: 144, Busy: 12}); w != "12 of 144 busy" {
		t.Errorf("no waiting words = %q", w)
	}

	for name, a := range map[string]string{
		"no pools":      `{"pools":[],"as_of":"x"}`,
		"other shape":   `{"capacity":1}`,
		"missing field": `{"pools":[{"pool":"soc","capacity":1,"busy":1}]}`,
		"not json":      `<html>`,
	} {
		answer = a
		resetLLMLineCache(t)
		item := gin.H{}
		withLLMLine(context.Background(), item)
		if _, has := item["line"]; has {
			t.Errorf("%s: line shown %v", name, item["line"])
		}
	}

	// Unreachable: no line, and fast (the timeout bounds it).
	t.Setenv("LLM_LINE_URL", "http://127.0.0.1:1/line")
	resetLLMLineCache(t)
	start := time.Now()
	item = gin.H{}
	withLLMLine(context.Background(), item)
	if _, has := item["line"]; has || time.Since(start) > 3*time.Second {
		t.Fatalf("unreachable relay: %v after %v", item, time.Since(start))
	}
}

// /me/services: the LLM platform row carries the line; other rows don't.
func TestMeServicesLLMRowHasLine(t *testing.T) {
	_, owner, _ := fleetTestSetup(t)
	measureCleanup(t, subOf(t, owner))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"pools":[{"pool":"soc","capacity":144,"busy":131,"waiting":7,"oldest_wait_s":3}]}`))
	}))
	defer srv.Close()
	t.Setenv("LLM_LINE_URL", srv.URL)
	resetLLMLineCache(t)
	code, data := measureCall(t, "GET", "/api/v1/me/services", "", owner)
	if code != 200 {
		t.Fatalf("services = %d %v", code, data)
	}
	found := false
	for _, it := range data["platform"].([]any) {
		row := it.(map[string]any)
		line, has := row["line"].(map[string]any)
		if row["id"] == "llm" {
			found = true
			if !has || line["words"] != "131 of 144 busy · 7 waiting" || line["capacity"] != 144.0 {
				t.Fatalf("llm row = %v", row)
			}
		} else if has && row["executor"] == "fleet" {
			t.Errorf("%v got the LLM line", row["id"])
		}
	}
	if !found {
		t.Fatal("no llm platform row")
	}
}
