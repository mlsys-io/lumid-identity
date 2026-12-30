package handler

// The LLM platform row's line (services batch 2, 2026-12-11). The SoC relay
// (claude-proxy soc-relay) queues LLM requests first come, first served when
// its key pool is full, and answers a small JSON
//
//	GET <LLM_LINE_URL>   (default http://claude-proxy-soc.lumid.svc:8081/line)
//	→ {"pools":[{"pool":"soc","capacity":C,"busy":B,"waiting":W,"oldest_wait_s":F}],"as_of":…}
//
// /me/services shows the pools summed on the LLM row as
// line: {capacity, busy, waiting, words}. Read with a short timeout and cached
// for a few seconds (every Services page load reads it); when the relay can't
// be read the row simply has no line — the endpoint never fails for it.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	llmLineDefaultURL = "http://claude-proxy-soc.lumid.svc:8081/line"
	llmLineTTL        = 10 * time.Second
	llmLineTimeout    = 2 * time.Second
	// llmPlatformExecutor is the catalog executor of the LLM platform row.
	llmPlatformExecutor = "llm"
)

type llmLine struct {
	Capacity int `json:"capacity"`
	Busy     int `json:"busy"`
	Waiting  int `json:"waiting"`
}

// llmLineCache holds the last read, good or not, for llmLineTTL.
var llmLineCache struct {
	mu  sync.Mutex
	at  time.Time
	val *llmLine
}

func llmLineURL() string {
	if v := strings.TrimSpace(os.Getenv("LLM_LINE_URL")); v != "" {
		return v
	}
	return llmLineDefaultURL
}

// fetchLLMLine reads the relay's /line and sums its pools; nil when it can't.
func fetchLLMLine(ctx context.Context) *llmLine {
	ctx, cancel := context.WithTimeout(ctx, llmLineTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, llmLineURL(), nil)
	if err != nil {
		return nil
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var body struct {
		Pools []struct {
			Capacity *int `json:"capacity"`
			Busy     *int `json:"busy"`
			Waiting  *int `json:"waiting"`
		} `json:"pools"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body) != nil || len(body.Pools) == 0 {
		return nil
	}
	var out llmLine
	for _, p := range body.Pools {
		if p.Capacity == nil || p.Busy == nil || p.Waiting == nil || *p.Capacity < 0 || *p.Busy < 0 || *p.Waiting < 0 {
			return nil // not the shape we know: show nothing rather than a wrong number
		}
		out.Capacity += *p.Capacity
		out.Busy += *p.Busy
		out.Waiting += *p.Waiting
	}
	return &out
}

// currentLLMLine: the summed line, cached; nil when the relay can't be read.
func currentLLMLine(ctx context.Context) *llmLine {
	llmLineCache.mu.Lock()
	defer llmLineCache.mu.Unlock()
	if !llmLineCache.at.IsZero() && time.Since(llmLineCache.at) < llmLineTTL {
		return llmLineCache.val
	}
	llmLineCache.val = fetchLLMLine(ctx)
	llmLineCache.at = time.Now()
	return llmLineCache.val
}

// llmLineWords: "131 of 144 busy · 7 waiting" ("… busy" alone when nobody waits).
func llmLineWords(l llmLine) string {
	w := fmt.Sprintf("%d of %d busy", l.Busy, l.Capacity)
	if l.Waiting > 0 {
		w += fmt.Sprintf(" · %d waiting", l.Waiting)
	}
	return w
}

// withLLMLine adds line to the LLM platform row when the relay answers.
func withLLMLine(ctx context.Context, item gin.H) {
	l := currentLLMLine(ctx)
	if l == nil {
		return
	}
	item["line"] = gin.H{"capacity": l.Capacity, "busy": l.Busy, "waiting": l.Waiting, "words": llmLineWords(*l)}
}
