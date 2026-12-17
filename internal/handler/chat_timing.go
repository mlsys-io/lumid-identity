package handler

// Per-turn phase timing for /me/agent/chat/stream, so a slow first SSE event
// can be attributed from one log line instead of guessed at.
//
//   [chat-timing] provider=claude-code-sonnet cred=pat body_kb=3 msgs=4 outcome=sandbox_200
//       total_ms=412 auth=1.2 bind=0.3 role=0.9 pool=2.1 … route=0.1 prompt=0.8 pat=0.0 sandbox_hdr=380.4
//
// Carries durations, the provider id, the credential KIND (jwt / pat /
// pat-kdf), sizes and an outcome — never user content, the user id or any
// token. The pre-header phases are also sent as a Server-Timing header on the
// stream response (durations only), so a client-side measurement can split
// server time from network time without access to the logs.

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

type chatPhase struct {
	name string
	d    time.Duration
}

type chatTimer struct {
	mu       sync.Mutex
	start    time.Time
	last     time.Time
	phases   []chatPhase
	fields   []string
	reported bool
}

func newChatTimer(start time.Time) *chatTimer {
	return &chatTimer{start: start, last: start}
}

// mark closes the phase that ran since the previous mark. nil-safe.
func (t *chatTimer) mark(name string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.phases = append(t.phases, chatPhase{name, now.Sub(t.last)})
	t.last = now
}

// field attaches a non-content key=value to the log line. nil-safe.
func (t *chatTimer) field(k string, v any) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fields = append(t.fields, fmt.Sprintf("%s=%v", k, v))
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f", float64(d.Microseconds())/1000) }

// serverTiming renders the phases so far, except auth, as a Server-Timing header value.
func (t *chatTimer) serverTiming() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	parts := make([]string, 0, len(t.phases)+1)
	for _, p := range t.phases {
		// The auth phase stays in the server log only: sent to the client it
		// would tell a token holder whether that token was verified on this
		// pod recently (KDF-cache hit vs miss).
		if p.name == "auth" {
			continue
		}
		parts = append(parts, p.name+";dur="+ms(p.d))
	}
	parts = append(parts, "pre;dur="+ms(t.last.Sub(t.start)))
	return strings.Join(parts, ", ")
}

// line renders the log line (without emitting it).
func (t *chatTimer) line(outcome string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var b strings.Builder
	b.WriteString("[chat-timing]")
	for _, f := range t.fields {
		b.WriteString(" ")
		b.WriteString(f)
	}
	b.WriteString(" outcome=")
	b.WriteString(outcome)
	b.WriteString(" total_ms=")
	b.WriteString(ms(time.Since(t.start)))
	for _, p := range t.phases {
		b.WriteString(" ")
		b.WriteString(p.name)
		b.WriteString("=")
		b.WriteString(ms(p.d))
	}
	return b.String()
}

// report logs the line once per turn; later calls are no-ops. nil-safe.
func (t *chatTimer) report(outcome string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.reported {
		t.mu.Unlock()
		return
	}
	t.reported = true
	t.mu.Unlock()
	log.Print(t.line(outcome))
}

type chatTimerCtxKey struct{}

func withChatTimer(ctx context.Context, t *chatTimer) context.Context {
	return context.WithValue(ctx, chatTimerCtxKey{}, t)
}

// chatTimerFrom returns the turn's timer, or nil (all methods are nil-safe).
func chatTimerFrom(ctx context.Context) *chatTimer {
	t, _ := ctx.Value(chatTimerCtxKey{}).(*chatTimer)
	return t
}
