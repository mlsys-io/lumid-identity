package handler

import (
	"bytes"
	"context"
	"log"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestChatTimerServerTimingAndLine(t *testing.T) {
	tm := newChatTimer(time.Now().Add(-5 * time.Millisecond))
	tm.mark("auth")
	tm.mark("bind")
	tm.field("provider", "claude-code-sonnet")
	tm.field("cred", "pat")

	st := tm.serverTiming()
	if !regexp.MustCompile(`^auth;dur=[0-9.]+, bind;dur=[0-9.]+, pre;dur=[0-9.]+$`).MatchString(st) {
		t.Fatalf("Server-Timing = %q", st)
	}
	line := tm.line("sandbox_200")
	for _, want := range []string{"[chat-timing]", "provider=claude-code-sonnet", "cred=pat", "outcome=sandbox_200", "total_ms=", " auth=", " bind="} {
		if !strings.Contains(line, want) {
			t.Fatalf("line %q lacks %q", line, want)
		}
	}
}

func TestChatTimerReportsOnce(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	tm := newChatTimer(time.Now())
	tm.mark("route")
	tm.report("sandbox_200")
	tm.report("post_route") // the handler's deferred report after an early one
	if n := strings.Count(buf.String(), "[chat-timing]"); n != 1 {
		t.Fatalf("%d timing lines, want 1:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "outcome=sandbox_200") {
		t.Fatalf("first outcome lost: %s", buf.String())
	}
}

func TestChatTimerNilSafeAndContext(t *testing.T) {
	var tm *chatTimer
	tm.mark("x")
	tm.field("k", 1)
	tm.report("y")
	if tm.serverTiming() != "" {
		t.Fatal("nil timer rendered a header")
	}
	if chatTimerFrom(context.Background()) != nil {
		t.Fatal("timer from an empty context")
	}
	real := newChatTimer(time.Now())
	if chatTimerFrom(withChatTimer(context.Background(), real)) != real {
		t.Fatal("timer not carried on context")
	}
}
