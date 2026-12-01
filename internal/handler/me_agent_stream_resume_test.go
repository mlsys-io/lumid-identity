package handler

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"

	"lumid_identity/internal/common"
)

func withMiniRedis(t *testing.T) *miniredis.Miniredis {
	t.Helper()
	mr := miniredis.RunT(t)
	old := common.Redis
	common.Redis = redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { common.Redis.Close(); common.Redis = old })
	return mr
}

// A detached turn records every event in order, ends with "done" even when the
// handler returned early, and names its owner — what a resume reads back.
func TestChatStreamSinkRecordsTheTurnForResume(t *testing.T) {
	withMiniRedis(t)
	ctx := context.Background()
	_, cancel := context.WithCancel(ctx)
	s, ok := openChatStreamSink("user-a", "turn-0001-abcd", cancel)
	if !ok {
		t.Fatal("sink not opened")
	}
	s.add([]byte(`{"type":"route"}`), false)
	s.add([]byte(`{"type":"text","delta":"hi"}`), false)
	s.close() // no "done" was emitted: close adds one

	got, _ := common.Redis.LRange(ctx, chatStreamKey("turn-0001-abcd"), 0, -1).Result()
	want := []string{`{"type":"route"}`, `{"type":"text","delta":"hi"}`, `{"type":"done"}`}
	if len(got) != len(want) {
		t.Fatalf("recorded %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event %d = %s, want %s", i, got[i], want[i])
		}
	}
	if owner, _ := common.Redis.Get(ctx, chatStreamOwnerKey("turn-0001-abcd")).Result(); owner != "user-a" {
		t.Fatalf("owner = %q", owner)
	}
	if ttl := common.Redis.TTL(ctx, chatStreamKey("turn-0001-abcd")).Val(); ttl <= 0 || ttl > chatStreamTTL {
		t.Fatalf("ttl = %v", ttl)
	}
}

// An id can be claimed once: a second turn (or another user) reusing it runs
// request-bound instead of writing into someone else's record.
func TestChatStreamIDIsClaimedOnce(t *testing.T) {
	withMiniRedis(t)
	_, c1 := context.WithCancel(context.Background())
	s, ok := openChatStreamSink("user-a", "turn-0002-abcd", c1)
	if !ok {
		t.Fatal("first claim failed")
	}
	defer s.close()
	_, c2 := context.WithCancel(context.Background())
	if _, ok := openChatStreamSink("user-b", "turn-0002-abcd", c2); ok {
		t.Fatal("a taken id was claimed again")
	}
	if _, ok := openChatStreamSink("user-a", "bad id!", c2); ok {
		t.Fatal("a malformed id was accepted")
	}
}

// Stop: the flag (set by whichever replica got the request) is seen, and the
// turn's context is cancelled.
func TestChatStreamStopIsSeenAndCancels(t *testing.T) {
	withMiniRedis(t)
	ctx, cancel := context.WithCancel(context.Background())
	s, ok := openChatStreamSink("user-a", "turn-0003-abcd", cancel)
	if !ok {
		t.Fatal("sink not opened")
	}
	defer s.close()
	if s.stopRequested() {
		t.Fatal("stopped before anyone asked")
	}
	common.Redis.Set(context.Background(), chatStreamStopKey("turn-0003-abcd"), "1", time.Minute)
	s.stopMu.Lock()
	s.stopChecked = time.Time{} // skip the once-a-second throttle
	s.stopMu.Unlock()
	if !s.stopRequested() {
		t.Fatal("Stop not seen")
	}
	s.markStopped()
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("Stop did not cancel the turn")
	}
}
