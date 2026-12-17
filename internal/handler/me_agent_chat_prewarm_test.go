package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type prewarmRig struct {
	calls atomic.Int32
	lane  bool
	err   error
}

func newPrewarmRig(t *testing.T, lane bool) *prewarmRig {
	rig := &prewarmRig{lane: lane}
	pl, pg := chatPrewarmLane, chatPrewarmGateway
	chatPrewarmLane = func(string, string, string) bool { return rig.lane }
	chatPrewarmGateway = func(ctx context.Context, userID string) error {
		rig.calls.Add(1)
		return rig.err
	}
	chatPrewarmMu.Lock()
	chatPrewarmSeen = map[string]time.Time{}
	chatPrewarmMu.Unlock()
	t.Cleanup(func() { chatPrewarmLane, chatPrewarmGateway = pl, pg })
	return rig
}

func firePrewarm(t *testing.T, sub string) int {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/api/v1/me/agent/chat/prewarm", MeAgentChatPrewarm)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/me/agent/chat/prewarm", nil)
	req.Header.Set("Authorization", "Bearer "+queueTestToken(t, sub))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Body.Len() != 0 {
		t.Fatalf("204 must have no body, got %q", w.Body.String())
	}
	return w.Code
}

func waitCalls(rig *prewarmRig, n int32) bool {
	for i := 0; i < 100; i++ {
		if rig.calls.Load() >= n {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func TestChatPrewarmLaneUserCallsGateway(t *testing.T) {
	rig := newPrewarmRig(t, true)
	if c := firePrewarm(t, "pw-a"); c != 204 {
		t.Fatalf("got %d", c)
	}
	if !waitCalls(rig, 1) {
		t.Fatal("gateway not called for a lane user")
	}
}

func TestChatPrewarmNonLaneUserNoGatewayCall(t *testing.T) {
	rig := newPrewarmRig(t, false)
	if c := firePrewarm(t, "pw-b"); c != 204 {
		t.Fatalf("got %d", c)
	}
	time.Sleep(100 * time.Millisecond)
	if rig.calls.Load() != 0 {
		t.Fatal("gateway called for a non-lane user")
	}
}

func TestChatPrewarmThrottle(t *testing.T) {
	rig := newPrewarmRig(t, true)
	for i := 0; i < 3; i++ {
		if c := firePrewarm(t, "pw-c"); c != 204 {
			t.Fatalf("got %d", c)
		}
	}
	waitCalls(rig, 1)
	time.Sleep(100 * time.Millisecond)
	if n := rig.calls.Load(); n != 1 {
		t.Fatalf("calls=%d, want 1 within 60 s", n)
	}
	if !chatPrewarmAllow("pw-c", time.Now().Add(61*time.Second)) {
		t.Fatal("throttle should lapse after 60 s")
	}
	firePrewarm(t, "pw-other")
	if !waitCalls(rig, 2) {
		t.Fatal("throttle must be per user")
	}
}

func TestChatPrewarmKillSwitch(t *testing.T) {
	rig := newPrewarmRig(t, true)
	t.Setenv("CHAT_PREWARM", "0")
	if c := firePrewarm(t, "pw-d"); c != 204 {
		t.Fatalf("got %d", c)
	}
	time.Sleep(100 * time.Millisecond)
	if rig.calls.Load() != 0 {
		t.Fatal("kill switch ignored")
	}
}

func TestChatPrewarmGatewayFailureNeverSurfaces(t *testing.T) {
	rig := newPrewarmRig(t, true)
	rig.err = errors.New("gateway down")
	if c := firePrewarm(t, "pw-e"); c != 204 {
		t.Fatalf("got %d", c)
	}
	if !waitCalls(rig, 1) {
		t.Fatal("gateway not attempted")
	}
}

func TestChatPrewarmAnswersBeforeSlowGateway(t *testing.T) {
	newPrewarmRig(t, true)
	chatPrewarmGateway = func(ctx context.Context, userID string) error { time.Sleep(2 * time.Second); return nil }
	start := time.Now()
	if c := firePrewarm(t, "pw-f"); c != 204 || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("code %d after %s", c, time.Since(start))
	}
}

func TestChatPrewarmUnauthenticatedIs204NoCall(t *testing.T) {
	rig := newPrewarmRig(t, true)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/p", MeAgentChatPrewarm)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/p", nil))
	time.Sleep(50 * time.Millisecond)
	if w.Code != 204 || rig.calls.Load() != 0 {
		t.Fatalf("code=%d calls=%d", w.Code, rig.calls.Load())
	}
}
