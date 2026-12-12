package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/models"
)

// A run pressed at 13:13:30 ran for 220 s and was listed nowhere until it
// ended (2026-11-30). Its queue row is the in-flight record.
func TestInFlightRowFromARunIntent(t *testing.T) {
	pressed := time.Date(2026, 11, 30, 13, 13, 30, 0, time.UTC)
	it := models.MeAppIntent{Action: "run_loop", Status: "claimed", CreatedAt: pressed,
		Payload: `{"app":"run-view-scratch","args":null,"loop":"umbrella","variant":null}`}
	app, loop := runIntentTarget(it.Payload)
	if app != "run-view-scratch" || loop != "umbrella" {
		t.Fatalf("target: %q %q", app, loop)
	}
	r := inFlightRow(it, app, loop)
	if !r.Running || !r.InFlight || r.Queued || r.Ts != "20261130T131330Z" || r.OK {
		t.Fatalf("claimed row: %+v", r)
	}
	it.Status = "pending"
	if !inFlightRow(it, app, loop).Queued {
		t.Fatal("a pending intent is queued")
	}
	if a, l := runIntentTarget(`not json`); a != "" || l != "" {
		t.Fatal("bad payload reads as nothing")
	}
}

func TestAFinishedRunReplacesItsInFlightRow(t *testing.T) {
	pressed := time.Date(2026, 11, 30, 13, 13, 30, 0, time.UTC)
	have := []cycleListItem{
		{App: "a", Loop: "w", Ts: "20261130T131335Z"},                 // the runner's own ts, 5 s after the press
		{App: "a", Loop: "w", Ts: "20261130T131500Z", InFlight: true}, // another in-flight row never counts
	}
	if !hasRealRunSince(have, "a", "w", pressed) {
		t.Fatal("the finished cycle should supersede the queue row")
	}
	if hasRealRunSince(have, "a", "other", pressed) {
		t.Fatal("another workflow's run doesn't count")
	}
	if hasRealRunSince(have[:1], "a", "w", pressed.Add(time.Minute)) {
		t.Fatal("an older run doesn't count")
	}
}

func TestLikePrefixEscapesWildcards(t *testing.T) {
	if got := likePrefix(`my_app:w%1:`); got != `my\_app:w\%1:%` {
		t.Fatalf("got %q", got)
	}
}

// The rail's Running box asks this; without a bearer it is refused, never an
// empty list that would read as "nothing running".
func TestRunsInFlightNeedsAUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest("GET", "/api/v1/me/runs/in-flight?app=a", nil)
	MeRunsInFlight(c)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("code %d", w.Code)
	}
}
