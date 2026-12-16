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

// Runs pressed in one second got one id, so a card opened another run.
func TestInFlightRowsPressedTogetherGetDistinctIDs(t *testing.T) {
	pressed := time.Date(2026, 12, 15, 11, 32, 35, 0, time.UTC)
	seen := map[string]int{}
	var got []string
	for _, id := range []string{"i1", "i2", "i3"} {
		r := inFlightRow(models.MeAppIntent{ID: id, Status: "pending", CreatedAt: pressed}, "a", "w")
		if r.IntentID != id {
			t.Fatalf("intent id: %q", r.IntentID)
		}
		got = append(got, uniqueInFlightTs(seen, "a", "w", r.Ts))
	}
	want := []string{"20261215T113235Z", "20261215T113235Z-2", "20261215T113235Z-3"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ids %v, want %v", got, want)
		}
	}
	if uniqueInFlightTs(seen, "a", "other", "20261215T113235Z") != "20261215T113235Z" {
		t.Fatal("another workflow keeps the plain id")
	}
}

// Cancel of one queued run names it by the queue row's req_id.
func TestStopReqIDShape(t *testing.T) {
	for _, ok := range []string{"eq_1a2b3c4d5e6f", "r-1", "a.b:c"} {
		if !stopReqIDRe.MatchString(ok) {
			t.Fatalf("%q should be accepted", ok)
		}
	}
	for _, bad := range []string{"", "a b", "../x", "x/y", `a"b`} {
		if stopReqIDRe.MatchString(bad) {
			t.Fatalf("%q should be refused", bad)
		}
	}
}
