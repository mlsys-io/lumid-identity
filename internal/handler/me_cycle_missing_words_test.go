package handler

import (
	"context"
	"errors"
	"os"
	"regexp"
	"testing"
	"time"

	"lumid_identity/models"
)

// Which words a missing run gets, from the two lookups alone.
func TestCycleMissingWordsFor(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	cases := []struct {
		name              string
		inRunStore, queue func() bool
		want              string
	}{
		{"gone: in the run store, no folder", yes, no, cycleMissingGoneWords},
		{"gone wins over a queued run of the same loop", yes, yes, cycleMissingGoneWords},
		{"queued: run_loop pending, no folder yet", no, yes, cycleMissingQueuedWords},
		{"neither: wrong id", no, no, cycleMissingUnknownWords},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := cycleMissingWordsFor(c.inRunStore, c.queue); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// The words themselves: plain, and never the old bare string.
func TestCycleMissingWordsArePlain(t *testing.T) {
	want := map[string]string{
		"queued":  "This run hasn't started yet. Its details appear once it starts.",
		"gone":    "This run's details are no longer stored. Its summary is still in the runs list.",
		"unknown": "No run with this id. Check the id, or open the run from the runs list.",
	}
	got := map[string]string{
		"queued": cycleMissingQueuedWords, "gone": cycleMissingGoneWords, "unknown": cycleMissingUnknownWords,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q, want %q", k, got[k], w)
		}
	}
}

// A queued run_loop intent answers only for its own app/loop, and only for an
// id no older than the intent (less skew).
func TestQueuedIntentMatches(t *testing.T) {
	queuedAt := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	rows := []models.MeAppIntent{
		{Payload: `{"app":"quant-research","loop":"harvest","args":null}`, CreatedAt: queuedAt},
		{Payload: `not json`, CreatedAt: queuedAt},
	}
	at := func(d time.Duration) int64 { return queuedAt.Add(d).Unix() }
	cases := []struct {
		name, app, loop string
		runTs           int64
		want            bool
	}{
		{"same loop, id after queueing", "quant-research", "harvest", at(time.Minute), true},
		{"same loop, id at queueing", "quant-research", "harvest", at(0), true},
		{"same loop, id inside the clock skew", "quant-research", "harvest", at(-time.Minute), true},
		{"same loop, id older than the intent", "quant-research", "harvest", at(-time.Hour), false},
		{"app alias", "lqt-mailbox", "harvest", at(time.Minute), true},
		{"other loop", "quant-research", "other", at(time.Minute), false},
		{"other app", "c-app", "harvest", at(time.Minute), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := queuedIntentMatches(rows, c.app, c.loop, c.runTs); got != c.want {
				t.Errorf("got %v, want %v", got, c.want)
			}
		})
	}
}

// The four 404 sites keep status 404 and ret_code 1404 and no longer send the
// bare string.
func TestCycleMissingSitesUseTheWords(t *testing.T) {
	want := map[string]int{"me_runs.go": 2, "me_cycle.go": 1, "me_cycle_log.go": 1}
	site := regexp.MustCompile(`fail\(c, http\.StatusNotFound, 1404, cycleMissingMessage\(userID, app, loop, ts\)\)`)
	bare := regexp.MustCompile(`fail\([^)]*"cycle not found"\)`)
	for f, n := range want {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(site.FindAll(b, -1)); got != n {
			t.Errorf("%s: %d 404 sites use cycleMissingMessage, want %d", f, got, n)
		}
		if bare.Match(b) {
			t.Errorf("%s still answers a bare \"cycle not found\"", f)
		}
	}
}

// Against a real store: each case from real rows, including the scheduler
// answering "no such folder". Skips without TEST_MYSQL_DSN.
func TestCycleMissingMessageFromTheStore(t *testing.T) {
	db := setupStaleReadsDB(t)
	resetCycleReadCache()
	const user, app, loop = "user-M", "m-app", "harvest"
	installFor(t, db, user, app)

	// A run that reported, whose folder is gone.
	goneTs := "20261201T010203Z"
	goneAt, _ := cycleIDToRunTs(goneTs)
	if err := db.Create(&models.MeAppRun{UserSub: user, App: app, Loop: loop, RunTs: goneAt, Ok: true}).Error; err != nil {
		t.Fatalf("seed run: %v", err)
	}
	// A run_loop queued now and not yet started.
	if err := db.Create(&models.MeAppIntent{ID: "run-" + user, Action: "run_loop", UserSub: user,
		Payload: `{"app":"` + app + `","loop":"` + loop + `"}`, Status: "pending"}).Error; err != nil {
		t.Fatalf("seed intent: %v", err)
	}
	soon := time.Now().UTC().Add(time.Minute).Format("20060102T150405Z")

	cases := []struct {
		name, user, loop, ts, want string
	}{
		{"gone", user, loop, goneTs, cycleMissingGoneWords},
		{"queued", user, loop, soon, cycleMissingQueuedWords},
		{"older id than the queued run", user, loop, "20200101T000000Z", cycleMissingUnknownWords},
		{"other loop", user, "other", soon, cycleMissingUnknownWords},
		{"another user's run", "user-N", loop, goneTs, cycleMissingUnknownWords},
		{"not an id", user, loop, "nope", cycleMissingUnknownWords},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := cycleMissingMessage(c.user, app, c.loop, c.ts); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}

	// The path the run page takes: the scheduler says there is no folder.
	fakePicker(t, db, user, cycleReadAction, "done", cycleReadEnvelope(t, map[string]any{
		"ok": true, "exists": false, "files": map[string]any{}}))
	if _, err := cycleFilesViaScheduler(context.Background(), user, app, loop, goneTs, false); !errors.Is(err, errCycleNotOnScheduler) {
		t.Fatalf("scheduler read: err=%v, want errCycleNotOnScheduler", err)
	}
	if got := cycleMissingMessage(user, app, loop, goneTs); got != cycleMissingGoneWords {
		t.Errorf("after the scheduler's not-found: got %q", got)
	}
}
