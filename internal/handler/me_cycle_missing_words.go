package handler

// What a user reads when a run's detail is not there.
//
// The run page, the cycle inspector and the run's logs used to answer a
// missing cycle dir with a bare "cycle not found" (404 / ret_code 1404). That
// is true for three different situations, and reads the same for all of them:
//
//   - the run is in the caller's run store, so it happened and the runs list
//     shows its summary, but its detail folder was removed or archived (an
//     account reset, for example) — GONE;
//   - the caller has a run_loop intent for that app/loop still pending or
//     claimed, and the id is not older than it — the run has not started and
//     has no folder yet — QUEUED;
//   - neither — the id names no run.
//
// Both lookups are single indexed reads on the caller's own rows, made only on
// the 404 path. Status (404) and ret_code (1404) are unchanged; only `message`
// says which.

import (
	"encoding/json"
	"time"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	cycleMissingQueuedWords  = "This run hasn't started yet. Its details appear once it starts."
	cycleMissingGoneWords    = "This run's details are no longer stored. Its summary is still in the runs list."
	cycleMissingUnknownWords = "No run with this id. Check the id, or open the run from the runs list."
)

// queuedRunIDSkew: a queued run's id is stamped by the scheduler when it
// starts (or ends), so it is never older than the intent that queued it. The
// two clocks are different machines; this much earlier still counts.
const queuedRunIDSkew = 2 * time.Minute

// cycleMissingMessage is the 404 message for app/loop/ts when no detail could
// be read for it.
func cycleMissingMessage(userID, app, loop, ts string) string {
	return cycleMissingWordsFor(
		func() bool { return runStoreHasRunID(userID, app, loop, ts) },
		func() bool { return runLoopQueuedFor(userID, app, loop, ts) },
	)
}

// cycleMissingWordsFor picks the words. The run store is asked first: a run
// that reported is gone, whatever else is queued for the same loop.
func cycleMissingWordsFor(inRunStore, queued func() bool) string {
	switch {
	case inRunStore():
		return cycleMissingGoneWords
	case queued():
		return cycleMissingQueuedWords
	default:
		return cycleMissingUnknownWords
	}
}

// runStoreHasRunID: the caller's run store has a run of app/loop with this id
// (either id form cycleIDToRunTs accepts). Counts; never reads the row's blobs.
func runStoreHasRunID(userID, app, loop, ts string) bool {
	runTs, ok := cycleIDToRunTs(ts)
	if !ok || userID == "" || common.DB == nil {
		return false
	}
	var n int64
	if common.DB.Model(&models.MeAppRun{}).
		Where("user_sub = ? AND app IN ? AND `loop` = ? AND run_ts = ?", userID, appAliases(app), loop, runTs).
		Limit(1).Count(&n).Error != nil {
		return false
	}
	return n > 0
}

// runLoopQueuedFor: the caller has a run_loop intent for app/loop that is
// still pending or claimed, queued no later than the id (less clock skew).
func runLoopQueuedFor(userID, app, loop, ts string) bool {
	runTs, ok := cycleIDToRunTs(ts)
	if !ok || userID == "" || common.DB == nil {
		return false
	}
	var rows []models.MeAppIntent
	if common.DB.Select("payload", "created_at").
		Where("user_sub = ? AND action = ? AND status IN ?", userID, "run_loop", []string{"pending", "claimed"}).
		Order("created_at DESC").Limit(50).
		Find(&rows).Error != nil {
		return false
	}
	return queuedIntentMatches(rows, app, loop, runTs)
}

// queuedIntentMatches: one of rows (pending/claimed run_loop intents) queued a
// run of app/loop whose id could be runTs.
func queuedIntentMatches(rows []models.MeAppIntent, app, loop string, runTs int64) bool {
	aliases := map[string]bool{}
	for _, a := range appAliases(app) {
		aliases[a] = true
	}
	for _, r := range rows {
		var p struct {
			App  string `json:"app"`
			Loop string `json:"loop"`
		}
		if json.Unmarshal([]byte(r.Payload), &p) != nil || !aliases[p.App] || p.Loop != loop {
			continue
		}
		if runTs >= r.CreatedAt.Add(-queuedRunIDSkew).Unix() {
			return true
		}
	}
	return false
}
