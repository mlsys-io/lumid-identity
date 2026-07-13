package models

import "time"

// MeInterview — DB-backed queue for "interview mode": human-in-the-loop
// questions an xpio app raises mid-cycle (escalations it can't decide, or
// audit checkpoints it wants a human to confirm), answered later from the
// Studio UI and claimed back by the app on its next cycle.
//
// Why DB and not a file/in-memory queue: identity runs HA (replicas=2), and
// the two sides of an interview live on different nodes. The scheduler-side
// app_runner enqueues (bridge) and later claims answered rows (bridge); the
// user answers from the Studio UI (POST /me/interviews/:id/answer) which can
// round-robin to either pod. A pod-local store would strand the answer on
// the wrong node — the exact cross-replica failure class MeDoc / MeAppIntent /
// MeToolApproval already fixed for their stores.
//
// Lifecycle: pending → answered → consumed.
//   - pending:  enqueued by the app, awaiting a human answer.
//   - answered: user submitted decision/answer/note; the app hasn't picked
//               it up yet. claim (bridge) returns exactly these.
//   - consumed: the app acked it after folding the answer into its cycle.
//
// Dedupe: (user_sub, app, dedupe_key) is a composite unique index. Re-enqueue
// of a still-open (pending) or recently-resolved (answered/consumed within
// interviewDedupeTTL) key is a no-op — the app won't re-ask the same question
// while a prior instance is live. Once a consumed row ages past the TTL the
// key is re-openable (the same question can legitimately recur later). A lazy
// prune on enqueue sweeps consumed rows older than the TTL.
type MeInterview struct {
	ID             string     `gorm:"column:id;size:36;primaryKey"`
	UserSub        string     `gorm:"column:user_sub;size:36;not null;uniqueIndex:idx_interview_dedupe,priority:1"`
	App            string     `gorm:"column:app;size:64;not null;uniqueIndex:idx_interview_dedupe,priority:2"`
	DedupeKey      string     `gorm:"column:dedupe_key;size:191;not null;uniqueIndex:idx_interview_dedupe,priority:3"`
	Loop           string     `gorm:"column:loop;size:64"`
	Kind           string     `gorm:"column:kind;size:16;default:escalation"` // escalation | audit
	Question       string     `gorm:"column:question;type:text"`
	Options        string     `gorm:"column:options;type:text"`     // JSON array string
	Payload        string     `gorm:"column:payload;type:longtext"` // JSON object string (opaque app data)
	TentativeLabel string     `gorm:"column:tentative_label;size:64"`
	Confidence     *float64   `gorm:"column:confidence"`
	Status         string     `gorm:"column:status;size:16;default:pending"` // pending | answered | consumed
	Decision       string     `gorm:"column:decision;size:16"`               // accept | reject | correct
	Answer         string     `gorm:"column:answer;type:text"`
	Note           string     `gorm:"column:note;type:text"`
	CreatedAt      time.Time  `gorm:"column:created_at;autoCreateTime"`
	AnsweredAt     *time.Time `gorm:"column:answered_at"`
	ConsumedAt     *time.Time `gorm:"column:consumed_at"`
}

func (MeInterview) TableName() string { return "me_interviews" }
