package models

import "time"

// SandboxLineTicket — a GPU sandbox create that waits its turn (services
// Phase 5 step 2, 2026-12-10). sandbox-control asks identity before it makes a
// whole-GPU sandbox at a site with a line (POST /api/v1/identity/sandbox-admit);
// a create that has to wait leaves a ticket here, and the caller asks again
// (the same create) until it is admitted.
//
// Key is "sbx-<32 hex>" of (site, user, sandbox name), so a ticket and the
// sandbox it becomes share it. One live (not Ended) ticket per key.
type SandboxLineTicket struct {
	ID      uint   `gorm:"primaryKey" json:"-"`
	Key     string `gorm:"column:lkey;size:40;not null;index" json:"key"`
	Service string `gorm:"column:service;size:64;not null;index" json:"service"`
	Site    string `gorm:"column:site;size:32;not null" json:"site"`
	UserSub string `gorm:"column:user_sub;size:36;not null;index" json:"-"`
	Name    string `gorm:"column:name;size:64;not null" json:"name"`
	GPUs    int    `gorm:"column:gpus" json:"gpus"`
	// Want: the card it asked for ("" = any it may use). Fits: at its last ask,
	// a card it can use was free. Reason: why not, in sandbox-control's words.
	Want   string `gorm:"column:want;size:128" json:"want,omitempty"`
	Fits   bool   `gorm:"column:fits" json:"fits"`
	Reason string `gorm:"column:reason;size:300" json:"reason,omitempty"`

	Arrived    time.Time  `gorm:"column:arrived" json:"arrived"`
	LastSeen   time.Time  `gorm:"column:last_seen;index" json:"last_seen"`
	AdmittedAt *time.Time `gorm:"column:admitted_at" json:"admitted_at,omitempty"`

	Ended     bool       `gorm:"column:ended;index" json:"ended"`
	EndedAt   *time.Time `gorm:"column:ended_at" json:"ended_at,omitempty"`
	EndReason string     `gorm:"column:end_reason;size:300" json:"end_reason,omitempty"`
	EndedBy   string     `gorm:"column:ended_by;size:36" json:"-"`
	// CancelNotice: cancelled in the line and the asker not told yet; the next
	// ask for the same sandbox is answered "cancelled" once, then it clears.
	CancelNotice bool `gorm:"column:cancel_notice" json:"-"`
}

// SandboxLineSite — the newest picture of a site's GPU sandboxes, as
// sandbox-control reported it with its last ask or heartbeat.
type SandboxLineSite struct {
	Site    string    `gorm:"column:site;primaryKey;size:32" json:"site"`
	Holders string    `gorm:"column:holders;type:mediumtext" json:"-"` // JSON []sandboxHolder (handler)
	Free    int       `gorm:"column:free" json:"free"`
	Total   int       `gorm:"column:total" json:"total"`
	AsOf    time.Time `gorm:"column:as_of" json:"as_of"`
}
