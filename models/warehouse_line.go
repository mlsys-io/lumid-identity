package models

import "time"

// WarehouseLineHub — the newest picture of a lum.id/data hub's job line
// (services Phase 5 step 3, 2026-12-10). The hub runs its own line (its
// `planned` jobs, quota then first come, first served) and reports it to
// POST /api/v1/internal/warehouse-line every pass; identity keeps the newest
// report per line for the Services views and answers with the line's supply.
type WarehouseLineHub struct {
	Service string    `gorm:"column:service;primaryKey;size:64" json:"service"`
	Hub     string    `gorm:"column:hub;size:32" json:"hub"`
	Items   string    `gorm:"column:items;type:mediumtext" json:"-"` // JSON []warehouseItem (handler)
	AsOf    time.Time `gorm:"column:as_of" json:"as_of"`
}

// WarehouseLineCancel — a data job cancelled on the Services page. The hub
// learns of it in the answer to its next report, and identity keeps saying it
// until the job has left the hub's line (so a hub that missed one answer still
// cancels it). Key is "whj-<32 hex>" of (hub, job id).
type WarehouseLineCancel struct {
	ID        uint       `gorm:"primaryKey" json:"-"`
	Service   string     `gorm:"column:service;size:64;not null;index" json:"service"`
	Key       string     `gorm:"column:lkey;size:40;not null;index" json:"key"`
	JobID     string     `gorm:"column:job_id;size:40;not null" json:"job_id"`
	UserSub   string     `gorm:"column:user_sub;size:64" json:"-"` // the job's owner
	By        string     `gorm:"column:by_sub;size:36" json:"-"`
	Words     string     `gorm:"column:words;size:300" json:"words"`
	CreatedAt time.Time  `gorm:"column:created_at" json:"created_at"`
	Done      bool       `gorm:"column:done;index" json:"done"`
	DoneAt    *time.Time `gorm:"column:done_at" json:"done_at,omitempty"`
}
