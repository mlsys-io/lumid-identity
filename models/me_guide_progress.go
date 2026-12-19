package models

import "time"

// MeGuideProgress — one ticked step of an in-app guide (onboarding v0.2,
// 2026-12-19): `guide/<guide>.yaml` in an app repo lists the steps; this row
// says the caller has done one. No row = not done; unticking deletes the row.
//
// Created by AutoMigrate on boot (AllTables), like every other table here —
// there is no operator migration step. One row per (user_sub, app, guide,
// step), enforced by uq_me_guide_progress, so a double tick from the UI and
// the CLI at once converges instead of duplicating.
type MeGuideProgress struct {
	ID      uint   `gorm:"primaryKey" json:"-"`
	UserSub string `gorm:"column:user_sub;size:36;not null;uniqueIndex:uq_me_guide_progress,priority:1" json:"-"`
	App     string `gorm:"column:app;size:128;not null;uniqueIndex:uq_me_guide_progress,priority:2" json:"app"`
	Guide   string `gorm:"column:guide;size:64;not null;uniqueIndex:uq_me_guide_progress,priority:3" json:"guide"`
	Step    string `gorm:"column:step;size:64;not null;uniqueIndex:uq_me_guide_progress,priority:4" json:"step"`
	// DoneAt: when it was first ticked (a repeat tick keeps it).
	DoneAt time.Time `gorm:"column:done_at;not null" json:"done_at"`
	// Via: who ticked it — "ui" | "cli" | "auto".
	Via string `gorm:"column:via;size:8;not null" json:"via"`
}

func (MeGuideProgress) TableName() string { return "me_guide_progress" }
