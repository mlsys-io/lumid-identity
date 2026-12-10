package models

import "time"

// AppStorage — one (person, app, kind) size, measured by the scheduler shard
// that keeps the person's apps (services Phase 4a, 2026-12-10). Identity
// mounts none of that tree, so the shard walks it and pushes the sizes to
// POST /api/v1/internal/app-storage; each push replaces the person's rows.
//
// Kind is runs | state | data | app | trash | memory | other. Memory and
// other belong to the person, not to one app, so their App is "".
type AppStorage struct {
	Sub   string    `gorm:"column:sub;primaryKey;size:64" json:"-"`
	App   string    `gorm:"column:app;primaryKey;size:128" json:"app"`
	Kind  string    `gorm:"column:kind;primaryKey;size:16" json:"kind"`
	Bytes int64     `gorm:"column:bytes" json:"bytes"`
	Files int64     `gorm:"column:files" json:"files"`
	AsOf  time.Time `gorm:"column:as_of" json:"as_of"`
}

func (AppStorage) TableName() string { return "me_app_storage" }

// AppStorageTenant — the newest push for a person: when it was measured, how
// long the walk took, and whether it stopped early (partial = the numbers are
// a floor). Kept apart so an empty home still has an "as of".
type AppStorageTenant struct {
	Sub      string    `gorm:"column:sub;primaryKey;size:64" json:"-"`
	AsOf     time.Time `gorm:"column:as_of" json:"as_of"`
	Partial  bool      `gorm:"column:partial" json:"partial"`
	MeasureS float64   `gorm:"column:measure_s" json:"measure_s"`
}

func (AppStorageTenant) TableName() string { return "me_app_storage_tenant" }
