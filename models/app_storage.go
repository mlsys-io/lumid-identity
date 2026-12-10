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

// AppStorageRetention — one app's retention and what a cleanup WOULD remove
// under it (services Phase 4b, a dry run). The scheduler shard computes it with
// the sizes and each push replaces the person's rows. Nothing is removed:
// removal stays off until the operator turns it on. Nil days = keep forever.
type AppStorageRetention struct {
	Sub           string    `gorm:"column:sub;primaryKey;size:64" json:"-"`
	App           string    `gorm:"column:app;primaryKey;size:128" json:"app"`
	KeepRunsDays  *int      `gorm:"column:keep_runs_days" json:"keep_runs_days"`
	KeepTrashDays *int      `gorm:"column:keep_trash_days" json:"keep_trash_days"`
	RunsSource    string    `gorm:"column:runs_source;size:16" json:"runs_source"`
	TrashSource   string    `gorm:"column:trash_source;size:16" json:"trash_source"`
	RunsN         int64     `gorm:"column:runs_n" json:"runs_n"`
	RunsBytes     int64     `gorm:"column:runs_bytes" json:"runs_bytes"`
	TrashN        int64     `gorm:"column:trash_n" json:"trash_n"`
	TrashBytes    int64     `gorm:"column:trash_bytes" json:"trash_bytes"`
	KeptRuns      int64     `gorm:"column:kept_runs" json:"kept_runs"`
	AsOf          time.Time `gorm:"column:as_of" json:"as_of"`
}

func (AppStorageRetention) TableName() string { return "me_app_storage_retention" }
