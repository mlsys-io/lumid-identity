package models

import "time"

// ServiceCatalog is one shared service (2026-12-10, operator: "each app in
// marketplace offers its central service. fleet, datawarehouse, lum.id/llm are
// our lumid platform service").
//
// Two tiers:
//   - app: offered by a marketplace app (Quant Research's Backtest, MLSys
//     Research's Simulator and Sandbox measurement). Limited supply, so it has
//     ONE line: each user's quota first, then first come, first served
//     (service_line.go). Measurements of it are measure_results rows whose
//     `service` names this row.
//   - platform: run by Lumid (Fleet, Data Warehouse, LLM). They keep their own
//     systems' queues; the catalog only describes them and links to them.
//
// The supply numbers are live: the operator or the service's owner changes
// them (PATCH /me/services); Edited marks a row a later publish must not
// overwrite.
type ServiceCatalog struct {
	ID    string `gorm:"column:id;primaryKey;size:160" json:"id"`
	Tier  string `gorm:"column:tier;size:16;not null" json:"tier"` // app | platform
	Title string `gorm:"column:title;size:120;not null" json:"title"`
	About string `gorm:"column:about;size:1024" json:"about"`
	// Executor: the runner that measures it (lqt-backtest, mlsys-simulator,
	// mlsys-sandbox, module); a platform row names itself (fleet, data, llm).
	Executor string `gorm:"column:executor;size:64" json:"executor"`
	// Aliases: comma-separated instrument names whose measurements join this
	// line. A name matches exactly, or as "<owner>/<alias>" (a public module).
	Aliases  string `gorm:"column:aliases;size:512" json:"-"`
	OwnerSub string `gorm:"column:owner_sub;size:36" json:"-"`
	OwnerApp string `gorm:"column:owner_app;size:128" json:"owner_app"`
	// DefaultSetup: the service's default setup, JSON, in its own input names;
	// it fills only inputs a caller left out (handler/service_setup.go).
	DefaultSetup string `gorm:"column:default_setup;type:text" json:"-"`

	Capacity       int `gorm:"column:capacity;not null;default:1" json:"capacity"`
	PerUserRunning int `gorm:"column:per_user_running;not null;default:1" json:"per_user_running"`
	PerUserDaily   int `gorm:"column:per_user_daily;not null;default:0" json:"per_user_daily"` // 0 = no daily limit
	PerUserLine    int `gorm:"column:per_user_line;not null;default:0" json:"per_user_line"`   // 0 = no waiting limit

	Paused       bool   `gorm:"column:paused;not null;default:false" json:"paused"`
	PausedReason string `gorm:"column:paused_reason;size:300" json:"paused_reason,omitempty"`
	Edited       bool   `gorm:"column:edited;not null;default:false" json:"-"`
	UpdatedBy    string `gorm:"column:updated_by;size:36" json:"-"`

	CreatedAt time.Time `gorm:"column:created_at;autoCreateTime" json:"-"`
	UpdatedAt time.Time `gorm:"column:updated_at;autoUpdateTime" json:"updated_at"`
}

func (ServiceCatalog) TableName() string { return "service_catalog" }
