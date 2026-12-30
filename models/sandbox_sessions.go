package models

import "time"

// SandboxSession — one sandbox lum.id made for a person (2026-12-19,
// onboarding v0.2 C1): a CPU sandbox on the runmesh sandbox service (sbx) or a
// GPU sandbox on a site's sandbox-control, both under a PLATFORM account, so no
// key ever reaches the person or their app. The row is what makes it theirs
// (UserSub), what the quotas count, what the reaper ends, and what their
// budget is charged (CPUS/GPUS/CostUSD, set when it ends; a live one is
// charged up to now).
//
// Measure is set when a measurement (me_measure_dispatch.go) made it: such a
// session is not listed, not counted against the person's sandbox quotas and
// not charged here (the measurement's own row carries its cost).
//
// Table sandbox_sessions, created by AutoMigrate (models.AllTables).
type SandboxSession struct {
	ID       string `gorm:"column:id;type:varchar(40);primaryKey" json:"id"` // sbs_<hex>
	UserSub  string `gorm:"column:user_sub;size:36;not null;index:ix_sbs_user_end,priority:1" json:"-"`
	Kind     string `gorm:"column:kind;size:8;not null" json:"kind"`          // cpu | gpu
	Executor string `gorm:"column:executor;size:24;not null" json:"executor"` // sbx | sandbox-control
	Site     string `gorm:"column:site;size:32" json:"site,omitempty"`        // sandbox-control's site
	// Native: the sandbox's own id (sbx) or name (sandbox-control).
	Native   string  `gorm:"column:native;size:128" json:"-"`
	Template string  `gorm:"column:template;size:128" json:"template,omitempty"`
	Image    string  `gorm:"column:image;size:300" json:"image,omitempty"`
	GPUType  string  `gorm:"column:gpu_type;size:64" json:"gpu_type,omitempty"`
	VCPU     float64 `gorm:"column:vcpu" json:"-"`
	GPUs     int     `gorm:"column:gpus" json:"-"`
	// GPUShare: the part of one card a session holds when it is less than its
	// GPUs (an sbx third = 1/3); 0 = all of GPUs. Billing and the lent-card cap
	// count it.
	GPUShare float64 `gorm:"column:gpu_share" json:"-"`

	App      string `gorm:"column:app;size:128;index" json:"app"`
	Workflow string `gorm:"column:workflow;size:128" json:"workflow,omitempty"`
	RunID    string `gorm:"column:run_id;size:200;index" json:"run_id"`
	Purpose  string `gorm:"column:purpose;size:300" json:"purpose"`
	Measure  string `gorm:"column:measure;size:64;index" json:"-"`

	// EnvdURL + EnvdToken (AES-GCM, IDENTITY_GRANT_KEY): how lum.id runs a
	// command in a CPU sandbox for POST …/exec. Never returned after create.
	EnvdURL   string `gorm:"column:envd_url;size:300" json:"-"`
	EnvdToken string `gorm:"column:envd_token;type:text" json:"-"`
	// TokenHash: sha256 of a GPU session's per-session token (the raw one is
	// returned once, at create).
	TokenHash string `gorm:"column:token_hash;size:64" json:"-"`
	// URLs: a GPU session's published ports, JSON {"<port>": "<url>"}.
	URLs string `gorm:"column:urls;type:text" json:"-"`

	Status    string     `gorm:"column:status;size:16;not null" json:"status"` // starting | ready | failed | ended
	CreatedAt time.Time  `gorm:"column:created_at;autoCreateTime;index" json:"created_at"`
	ExpiresAt time.Time  `gorm:"column:expires_at;index" json:"expires_at"`
	EndedAt   *time.Time `gorm:"column:ended_at;index:ix_sbs_user_end,priority:2" json:"ended_at,omitempty"`
	EndReason string     `gorm:"column:end_reason;size:300" json:"end_reason,omitempty"`

	CPUS    *float64 `gorm:"column:cpu_s" json:"cpu_s,omitempty"`
	GPUS    *float64 `gorm:"column:gpu_s" json:"gpu_s,omitempty"`
	CostUSD *float64 `gorm:"column:cost_usd" json:"cost_usd,omitempty"`
}

func (SandboxSession) TableName() string { return "sandbox_sessions" }
