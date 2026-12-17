package models

import "time"

// XpioEvent dedupes xpcloud git events (CLAUDE-CODE.md section 8): xpcloud
// retries from an on-disk queue, so the same event_id can arrive repeatedly.
type XpioEvent struct {
	EventID   string    `gorm:"column:event_id;size:64;primaryKey"`
	Repo      string    `gorm:"column:repo;size:128;index"`
	Ref       string    `gorm:"column:ref;size:255"`
	NewSha    string    `gorm:"column:new_sha;size:64"`
	CreatedAt time.Time `gorm:"column:created_at;autoCreateTime;index"`
}

func (XpioEvent) TableName() string { return "xpio_events" }

// XpioAppHead is the last known head of one ref of one repo. Written by the
// events receiver and by the SSE head-poll fallback.
type XpioAppHead struct {
	Repo     string    `gorm:"column:repo;size:128;primaryKey"`
	Ref      string    `gorm:"column:ref;size:255;primaryKey"`
	App      string    `gorm:"column:app;size:64"`
	OwnerSub string    `gorm:"column:owner_sub;size:36;index"`
	HeadSha  string    `gorm:"column:head_sha;size:64"`
	Tag      string    `gorm:"column:tag;size:64"`
	Client   string    `gorm:"column:client;size:16"`
	PushedAt time.Time `gorm:"column:pushed_at"`
}

func (XpioAppHead) TableName() string { return "xpio_app_heads" }
