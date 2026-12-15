package models

import "time"

// TokenHourlyTotals — token totals per (hour, source, model) behind the
// "last 30 days" figure on lum.id/code (operator 2026-12-15: "lum.id/code top
// shows accumulated token, all time and last month").
//
// The all-time table (TokenLifetime) cannot answer a trailing window, and the
// per-minute tables are pruned at 30 days with no slack for the window's own
// lower bound. Every ingest adds the same deltas to the minute row, the
// lifetime row and the hour row, in one transaction, so the 30-day sum matches
// the all-time growth over the same window. Seeded once from the minute tables
// (marker row in TokenLifetime: `_meta`/`hourly`), then kept a little past the
// window (tokenHourlyRetention) so a clock-skewed request still finds it.
type TokenHourlyTotals struct {
	Hour      time.Time `gorm:"primaryKey" json:"hour"`
	Source    string    `gorm:"type:varchar(32);primaryKey" json:"source"`
	Model     string    `gorm:"type:varchar(96);primaryKey" json:"model"`
	Requests  int64     `json:"requests"`
	InTokens  int64     `json:"in_tokens"`
	OutTokens int64     `json:"out_tokens"`
}

func (TokenHourlyTotals) TableName() string { return "token_hourly_totals" }
