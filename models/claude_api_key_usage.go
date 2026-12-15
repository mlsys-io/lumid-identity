package models

import "time"

// ClaudeAPIKeyUsage is one row per call attempt made with a DIRECT Anthropic API
// key (not a pooled lum.id account), reported by the operator's `claude-call`
// helper. It exists so /code can show, per key, input/output tokens and whether
// the key still has balance — Anthropic exposes neither without an Admin key.
//
// KeyLabel is a position label ("key1", "key2", ..., or "pat" for the lum.id
// fallback). The key itself is never sent, stored, or logged.
//
// Status is one of: working, no_balance, rate_limited, rejected, error, or the
// marker "clear". A "clear" row (KeyLabel "*") resets the counters: totals count
// only "working" rows with a higher ID than the newest clear marker. History is
// never deleted by a clear, so a mistaken click loses nothing.
type ClaudeAPIKeyUsage struct {
	ID         uint64    `gorm:"primaryKey;autoIncrement"                         json:"id"`
	TS         time.Time `gorm:"column:ts;not null;index:idx_caku_key_ts,priority:2" json:"ts"`
	KeyLabel   string    `gorm:"column:key_label;size:16;not null;index:idx_caku_key_ts,priority:1" json:"key_label"`
	Model      string    `gorm:"column:model;size:64"                             json:"model,omitempty"`
	Status     string    `gorm:"column:status;size:16;not null"                   json:"status"`
	HTTP       int       `gorm:"column:http"                                      json:"http"`
	TokensIn   int64     `gorm:"column:tokens_in"                                 json:"tokens_in"`
	TokensOut  int64     `gorm:"column:tokens_out"                                json:"tokens_out"`
	CacheRead  int64     `gorm:"column:cache_read"                                json:"cache_read"`
	CacheWrite int64     `gorm:"column:cache_write"                               json:"cache_write"`
}

func (ClaudeAPIKeyUsage) TableName() string { return "claude_api_key_usage" }
