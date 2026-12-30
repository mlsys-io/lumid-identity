package models

import "time"

// TokenLifetime — running token totals per (source, model) that are never pruned,
// for the "all time" figure on lum.id/code (operator 2026-12-09: "accumulated tokens
// altogether, all models, including claude").
//
// The per-minute tables (SocKeyUsage, ModelUsageMinute) keep 30 days only, so an
// all-time figure cannot be summed from them. Every ingest that adds a delta to a
// minute row adds the same delta here, in the same transaction.
// source: "soc" (SocKeyUsage) or ModelUsageMinute.Source ("claude", "onprem", …).
//
// Seeded once from whatever the minute tables still held when this shipped (see
// handler.EnsureTokenLifetimeSeed), so Since is the oldest minute counted, not the
// first token ever served. The row (source "_meta", model "seeded") marks that the
// seed ran; its Since is when.
type TokenLifetime struct {
	Source    string    `gorm:"type:varchar(32);primaryKey" json:"source"`
	Model     string    `gorm:"type:varchar(96);primaryKey" json:"model"`
	Requests  int64     `json:"requests"`
	InTokens  int64     `json:"in_tokens"`
	OutTokens int64     `json:"out_tokens"`
	Since     time.Time `json:"since"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (TokenLifetime) TableName() string { return "token_lifetime_totals" }
