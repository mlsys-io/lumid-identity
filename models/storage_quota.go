package models

import "time"

// StorageQuota — one person's storage quota, set by the operator (services
// batch 2, 2026-12-11). No row = the default (LUMID_QUOTA_STORAGE_MB, 20 GB).
// Bytes is the quota itself; UpdatedBy is the operator who set it.
type StorageQuota struct {
	Sub       string    `gorm:"column:sub;primaryKey;size:64" json:"sub"`
	Bytes     int64     `gorm:"column:bytes;not null" json:"bytes"`
	UpdatedBy string    `gorm:"column:updated_by;size:64" json:"updated_by"`
	UpdatedAt time.Time `gorm:"column:updated_at" json:"updated_at"`
}

func (StorageQuota) TableName() string { return "me_storage_quota" }
