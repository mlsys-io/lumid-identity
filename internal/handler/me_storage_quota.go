package handler

// Per-person storage quota (services batch 2, 2026-12-11). The operator sets
// one person's quota; everyone else has the default (LUMID_QUOTA_STORAGE_MB,
// 20 GB). /me/storage reports which applies (quota_source "default" | "set").
//
//	GET   /api/v1/admin/storage-quota?email=<e>   (or ?sub=)
//	PATCH /api/v1/admin/storage-quota  {email (or sub), gb}   gb null or 0 = back to the default
//	→ {email, sub, quota_bytes, quota_source, used_bytes, as_of}
//
// Admin-gated (the /admin group's RequireAdmin) and audit-logged.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	// 0.001 GB ≈ 1 MiB: low enough to cap a test account under its real use.
	storageQuotaMinGB = 0.001
	storageQuotaMaxGB = 10000.0
	bytesPerGB        = int64(1) << 30 // the default is 20 × 1024 MiB: GB here are GiB
)

// storageQuotaFor: the person's quota in bytes and where it comes from —
// "set" (an operator's row) or "default".
func storageQuotaFor(sub string) (int64, string) {
	if sub != "" && common.DB != nil {
		var q models.StorageQuota
		if common.DB.Where("sub = ?", sub).Limit(1).Find(&q).Error == nil && q.Sub != "" && q.Bytes > 0 {
			return q.Bytes, "set"
		}
	}
	return storageCapMB() * 1024 * 1024, "default"
}

// storageQuotaView is the admin answer for one person.
func storageQuotaView(u models.User) gin.H {
	quota, source := storageQuotaFor(u.ID)
	out := gin.H{"email": u.Email, "sub": u.ID, "quota_bytes": quota, "quota_source": source,
		"used_bytes": storedTenantBytes([]string{u.ID})[u.ID], "as_of": nil}
	var t models.AppStorageTenant
	if common.DB.Where("sub = ?", u.ID).Limit(1).Find(&t).Error == nil && t.Sub != "" {
		out["as_of"] = t.AsOf.UTC().Format(time.RFC3339)
	}
	return out
}

// storageQuotaUser finds the person by email (case-insensitive) or sub.
func storageQuotaUser(email, sub string) (models.User, bool) {
	var u models.User
	email, sub = strings.TrimSpace(email), strings.TrimSpace(sub)
	switch {
	case email != "":
		if common.DB.Where("LOWER(email) = ?", strings.ToLower(email)).Limit(1).Find(&u).Error != nil {
			return u, false
		}
	case sub != "":
		if common.DB.Where("id = ?", sub).Limit(1).Find(&u).Error != nil {
			return u, false
		}
	default:
		return u, false
	}
	return u, u.ID != ""
}

// AdminStorageQuotaGet serves GET /api/v1/admin/storage-quota?email=.
func AdminStorageQuotaGet(c *gin.Context) {
	if c.Query("email") == "" && c.Query("sub") == "" {
		fail(c, http.StatusBadRequest, 1400, "email is required")
		return
	}
	u, found := storageQuotaUser(c.Query("email"), c.Query("sub"))
	if !found {
		fail(c, http.StatusNotFound, 1404, "no such person")
		return
	}
	ok(c, "", storageQuotaView(u))
}

type storageQuotaPatch struct {
	Email string          `json:"email"`
	Sub   string          `json:"sub"`
	GB    json.RawMessage `json:"gb"`
}

// AdminStorageQuotaPatch serves PATCH /api/v1/admin/storage-quota.
func AdminStorageQuotaPatch(c *gin.Context) {
	var b storageQuotaPatch
	if err := c.ShouldBindJSON(&b); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if strings.TrimSpace(b.Email) == "" && strings.TrimSpace(b.Sub) == "" {
		fail(c, http.StatusBadRequest, 1400, "email is required")
		return
	}
	// gb: null, absent or 0 clears the quota back to the default.
	var gb float64
	if raw := strings.TrimSpace(string(b.GB)); raw != "" && raw != "null" {
		if err := json.Unmarshal(b.GB, &gb); err != nil {
			fail(c, http.StatusBadRequest, 1400, "gb is a number of GB, or null for the default")
			return
		}
	}
	if gb != 0 && (gb < storageQuotaMinGB || gb > storageQuotaMaxGB) {
		fail(c, http.StatusBadRequest, 1400, fmt.Sprintf("gb must be %g to %g (or null / 0 for the default)",
			storageQuotaMinGB, storageQuotaMaxGB))
		return
	}
	u, found := storageQuotaUser(b.Email, b.Sub)
	if !found {
		fail(c, http.StatusNotFound, 1404, "no such person")
		return
	}
	adminID := c.GetString("admin_user_id")
	var err error
	detail := "default"
	if gb == 0 {
		err = common.DB.Where("sub = ?", u.ID).Delete(&models.StorageQuota{}).Error
	} else {
		row := models.StorageQuota{Sub: u.ID, Bytes: int64(gb * float64(bytesPerGB)), UpdatedBy: adminID,
			UpdatedAt: time.Now().UTC().Truncate(time.Second)}
		err = common.DB.Clauses(clause.OnConflict{UpdateAll: true}).Create(&row).Error
		detail = fmt.Sprintf("%g GB", gb)
	}
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not save the quota")
		return
	}
	writeAudit(c, adminID, u.ID, "admin:storage-quota", detail)
	ok(c, "", storageQuotaView(u))
}
