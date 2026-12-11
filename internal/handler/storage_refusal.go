package handler

// Refuse new app runs over the storage quota (services batch 2, 2026-12-11).
//
// Operator: refuse new app runs only (scheduled ticks and Run now), at 100% or
// more, and fail open when a person was never measured or the number is over
// 12 h old. The sizes come from the scheduler shards' slow walk
// (me_storage.go); a `partial` walk stopped early, so its total is a floor:
// a floor already at the quota refuses, a floor under it says nothing.
//
// Wired into CheckAndCharge's cycle_start (common.StorageRefusal → deny
// "quota_exceeded_storage", covering scheduled ticks and experiment-queue
// cycles) and beside runNowLimit wherever a run_loop / enqueue_runs intent is
// written (Run now, the chat's run_loop_now and dispatch_experiment_arm, the
// REST enqueue). Measurements, Fleet jobs, sandboxes and data jobs are never
// refused here: they write elsewhere.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// storageFreshFor: a measurement older than this never refuses anything.
const storageFreshFor = 12 * time.Hour

// storageDenyReason is the CheckAndCharge deny code for a run over the quota.
const storageDenyReason = "quota_exceeded_storage"

func init() {
	common.StorageRefusal = storageRefusal
}

// storageVerdict decides from the numbers alone. Pure.
// measured=false (no push for this person) and stale numbers fail open; so
// does anything under the quota — a partial total included, being a floor.
func storageVerdict(used, quota int64, measured bool, asOf time.Time, now time.Time) (bool, string) {
	if !measured || quota <= 0 {
		return false, ""
	}
	age := now.Sub(asOf)
	if age < 0 {
		age = 0
	}
	if age >= storageFreshFor || used < quota {
		return false, ""
	}
	return true, "Not started: your apps use " + storageOf(used, quota) + " (measured " +
		storageAgo(age) + "). Empty trash or remove old runs in an app's Manage."
}

// storageOf: "21.3 of 20 GB"; in MB when the quota is under 1 GB ("7.2 of 7 MB").
func storageOf(used, quota int64) string {
	unit, name := bytesPerGB, "GB"
	if quota < bytesPerGB {
		unit, name = int64(1)<<20, "MB"
	}
	return storageIn(used, unit) + " of " + storageIn(quota, unit) + " " + name
}

// storageIn: bytes in a unit with one decimal, "20" rather than "20.0".
func storageIn(b, unit int64) string {
	s := strconv.FormatFloat(float64(b)/float64(unit), 'f', 1, 64)
	return strings.TrimSuffix(s, ".0")
}

// storageAgo: "just now", "12 min ago", "2 h ago".
func storageAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	default:
		return fmt.Sprintf("%d h ago", int(d/time.Hour))
	}
}

// storageRefusal: whether a new app run for sub is refused for storage, and
// the words. Fails open on any read error.
func storageRefusal(sub string) (bool, string) {
	if sub == "" || common.DB == nil {
		return false, ""
	}
	var t models.AppStorageTenant
	if common.DB.Where("sub = ?", sub).Limit(1).Find(&t).Error != nil || t.Sub == "" {
		return false, ""
	}
	if time.Since(t.AsOf) >= storageFreshFor {
		return false, "" // stale: skip the sum
	}
	quota, _ := storageQuotaFor(sub)
	return storageVerdict(storedTenantBytes([]string{sub})[sub], quota, true, t.AsOf, time.Now())
}

// storageRunRefuse writes the refusal of a run over the storage quota: the
// run-now refusal's shape, 409 (not a rate limit: waiting won't help).
func storageRunRefuse(c *gin.Context, words string) {
	c.JSON(http.StatusConflict, gin.H{"ret_code": 1409, "message": words,
		"data": gin.H{"status": "not_started", "reason": words, "storage": true}})
}
