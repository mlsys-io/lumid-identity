package handler

// GET /me/apps/deleted — the apps you deleted that can come back (2026-12-06).
//
// "Restore a deleted app" asked for the app's id, and the operator typed its
// title ("my serving lab") and was told "Nothing to restore". Nobody should
// have to remember an internal id for something they deleted. Identity can't
// read .xp/.trash (it lives on the scheduler's PVC), but every delete left an
// intent row — the same rows My Apps is built from — so the bin is read from
// them: an app whose NEWEST lifecycle intent is a completed uninstall. Its
// title comes from the newest create/install row that carried one.
//
// A listed app may still be gone from the disk (a hand-purged .trash); the
// restore then says so in the scheduler's own words. A FAILED uninstall left
// the app installed, so it is not listed.

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

type deletedApp struct {
	App       string    `json:"app"`
	Title     string    `json:"title,omitempty"`
	DeletedAt time.Time `json:"deleted_at"`
}

// deletedAppsFromIntents decides from lifecycle rows, NEWEST FIRST, which apps
// sit in the bin. Pure, so it is tested without a database.
func deletedAppsFromIntents(rows []models.MeAppIntent) []deletedApp {
	decided := map[string]bool{}
	byApp := map[string]int{}
	var out []deletedApp
	for i := range rows {
		r := rows[i]
		var payload map[string]any
		if r.Payload != "" {
			_ = json.Unmarshal([]byte(r.Payload), &payload)
		}
		name := intentAppName(payload)
		if name == "" {
			continue
		}
		if !decided[name] {
			switch {
			case r.Action == "uninstall" && r.Status == "done":
				decided[name] = true
				byApp[name] = len(out)
				out = append(out, deletedApp{App: name, DeletedAt: r.CreatedAt})
			case r.Action == "uninstall" && r.Status != "done":
				// Pending: not gone yet. Failed: never went. Neither is in the
				// bin; an older row may still decide, so keep looking.
				continue
			case r.Action == "restore_app" && r.Status == "failed":
				// A failed restore restored nothing: the app is still in the bin.
				continue
			case r.Action == "purge_app" && r.Status == "failed":
				// A failed permanent delete deleted nothing: still in the bin.
				continue
			case r.Action == "purge_app":
				// Deleted for good (or being deleted): gone from the bin too.
				decided[name] = true
			default:
				// Installed, created or restored after any delete: not in the bin.
				decided[name] = true
			}
			continue
		}
		// Older rows of a binned app: the newest one with a title names it.
		if k, ok := byApp[name]; ok && out[k].Title == "" {
			if t, _ := payload["title"].(string); strings.TrimSpace(t) != "" {
				out[k].Title = strings.TrimSpace(t)
			}
		}
	}
	return out
}

func MeAppsDeleted(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var rows []models.MeAppIntent
	if err := common.DB.
		Where("user_sub = ? AND action IN ?", userID, []string{"install", "uninstall", "new_app", "restore_app", "purge_app"}).
		Order("created_at desc").
		Limit(800).
		Find(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "read your deleted apps")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ret_code": 0, "data": gin.H{"apps": deletedAppsFromIntents(rows)}})
}

// POST /me/apps/:app/purge — "Delete permanently" from the bin (2026-12-06).
// The scheduler removes the caller's own .xp/.trash entries for the app
// (LumidOS purge_app: never an installed app, never the operator-shared tree).
// `trash` (optional) names one entry. Cannot be undone; Studio asks first.
func MeAppsPurge(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if app == "" || len(app) > 160 || strings.ContainsAny(app, "/\\") || strings.Contains(app, "..") || strings.HasPrefix(app, ".") {
		fail(c, http.StatusBadRequest, 1400, "invalid app name")
		return
	}
	var body struct {
		Trash string `json:"trash"`
	}
	_ = c.ShouldBindJSON(&body)
	payload := map[string]any{"app": app}
	if t := strings.TrimSpace(body.Trash); t != "" {
		if len(t) > 200 || strings.ContainsAny(t, "/\\") || strings.Contains(t, "..") || strings.HasPrefix(t, ".") {
			fail(c, http.StatusBadRequest, 1400, "invalid archive name")
			return
		}
		payload["trash"] = t
	}
	id := writeIntent(c, "purge_app", userID, payload)
	if id == "" {
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ret_code": 0, "message": "intent queued",
		"data": gin.H{"intent_id": id, "status": "pending"},
	})
}
