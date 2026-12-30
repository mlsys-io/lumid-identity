package handler

// GET /me/apps/:app/data-file?path=data/sets/<name>.(json|jsonl|csv)
//
// Read one of an app's own data files (Studio's Data card: view and edit data
// after the app was set up, 2026-11-30). identity mounts no tenant volume, so
// for a cloud-installed app it cannot open the file — but every data/sets/ file
// is written THROUGH identity (an app_file_write intent carrying the content),
// so the latest applied write is the file as Studio last saved it. A direct
// read wins when identity can see the install (on-prem mount).
//
// Only data/sets/ files: the intent fallback must never become a way to read
// prompts or code an intent once carried.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

var appDataFileRe = regexp.MustCompile(`^data/sets/[A-Za-z0-9._-]+\.(json|jsonl|csv)$`)

// savedAppFile finds `rel` in app_file_write intents, newest first: the content
// of the latest write, or deleted=true when the latest op on it was a delete.
func savedAppFile(rows []models.MeAppIntent, rel string) (content string, savedAt string, found, deleted bool) {
	for _, r := range rows {
		var pl map[string]any
		if json.Unmarshal([]byte(r.Payload), &pl) != nil {
			continue
		}
		ops := []map[string]any{}
		if fs, ok := pl["files"].([]any); ok {
			for _, f := range fs {
				if m, ok := f.(map[string]any); ok {
					ops = append(ops, m)
				}
			}
		} else {
			ops = append(ops, pl)
		}
		for _, op := range ops {
			if p, _ := op["path"].(string); normAppFileRel(p) != rel {
				continue
			}
			switch op["op"] {
			case "delete":
				return "", r.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), true, true
			case "write":
				c, _ := op["content"].(string)
				return c, r.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"), true, false
			}
		}
	}
	return "", "", false, false
}

func MeAppDataFile(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	rel := normAppFileRel(c.Query("path"))
	if !slugRe.MatchString(app) || !appDataFileRe.MatchString(rel) {
		fail(c, http.StatusBadRequest, 1400, "path must be data/sets/<name>.json|jsonl|csv")
		return
	}
	// Direct: identity can see the caller's install.
	if dir, owned, _ := resolveOwnedAppDir(userID, app); owned && dir != "" {
		abs := filepath.Join(dir, rel)
		if strings.HasPrefix(abs, dir+string(os.PathSeparator)) {
			if b, err := os.ReadFile(abs); err == nil {
				ok_(c, "ok", gin.H{"app": app, "path": rel, "content": string(b), "bytes": len(b), "sha": contentSHA(b), "from": "app"})
				return
			}
		}
	}
	if common.DB == nil {
		fail(c, http.StatusNotFound, 1404, "file not found")
		return
	}
	var rows []models.MeAppIntent
	if err := common.DB.
		Where("user_sub = ? AND action = ? AND status IN ? AND payload LIKE ?", userID, appFileWriteAction, []string{"done", "completed"}, "%"+rel+"%").
		Order("created_at desc").Limit(50).Find(&rows).Error; err != nil {
		fail(c, http.StatusInternalServerError, 1500, "read saved files")
		return
	}
	// Keep only this app's writes.
	mine := rows[:0]
	for _, r := range rows {
		var pl map[string]any
		if json.Unmarshal([]byte(r.Payload), &pl) == nil && pl["app"] == app {
			mine = append(mine, r)
		}
	}
	content, at, found, deleted := savedAppFile(mine, rel)
	if !found || deleted {
		fail(c, http.StatusNotFound, 1404, "file not found")
		return
	}
	ok_(c, "ok", gin.H{"app": app, "path": rel, "content": content, "bytes": len(content), "sha": contentSHA([]byte(content)), "from": "saved", "saved_at": at})
}
