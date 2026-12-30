package handler

// GET /me/apps/:app/git — the app's current git head, from xpio_app_heads, so
// the Studio badge shows on page load before any push event arrives.

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// pickHead chooses the row to show. The owner sees main. A non-owner sees
// published state only: the newest tag row.
func pickHead(rows []models.XpioAppHead, owner bool) *models.XpioAppHead {
	var tags []models.XpioAppHead
	for i := range rows {
		if owner && rows[i].Ref == "refs/heads/main" {
			return &rows[i]
		}
		if strings.HasPrefix(rows[i].Ref, "refs/tags/") {
			tags = append(tags, rows[i])
		}
	}
	if owner || len(tags) == 0 {
		return nil
	}
	sort.Slice(tags, func(i, j int) bool { return tags[i].PushedAt.After(tags[j].PushedAt) })
	return &tags[0]
}

// headAppGit renders a stored head in the app_git shape.
func headAppGit(h models.XpioAppHead, owner bool, sync string) appGit {
	var tag *string
	if h.Tag != "" {
		t := h.Tag
		tag = &t
	}
	return appGit{
		App: h.App, Ref: h.Ref, Sha: h.HeadSha, Tag: tag,
		Published: strings.HasPrefix(h.Ref, "refs/tags/") || (!owner && tag != nil),
		PushedAt:  h.PushedAt.UTC().Format(time.RFC3339), Client: h.Client, Sync: sync,
	}
}

// liveAppSync: state of the caller's newest sync_install for this app at sha.
func liveAppSync(userSub, app, sha string) string {
	var row models.MeAppIntent
	err := common.DB.Select("status", "payload").
		Where("user_sub = ? AND action = ? AND payload LIKE ?", userSub, "sync_install", "%\"app\":\""+app+"\"%").
		Order("created_at desc").First(&row).Error
	if err != nil || !strings.Contains(row.Payload, sha) {
		return "synced"
	}
	return syncStateOfIntent(row.Status)
}

// MeAppGit — GET /me/apps/:app/git
func MeAppGit(c *gin.Context) {
	userSub, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	slug, ownerSub, _, found := liveRefSource{}.Repo(userSub, app)
	if !found {
		fail(c, http.StatusNotFound, 1404, "app not found")
		return
	}
	owner := ownerSub == userSub
	var rows []models.XpioAppHead
	common.DB.Where("repo = ?", slug).Find(&rows)
	h := pickHead(rows, owner)
	if h == nil && owner {
		// No push seen yet: baseline from xpcloud once so the badge has a value.
		o, n := splitSlug(slug)
		for _, b := range xpcloudBranchesOwned(o, n) {
			if b.IsDefault && b.SHA != "" {
				nh := models.XpioAppHead{Repo: slug, Ref: "refs/heads/" + b.Name, App: app, OwnerSub: ownerSub,
					HeadSha: b.SHA, Client: "git", PushedAt: time.Now().UTC()}
				common.DB.Clauses(clause.OnConflict{DoNothing: true}).Create(&nh)
				h = &nh
			}
		}
	}
	if h == nil {
		fail(c, http.StatusNotFound, 1404, "no git head recorded")
		return
	}
	out := headAppGit(*h, owner, liveAppSync(userSub, app, h.HeadSha))
	if out.Sync == "conflict" {
		out.Conflict = liveSyncConflict(userSub, app)
	}
	ok_(c, "ok", out)
}

// syncConflict is what the scheduler's sync_install reported for a diverged install.
type syncConflict struct {
	Error         string            `json:"error,omitempty"`
	LocalCommits  []syncLocalCommit `json:"local_commits"`
	ConflictFiles []string          `json:"conflict_files"`
	LocalFiles    []string          `json:"local_files"`
}

type syncLocalCommit struct {
	Sha     string `json:"sha"`
	Subject string `json:"subject"`
}

// parseSyncConflict reads a sync_install result envelope; nil when it holds no conflict.
func parseSyncConflict(result string) *syncConflict {
	var env struct {
		Data struct {
			Sync string `json:"sync"`
			syncConflict
		} `json:"data"`
	}
	if json.Unmarshal([]byte(result), &env) != nil || env.Data.Sync != "conflict" {
		return nil
	}
	c := env.Data.syncConflict
	if c.LocalCommits == nil {
		c.LocalCommits = []syncLocalCommit{}
	}
	if c.ConflictFiles == nil {
		c.ConflictFiles = []string{}
	}
	if c.LocalFiles == nil {
		c.LocalFiles = []string{}
	}
	return &c
}

// liveSyncConflict: what the newest sync_install result for this app says went
// wrong: its conflict report, or for any other failure its error in words
// (syncProblem), as the app_git frame sent when it finished says it.
func liveSyncConflict(userSub, app string) *syncConflict {
	var row models.MeAppIntent
	err := common.DB.Select("result").
		Where("user_sub = ? AND action = ? AND payload LIKE ?", userSub, "sync_install", "%\"app\":\""+app+"\"%").
		Order("created_at desc").First(&row).Error
	if err != nil {
		return nil
	}
	return syncProblem(row.Result)
}

// MeAppGitSync — POST /me/apps/:app/git/sync {"drop_local": bool}
// Queues a sync_install for the caller's install. With drop_local the scheduler moves the install
// onto xp.io's head (the owner's main, or the newest published tag) and keeps what it discards
// under refs/lumid/dropped/*; without it a diverged install is only reported.
func MeAppGitSync(c *gin.Context) {
	userSub, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	var body struct {
		DropLocal bool `json:"drop_local"`
	}
	_ = c.ShouldBindJSON(&body)
	slug, ownerSub, _, found := liveRefSource{}.Repo(userSub, app)
	if !found {
		fail(c, http.StatusNotFound, 1404, "app not found")
		return
	}
	owner := ownerSub == userSub
	var rows []models.XpioAppHead
	common.DB.Where("repo = ?", slug).Find(&rows)
	h := pickHead(rows, owner)
	payload := map[string]any{"app": app, "slug": slug, "as": app, "drop_local": body.DropLocal}
	if h != nil {
		payload["ref"], payload["sha"] = h.Ref, h.HeadSha
		if strings.HasPrefix(h.Ref, "refs/tags/") {
			payload["tag"] = strings.TrimPrefix(h.Ref, "refs/tags/")
		}
	}
	id := writeIntent(c, "sync_install", userSub, payload)
	if id == "" {
		return
	}
	c.JSON(http.StatusAccepted, gin.H{"ret_code": 0, "message": "sync queued",
		"data": gin.H{"intent_id": id, "status": "pending", "drop_local": body.DropLocal}})
}
