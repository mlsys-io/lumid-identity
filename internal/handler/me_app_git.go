package handler

// GET /me/apps/:app/git — the app's current git head, from xpio_app_heads, so
// the Studio badge shows on page load before any push event arrives.

import (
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
	ok_(c, "ok", headAppGit(*h, owner, liveAppSync(userSub, app, h.HeadSha)))
}
