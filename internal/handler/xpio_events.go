package handler

// xpcloud git events (docs/architecture/CLAUDE-CODE.md section 8).
//
//	POST /api/v1/internal/xpio/events   (X-Bridge-Secret)
//
// identity dedupes on event_id, stores the head, publishes the event on Redis
// `xpio:events:<owner_sub>` (identity runs 2 replicas, so a per-pod map would
// lose events: whichever pod holds the user's SSE stream must hear it) and
// queues a `sync_install` intent for every tenant that installed the app. The
// owner's tenant follows main; every other installer follows published tags.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const zeroSha = "0000000000000000000000000000000000000000"

// xpioEvent is the xpcloud -> identity body.
type xpioEvent struct {
	Repo      string  `json:"repo"`
	OwnerSub  string  `json:"owner_sub"`
	App       string  `json:"app"`
	Ref       string  `json:"ref"`
	OldSha    string  `json:"old_sha"`
	NewSha    string  `json:"new_sha"`
	Tag       *string `json:"tag"`
	Published bool    `json:"published"`
	PusherSub string  `json:"pusher_sub"`
	Client    string  `json:"client"`
	At        string  `json:"at"`
	EventID   string  `json:"event_id"`
}

// appGit is the `app_git` SSE payload.
type appGit struct {
	App       string  `json:"app"`
	Ref       string  `json:"ref"`
	Sha       string  `json:"sha"`
	Tag       *string `json:"tag"`
	Published bool    `json:"published"`
	PushedAt  string  `json:"pushed_at"`
	Client    string  `json:"client"`
	Sync      string  `json:"sync"` // pending | synced | conflict
	// Conflict says what a "conflict" is made of, when the install's last sync reported one.
	Conflict *syncConflict `json:"conflict,omitempty"`
}

// xpioBusMsg is what travels over Redis.
type xpioBusMsg struct {
	EventID  string `json:"event_id"`
	OwnerSub string `json:"owner_sub"`
	Repo     string `json:"repo"`
	appGit
}

func xpioChannel(sub string) string { return "xpio:events:" + sub }

var (
	xpioNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	xpioRefRe  = regexp.MustCompile(`^refs/(heads|tags)/[A-Za-z0-9._/-]{1,200}$`)
	xpioShaRe  = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
)

func (e xpioEvent) validate() error {
	switch {
	case e.EventID == "" || len(e.EventID) > 64:
		return errors.New("event_id required (max 64)")
	case e.OwnerSub == "" || len(e.OwnerSub) > 36:
		return errors.New("owner_sub required")
	case !xpioNameRe.MatchString(e.App):
		return errors.New("bad app")
	case !xpioRefRe.MatchString(e.Ref):
		return errors.New("bad ref")
	case !xpioShaRe.MatchString(e.NewSha):
		return errors.New("bad new_sha")
	}
	return nil
}

func (e xpioEvent) repoSlug() string { return e.OwnerSub + "/" + e.App }

func (e xpioEvent) deleted() bool { return strings.Trim(e.NewSha, "0") == "" }

func (e xpioEvent) isMain() bool { return e.Ref == "refs/heads/main" }

func (e xpioEvent) tagName() string {
	if e.Tag != nil && *e.Tag != "" {
		return *e.Tag
	}
	if strings.HasPrefix(e.Ref, "refs/tags/") {
		return strings.TrimPrefix(e.Ref, "refs/tags/")
	}
	return ""
}

func (e xpioEvent) bus(sync string) xpioBusMsg {
	var tag *string
	if t := e.tagName(); t != "" {
		tag = &t
	}
	return xpioBusMsg{EventID: e.EventID, OwnerSub: e.OwnerSub, Repo: e.repoSlug(), appGit: appGit{
		App: e.App, Ref: e.Ref, Sha: e.NewSha, Tag: tag, Published: e.Published,
		PushedAt: e.At, Client: e.Client, Sync: sync,
	}}
}

// syncTarget is one tenant to sync and what it follows.
type syncTarget struct {
	UserSub string
	AsName  string // the installed app's name in that tenant
	Follow  string // "main" or a tag name
}

// installer is a tenant that has the app installed from this repo.
type installer struct {
	UserSub string
	AsName  string
}

// planSync decides who gets a sync_install for ev. The owner's tenant follows
// main (a push to main); everyone else follows published tags only (a
// published tag push). Deletions and draft branches sync nobody.
func planSync(ev xpioEvent, installers []installer) []syncTarget {
	if ev.deleted() {
		return nil
	}
	var out []syncTarget
	for _, in := range installers {
		switch {
		case in.UserSub == ev.OwnerSub && ev.isMain():
			out = append(out, syncTarget{in.UserSub, in.AsName, "main"})
		case in.UserSub != ev.OwnerSub && ev.Published && ev.tagName() != "" &&
			strings.HasPrefix(ev.Ref, "refs/tags/"):
			out = append(out, syncTarget{in.UserSub, in.AsName, ev.tagName()})
		}
	}
	return out
}

// xpioDeps are the side effects, so the flow is testable without MySQL.
type xpioDeps interface {
	// FirstSeen records event_id; false when it was already recorded.
	FirstSeen(ev xpioEvent) (bool, error)
	// Forget undoes FirstSeen so a retry is not mistaken for a duplicate.
	Forget(ev xpioEvent)
	StoreHead(ev xpioEvent) error
	Installers(ev xpioEvent) ([]installer, error)
	QueueSync(t syncTarget, ev xpioEvent) (intentID string, err error)
	Publish(channel string, msg xpioBusMsg) error
}

// processXpioEvent runs the whole flow for one event. A duplicate does
// nothing and reports dup=true.
func processXpioEvent(d xpioDeps, ev xpioEvent) (dup bool, queued int, err error) {
	first, err := d.FirstSeen(ev)
	if err != nil {
		return false, 0, err
	}
	if !first {
		return true, 0, nil
	}
	if err := d.StoreHead(ev); err != nil {
		d.Forget(ev)
		return false, 0, err
	}
	installers, err := d.Installers(ev)
	if err != nil {
		d.Forget(ev)
		return false, 0, err
	}
	targets := planSync(ev, installers)
	syncing := map[string]bool{}
	for _, t := range targets {
		if _, qerr := d.QueueSync(t, ev); qerr != nil {
			// One tenant's failure must not starve the rest; that tenant's
			// next push (or the 60 s head poll) catches it up.
			continue
		}
		syncing[t.UserSub] = true
		queued++
	}
	// Owner's channel (the Studio stream of whoever pushed / owns the app).
	ownerSync := "synced"
	if syncing[ev.OwnerSub] {
		ownerSync = "pending"
	}
	_ = d.Publish(xpioChannel(ev.OwnerSub), ev.bus(ownerSync))
	// Each other installer hears about it on their own channel too.
	for _, in := range installers {
		if in.UserSub == ev.OwnerSub {
			continue
		}
		s := "synced"
		if syncing[in.UserSub] {
			s = "pending"
		}
		_ = d.Publish(xpioChannel(in.UserSub), ev.bus(s))
	}
	return false, queued, nil
}

// ── production deps ──────────────────────────────────────────────────────────

type liveXpioDeps struct{}

func (liveXpioDeps) FirstSeen(ev xpioEvent) (bool, error) {
	res := common.DB.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.XpioEvent{
		EventID: ev.EventID, Repo: ev.repoSlug(), Ref: ev.Ref, NewSha: ev.NewSha,
	})
	return res.RowsAffected > 0, res.Error
}

func (liveXpioDeps) Forget(ev xpioEvent) {
	common.DB.Where("event_id = ?", ev.EventID).Delete(&models.XpioEvent{})
}

func parseEventTime(s string) time.Time {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Now().UTC()
}

func (liveXpioDeps) StoreHead(ev xpioEvent) error {
	if ev.deleted() {
		return common.DB.Where("repo = ? AND ref = ?", ev.repoSlug(), ev.Ref).Delete(&models.XpioAppHead{}).Error
	}
	return common.DB.Clauses(clause.OnConflict{UpdateAll: true}).Create(&models.XpioAppHead{
		Repo: ev.repoSlug(), Ref: ev.Ref, App: ev.App, OwnerSub: ev.OwnerSub, HeadSha: ev.NewSha,
		Tag: ev.tagName(), Client: ev.Client, PushedAt: parseEventTime(ev.At),
	}).Error
}

// Installers finds tenants whose latest install-type intent for this repo is
// a completed install (not an uninstall since).
func (liveXpioDeps) Installers(ev xpioEvent) ([]installer, error) {
	var rows []models.MeAppIntent
	if err := common.DB.
		Where("action IN ? AND status = ? AND payload LIKE ?",
			[]string{"install", "new_app", "restore_app", "uninstall"}, "done", "%"+ev.App+"%").
		Order("created_at desc").Limit(5000).Find(&rows).Error; err != nil {
		return nil, err
	}
	return installersFromIntents(ev, rows), nil
}

// installersFromIntents is the pure part of Installers. rows are newest first.
//
// The newest row for a person's install NAME decides it: an uninstall, or an
// install of some other repo under that name (a fork of this app made after
// installing it, 12-20), means that name no longer follows this repo, so an
// older install of this repo under the same name is not an installer. Before,
// only a matching row counted, so a person who forked the app they had
// installed was still sent the publisher's tags, and the sync failed on a
// tag their fork does not have.
func installersFromIntents(ev xpioEvent, rows []models.MeAppIntent) []installer {
	seen := map[string]bool{} // user + "\x00" + install name, decided by its newest row
	key := func(user, name string) string { return user + "\x00" + name }
	var out []installer
	for _, r := range rows {
		var p map[string]any
		_ = json.Unmarshal([]byte(r.Payload), &p)
		slug, _ := p["slug"].(string)
		name := installAppName(p)
		if r.Action == "uninstall" {
			n, _ := p["app"].(string)
			if n == "" {
				n = name
			}
			if n != "" {
				seen[key(r.UserSub, n)] = true // newest action is an uninstall: not an installer
			}
			continue
		}
		if name == "" || seen[key(r.UserSub, name)] {
			continue
		}
		seen[key(r.UserSub, name)] = true
		// An owner's own app (new_app, or install of their own slug) or an
		// install of this repo's slug; a bare slug means the app by name.
		owns := r.UserSub == ev.OwnerSub && name == ev.App
		fromRepo := slug == ev.repoSlug() || (slug != "" && !strings.Contains(slug, "/") && slug == ev.App) ||
			(strings.HasSuffix(slug, "/"+ev.App) && strings.HasPrefix(slug, ev.OwnerSub))
		if !owns && !fromRepo {
			continue // this name now holds something else: it shadows older rows under it
		}
		out = append(out, installer{UserSub: r.UserSub, AsName: name})
	}
	return out
}

func (liveXpioDeps) QueueSync(t syncTarget, ev xpioEvent) (string, error) {
	return insertIntent("sync_install", t.UserSub, syncInstallPayload(t, ev))
}

func (liveXpioDeps) Publish(channel string, msg xpioBusMsg) error {
	if common.Redis == nil {
		return errors.New("redis unavailable")
	}
	b, _ := json.Marshal(msg)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return common.Redis.Publish(ctx, channel, b).Err()
}

// InternalXpioEvent — POST /api/v1/internal/xpio/events (bridge secret).
func InternalXpioEvent(c *gin.Context) {
	var ev xpioEvent
	if err := c.ShouldBindJSON(&ev); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body")
		return
	}
	if err := ev.validate(); err != nil {
		fail(c, http.StatusBadRequest, 1400, err.Error())
		return
	}
	dup, queued, err := processXpioEvent(liveXpioDeps{}, ev)
	if err != nil {
		// 500 keeps the event in xpcloud's on-disk retry queue; Forget already
		// ran, so the retry is processed rather than dropped as a duplicate.
		fail(c, http.StatusInternalServerError, 1500, "event not processed")
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "duplicate": dup, "synced_tenants": queued})
}

// syncInstallPayload: followers of a published tag also get `tag`. The bearer
// and commit identity are added by insertIntent.
func syncInstallPayload(t syncTarget, ev xpioEvent) map[string]any {
	p := map[string]any{
		"slug": ev.repoSlug(), "app": t.AsName, "as": t.AsName, "follow": t.Follow,
		"ref": ev.Ref, "sha": ev.NewSha, "event_id": ev.EventID,
	}
	if t.Follow != "main" {
		p["tag"] = t.Follow
	}
	return p
}
