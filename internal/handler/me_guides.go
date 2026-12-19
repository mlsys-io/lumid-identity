package handler

// Guide progress (onboarding v0.2, contract C4, 2026-12-19).
//
//	GET /api/v1/me/guides/:app/:guide
//	PUT /api/v1/me/guides/:app/:guide/steps/:step   {done: bool, via?: "ui"|"cli"|"auto"}
//
// Both answer the caller's whole guide: data = {steps: {<step>: {done_at, via}}}
// (only ticked steps appear). A guide is `guide/<guide>.yaml` in an app repo;
// this service stores only which steps the caller has done — never the guide
// itself, so it does not check that a step exists (the UI and the MCP tool read
// the yaml and pass real ids). Rows are keyed by the caller's sub; nobody can
// read or tick another user's guide.
//
// A tick that changes something sends {type:"guide", app, guide, step, done}
// on the caller's GET /me/runs/stream (me_stream_bus.go), so a step ticked
// from Claude Code lights up in the browser at once.

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// guideSlugRe: guide and step ids. Lowercase only — the unique key compares
// case-insensitively in MySQL, so "Install" and "install" would be one row.
var guideSlugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// guideMaxSteps caps the ticked steps one user keeps per guide; a real guide
// has a few dozen.
const guideMaxSteps = 200

var guideVias = map[string]bool{"ui": true, "cli": true, "auto": true}

type guideStepState struct {
	DoneAt string `json:"done_at"`
	Via    string `json:"via"`
}

type guideRef struct{ user, app, guide string }

// guideRefFrom authenticates and validates :app and :guide; on failure it has
// already answered.
func guideRefFrom(c *gin.Context) (guideRef, bool) {
	user, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return guideRef{}, false
	}
	app, guide := c.Param("app"), c.Param("guide")
	if !validAppSlug(app) {
		fail(c, http.StatusBadRequest, 1400, "app must be an app name: letters, digits, '.', '-' or '_' (at most 128)")
		return guideRef{}, false
	}
	if !guideSlugRe.MatchString(guide) {
		fail(c, http.StatusBadRequest, 1400, "guide must be a short id: lowercase letters, digits, '-' or '_' (at most 64)")
		return guideRef{}, false
	}
	return guideRef{user, app, guide}, true
}

// guideStoreReady answers 503 when there is no DB.
func guideStoreReady(c *gin.Context) bool {
	if common.DB == nil {
		fail(c, http.StatusServiceUnavailable, 1503, "guide progress is not available right now")
		return false
	}
	return true
}

func guideSteps(db *gorm.DB, g guideRef) (map[string]guideStepState, error) {
	var rows []models.MeGuideProgress
	if err := db.Where("user_sub = ? AND app = ? AND guide = ?", g.user, g.app, g.guide).
		Order("done_at, step").Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make(map[string]guideStepState, len(rows))
	for _, r := range rows {
		out[r.Step] = guideStepState{DoneAt: r.DoneAt.UTC().Format(time.RFC3339), Via: r.Via}
	}
	return out, nil
}

// setGuideStep ticks (done) or unticks one step. changed is false when the
// step already was in that state — a repeat tick keeps the first done_at/via.
func setGuideStep(db *gorm.DB, g guideRef, step string, done bool, via string, now time.Time) (changed bool, err error) {
	if !done {
		res := db.Where("user_sub = ? AND app = ? AND guide = ? AND step = ?", g.user, g.app, g.guide, step).
			Delete(&models.MeGuideProgress{})
		return res.RowsAffected > 0, res.Error
	}
	var n int64
	if err := db.Model(&models.MeGuideProgress{}).
		Where("user_sub = ? AND app = ? AND guide = ? AND step <> ?", g.user, g.app, g.guide, step).
		Count(&n).Error; err != nil {
		return false, err
	}
	if n >= guideMaxSteps {
		return false, errGuideFull
	}
	res := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&models.MeGuideProgress{
		UserSub: g.user, App: g.app, Guide: g.guide, Step: step, DoneAt: now.UTC().Truncate(time.Second), Via: via,
	})
	return res.RowsAffected > 0, res.Error
}

var errGuideFull = errors.New("guide full")

// guideFrame is the SSE frame for one change. via says who ticked it (ui, cli
// or auto), so an open rail shows a Claude Code tick as Claude Code's, not as
// one the person pressed and may undo.
func guideFrame(g guideRef, step string, done bool, via string) []byte {
	b, _ := json.Marshal(map[string]any{"type": "guide", "app": g.app, "guide": g.guide, "step": step,
		"done": done, "via": via})
	return b
}

// MeGuideGet — GET /me/guides/:app/:guide
func MeGuideGet(c *gin.Context) {
	g, okRef := guideRefFrom(c)
	if !okRef || !guideStoreReady(c) {
		return
	}
	steps, err := guideSteps(common.DB, g)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not read your guide progress")
		return
	}
	ok(c, "ok", gin.H{"steps": steps})
}

// MeGuideStepPut — PUT /me/guides/:app/:guide/steps/:step
func MeGuideStepPut(c *gin.Context) {
	g, okRef := guideRefFrom(c)
	if !okRef {
		return
	}
	step := c.Param("step")
	if !guideSlugRe.MatchString(step) {
		fail(c, http.StatusBadRequest, 1400, "step must be a short id: lowercase letters, digits, '-' or '_' (at most 64)")
		return
	}
	var body struct {
		Done *bool  `json:"done"`
		Via  string `json:"via"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Done == nil {
		fail(c, http.StatusBadRequest, 1400, `send {"done": true} to tick the step or {"done": false} to untick it`)
		return
	}
	via := strings.TrimSpace(body.Via)
	if via == "" {
		via = "ui"
	}
	if !guideVias[via] {
		fail(c, http.StatusBadRequest, 1400, `via must be "ui", "cli" or "auto"`)
		return
	}
	if !guideStoreReady(c) {
		return
	}
	changed, err := setGuideStep(common.DB, g, step, *body.Done, via, time.Now())
	if errors.Is(err, errGuideFull) {
		fail(c, http.StatusConflict, 1409, "this guide already has the most steps we keep; untick some first")
		return
	}
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not save your guide progress")
		return
	}
	if changed {
		publishMeStreamFrame(g.user, guideFrame(g, step, *body.Done, via))
	}
	steps, err := guideSteps(common.DB, g)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "could not read your guide progress")
		return
	}
	ok(c, "ok", gin.H{"steps": steps})
}
