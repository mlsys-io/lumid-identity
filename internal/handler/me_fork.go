// Fork / publish / propose — the Studio-side repo workflow (2026-06-11).
//
// xp.io has had fork + push + pulls APIs all along, but the only client
// was the operator CLI — Studio users had NO way to fork a showcase app,
// publish their changes, or propose them upstream. These three endpoints
// close that loop. Identity is the token authority, so it mints a
// short-lived user-scoped JWT (aud=xpcloud) and calls xpcloud AS the
// user — forks land under the caller's sub, never the operator's.
//
//	POST /me/apps/:app/fork     {name?}          → fork upstream repo +
//	                                               queue install of the fork
//	POST /me/apps/:app/publish  {summary?}       → queue app_push of the
//	                                               caller's tenant tree to
//	                                               their own repo
//	POST /me/apps/:app/propose  {title?, body?}  → open a pull request on
//	                                               the upstream (fork_of)
package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// xpcloudUserJWT mints a 15-minute JWT for the caller that xpcloud
// accepts via its introspect path. Scope is advisory (xpcloud keys
// everything off sub); the tight TTL bounds the blast radius.
func xpcloudUserJWT(userID string) (string, error) {
	var u models.User
	if err := common.DB.Where("id = ?", userID).First(&u).Error; err != nil {
		return "", fmt.Errorf("user not found")
	}
	tok, _, _, err := common.IssueBridgeJWT(u.ID, u.Email, u.Role, "xpcloud",
		[]string{"xpcloud:write"}, 15*time.Minute)
	return tok, err
}

func xpcloudJSON(method, url, bearer string, body any) (int, map[string]any, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	cli := &http.Client{Timeout: 30 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if out["detail"] == nil && len(raw) > 0 && len(out) == 0 {
		out["raw"] = string(raw[:min(len(raw), 300)])
	}
	return resp.StatusCode, out, nil
}

// appUpstreamSlug resolves the published repo an installed app came
// from. First the install record itself (the slug the person installed:
// onboarding comes from its publisher, not the showcase owner — found
// 2026-12-19, a fork and refs/resolve pointed at the wrong repo). Then
// manifest.json's fork_of, which records the app's DEEP lineage and can
// point at a long-gone source (mbb-ai's fork_of is a dead repo), so only
// when that repo still exists on xpcloud; else the canonical showcase owner.
// madeOwnSinceInstall: the person created their own app under this name after their newest finished
// install of it (removed B/foo, then made foo), so that install no longer says where foo came from.
func madeOwnSinceInstall(userID, app string) bool {
	if common.DB == nil {
		return false
	}
	var rows []models.MeAppIntent
	common.DB.Select("action, payload").Where("user_sub = ? AND action IN ? AND status = ?", userID,
		[]string{"install", "new_app"}, "done").Order("created_at DESC").Limit(500).Find(&rows)
	for _, r := range rows {
		var p struct{ Slug, As string }
		if json.Unmarshal([]byte(r.Payload), &p) != nil {
			continue
		}
		name := p.As
		if name == "" && strings.Contains(p.Slug, "/") {
			name = p.Slug[strings.LastIndex(p.Slug, "/")+1:]
		}
		if name == app {
			return r.Action == "new_app"
		}
	}
	return false
}

func appUpstreamSlug(userID, app string) string {
	fallback := "a3f48236-ffe9-4fb9-9548-6e044d5cd9c7/" + app
	if src := installSources(userID)[app]; src != "" && !strings.HasPrefix(src, userID+"/") && !madeOwnSinceInstall(userID, app) {
		return src
	}
	appDir := filepath.Join(tenantAppsDir(userID), app)
	mp, ok := ResolveManifestPath(appDir)
	if !ok {
		return fallback
	}
	b, err := os.ReadFile(mp)
	if err != nil {
		return fallback
	}
	var m struct {
		ForkOf string `json:"fork_of"`
	}
	if json.Unmarshal(b, &m) != nil || !repoSlugOK(m.ForkOf) {
		return fallback
	}
	if code, _, err := xpcloudJSON(http.MethodGet,
		xpcloudBaseURL()+"/api/v1/repos/"+m.ForkOf, "", nil); err == nil && code == 200 {
		return m.ForkOf
	}
	return fallback
}

// MeAppFork — POST /me/apps/:app/fork
func MeAppFork(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) || strings.Contains(app, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	var body struct {
		Name string `json:"name"`
	}
	_ = c.ShouldBindJSON(&body)
	newName := strings.TrimSpace(body.Name)
	if newName == "" {
		newName = app
	}
	if !slugRe.MatchString(newName) || strings.ContainsAny(newName, "/\\") || strings.Contains(newName, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid fork name")
		return
	}
	bearer, err := xpcloudUserJWT(userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "mint token: "+err.Error())
		return
	}
	upstream := appUpstreamSlug(userID, app)
	code, resp, err := xpcloudJSON(http.MethodPost,
		xpcloudBaseURL()+"/api/v1/repos/"+upstream+"/fork", bearer,
		map[string]any{"name": newName})
	if err != nil {
		fail(c, http.StatusBadGateway, 1502, "xpcloud: "+err.Error())
		return
	}
	if code >= 300 && code != http.StatusConflict {
		fail(c, http.StatusBadGateway, 1502,
			fmt.Sprintf("fork failed (%d): %v", code, resp["detail"]))
		return
	}
	// 409 = the fork already exists — converge: still (re)install it.
	// Install the fork into the caller's tenant so they can edit + run it.
	forkSlug := userID + "/" + newName
	// fork_of tells the scheduler which repo the fork copies: when the person
	// already has that repo installed under newName, it switches that install
	// to the fork in place (keeping its data) instead of failing "already
	// installed" (12-20). An older scheduler ignores the key.
	payload := map[string]any{
		"slug": forkSlug, "as": newName, "bearer": bearer, "fork_of": upstream,
	}
	// Studio edits made on the install before the copy are carried into it as the
	// person's first commit on the fork (LumidOS switch_origin carry): authored as them.
	addCommitIdentity(common.DB, userID, payload)
	intentID := writeIntentDirect(userID, "install", payload)
	c.JSON(http.StatusAccepted, gin.H{
		"ret_code": 0, "message": "fork created; installing",
		"data": gin.H{
			"fork":      forkSlug,
			"upstream":  upstream,
			"intent_id": intentID,
			"repo_url":  "https://xp.io/" + forkSlug,
		},
	})
}

// MeAppPublish — POST /me/apps/:app/publish
// Pushes the caller's tenant working tree of <app> to THEIR xp.io repo.
// Heavy lifting (bundle gather, semver, blob push) lives in Python
// sdk/ops.app_push — run by the lumid-scheduler intent picker with
// HOME=<tenant root> and the minted user bearer.
func MeAppPublish(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) || strings.Contains(app, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	// identity on UKS can't read the scheduler's app volume, so the tenant
	// dir is never on THIS disk (the os.Stat check here 404'd every Studio
	// publish). The scheduler, which can see it, refuses an app that isn't
	// installed; here, the installed spec it echoed or an install card is
	// enough to queue the work.
	if !tenantHasApp(userID, app) {
		fail(c, http.StatusNotFound, 1404, "app not installed in your account")
		return
	}
	var body struct {
		Summary string `json:"summary"`
		// "public" lists it in the Marketplace; "private" keeps it to you;
		// empty keeps whatever it was.
		Visibility string `json:"visibility"`
	}
	_ = c.ShouldBindJSON(&body)
	if body.Visibility != "" && body.Visibility != "public" && body.Visibility != "private" {
		fail(c, http.StatusBadRequest, 1400, "visibility must be public or private")
		return
	}
	bearer, err := xpcloudUserJWT(userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "mint token: "+err.Error())
		return
	}
	payload := map[string]any{"app": app, "summary": strings.TrimSpace(body.Summary), "bearer": bearer}
	if body.Visibility != "" {
		payload["visibility"] = body.Visibility
	}
	intentID := writeIntentDirect(userID, "publish_app", payload)
	if intentID == "" {
		fail(c, http.StatusInternalServerError, 1500, "queue publish intent")
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ret_code": 0, "message": "publish queued",
		"data": gin.H{
			"intent_id": intentID,
			"repo_url":  "https://xp.io/" + userID + "/" + app,
		},
	})
}

// MeAppPropose — POST /me/apps/:app/propose
// Opens a pull request on the upstream repo with the caller's published
// fork as head. The fork must be published first (publish endpoint).
func MeAppPropose(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) || strings.Contains(app, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid app")
		return
	}
	var body struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	_ = c.ShouldBindJSON(&body)
	if strings.TrimSpace(body.Title) == "" {
		body.Title = "Changes from " + userID[:8] + "'s fork of " + app
	}
	bearer, err := xpcloudUserJWT(userID)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "mint token: "+err.Error())
		return
	}
	// Upstream = the fork_of of the USER's repo (set by xpcloud at fork
	// time); fall back to the installed manifest's lineage.
	upstream := ""
	code, meta, err := xpcloudJSON(http.MethodGet,
		xpcloudBaseURL()+"/api/v1/repos/"+userID+"/"+app, bearer, nil)
	if err == nil && code == 200 {
		if fo, _ := meta["fork_of"].(string); fo != "" {
			upstream = fo
		}
	}
	if upstream == "" {
		upstream = appUpstreamSlug(userID, app)
	}
	code, resp, err := xpcloudJSON(http.MethodPost,
		xpcloudBaseURL()+"/api/v1/repos/"+upstream+"/pulls", bearer,
		map[string]any{
			"title":       body.Title,
			"body":        body.Body,
			"head_owner":  userID,
			"head_name":   app,
			"head_branch": "main",
			"base_branch": "main",
		})
	if err != nil {
		fail(c, http.StatusBadGateway, 1502, "xpcloud: "+err.Error())
		return
	}
	if code >= 300 {
		fail(c, http.StatusBadGateway, 1502,
			fmt.Sprintf("propose failed (%d): %v", code, resp["detail"]))
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "pull request opened",
		"data": gin.H{
			"upstream":  upstream,
			"pull":      resp,
			"pulls_url": "https://xp.io/" + upstream + "/pulls",
		},
	})
}

// tenantHasApp: the app is in the caller's account — on this disk (dev), in
// the spec store the scheduler echoes, or as a ready install card.
//
// A stored spec outlives its app: removing an app never deletes its
// me_app_specs row. So the row counts only while no later remove says the app
// is gone (the same rule /me/workflows applies, dropUninstalled); otherwise a
// removed app's name could never be used again ("you already have an app
// named …" with nothing in My Apps).
func tenantHasApp(userID, app string) bool {
	if st, err := os.Stat(filepath.Join(tenantAppsDir(userID), app)); err == nil && st.IsDir() {
		return true
	}
	if row := storedAppSpec(userID, app); row != nil && storedSpecStillInstalled(userID, app, row.UpdatedAt) {
		return true
	}
	for _, pc := range pendingInstallCards(userID, map[string]bool{}) {
		if pc.name == app && pc.status == "ready" {
			return true
		}
	}
	return false
}

// storedSpecStillInstalled: a stored spec written at specAt still stands for
// an installed app unless a remove came after it (and after the app's last
// run) with no restore since.
func storedSpecStillInstalled(userID, app string, specAt time.Time) bool {
	return len(dropUninstalled(userID, []string{app}, map[string]time.Time{app: specAt})) == 1
}

// newAppNameRe: the scheduler's APP_NAME_RE (sdk/ops/apps.py) — lowercase,
// 3–64 chars, starts with a letter, hyphens inside only.
var newAppNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}[a-z0-9]$`)

// MeAppNew — POST /me/apps/new {name, title?, summary?}
// Creates a brand-new app in the caller's account from the research-app
// starter (the simple scheme: data, workflows, experiments, pages — all
// empty). Queued for the scheduler, which scaffolds it in the tenant tree;
// it shows in Your Apps as installing, then ready. Nothing is published
// (POST /me/apps/:app/publish) and nothing runs.
func MeAppNew(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var body struct {
		Name    string `json:"name"`
		Title   string `json:"title"`
		Summary string `json:"summary"`
		newAppTemplateBody
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body")
		return
	}
	// Starting from a template (app_templates.go): checked before anything is
	// queued, so a wrong pick is refused in words.
	fromTemplate, code, why := templateIntentFields(body.newAppTemplateBody)
	if why != "" {
		fail(c, code, 1000+code, why)
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" && fromTemplate != nil && strings.TrimSpace(body.Title) != "" {
		// One form: the name follows from the title.
		name = newAppNameFrom(userID, strings.TrimSpace(body.Title))
	}
	if !newAppNameRe.MatchString(name) {
		fail(c, http.StatusBadRequest, 1400, "the name is 3–64 lowercase letters, digits and hyphens, starting with a letter")
		return
	}
	if tenantHasApp(userID, name) {
		fail(c, http.StatusConflict, 1409, "you already have an app named "+name)
		return
	}
	title, summary := strings.TrimSpace(body.Title), strings.TrimSpace(body.Summary)
	if len(title) > 120 || len(summary) > 500 {
		fail(c, http.StatusBadRequest, 1400, "the title is at most 120 characters and the summary 500")
		return
	}
	if id, builtin := fromTemplate["template"].(string); builtin && summary == "" {
		summary = builtinSummary[id]
	}
	payload := map[string]any{
		"as": name, "name": name, "title": title, "summary": summary,
		"kind": "autoresearch", "template": "default",
	}
	// From a built-in template: template becomes its id. From a published one: it becomes {app, owner, id} (instead of
	// the starter's name) and fields carries the form's values.
	for k, v := range fromTemplate {
		payload[k] = v
	}
	// A deleted app of this name leaves its branch heads behind, and the new app would show their commit and age until its
	// own first push arrives. Published tags stay: people who installed that app still follow them.
	if err := common.DB.Where("owner_sub = ? AND app = ? AND ref LIKE ?", userID, name, "refs/heads/%").
		Delete(&models.XpioAppHead{}).Error; err != nil {
		log.Printf("new app %s: old heads kept: %v", name, err)
	}
	intentID := writeIntentDirect(userID, "new_app", payload)
	if intentID == "" {
		fail(c, http.StatusInternalServerError, 1500, "queue new app intent")
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ret_code": 0, "message": "creating",
		"data": gin.H{"intent_id": intentID, "app": name},
	})
}
