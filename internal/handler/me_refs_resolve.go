package handler

// GET /api/v1/me/refs/resolve?ref=<ref>  (docs/architecture/CLAUDE-CODE.md
// sections 3 and 7). Everything the "Claude Code" button needs to move a
// checkout to an object: clone URL, what to check out, the file to open.
// Authorized as the caller; a non-owner only ever sees PUBLISHED state.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

var (
	refSlugRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	refTsRe     = regexp.MustCompile(`^\d{8}T\d{6}Z$`)
	refThreadRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// parsedRef is a ref in canonical parts.
type parsedRef struct {
	Kind       string // app | workflow | run | experiment | version | chat
	App        string
	Workflow   string // workflow, run
	TS         string // run: a timestamp or "latest"
	Experiment string // experiment, version
	Version    string // version
	Thread     string // chat
}

func (p parsedRef) canonical() string {
	switch p.Kind {
	case "app":
		return "app:" + p.App
	case "workflow":
		return "workflow:" + p.App + "/" + p.Workflow
	case "run":
		return "run:" + p.App + "/" + p.Workflow + "@" + p.TS
	case "experiment":
		return "experiment:" + p.App + "/" + p.Experiment
	case "version":
		return "experiment:" + p.App + "/" + p.Experiment + "#" + p.Version
	case "chat":
		return "chat:" + p.Thread
	}
	return ""
}

// parseRef accepts the canonical grammar plus the legacy input forms
// (`<app>`, `<app>:<wf>`, `<app>/<wf>`, `scheduled:<app>:<wf>:<ts>`,
// `study:<app>/<exp>`).
func parseRef(raw string) (parsedRef, error) {
	s := strings.TrimSpace(raw)
	bad := func() (parsedRef, error) { return parsedRef{}, fmt.Errorf("bad ref %q", raw) }
	if s == "" {
		return bad()
	}
	kind, rest, hasKind := strings.Cut(s, ":")
	switch kind {
	case "scheduled":
		f := strings.Split(rest, ":")
		if len(f) != 3 || !refSlugRe.MatchString(f[0]) || !refSlugRe.MatchString(f[1]) || !refTsRe.MatchString(f[2]) {
			return bad()
		}
		return parsedRef{Kind: "run", App: f[0], Workflow: f[1], TS: f[2]}, nil
	case "chat":
		if !refThreadRe.MatchString(rest) {
			return bad()
		}
		return parsedRef{Kind: "chat", Thread: rest}, nil
	case "app":
		if !refSlugRe.MatchString(rest) {
			return bad()
		}
		return parsedRef{Kind: "app", App: rest}, nil
	case "workflow":
		app, wf, ok := strings.Cut(rest, "/")
		if !ok || !refSlugRe.MatchString(app) || !refSlugRe.MatchString(wf) {
			return bad()
		}
		return parsedRef{Kind: "workflow", App: app, Workflow: wf}, nil
	case "run":
		head, ts, ok := strings.Cut(rest, "@")
		app, wf, ok2 := strings.Cut(head, "/")
		if !ok || !ok2 || !refSlugRe.MatchString(app) || !refSlugRe.MatchString(wf) ||
			(ts != "latest" && !refTsRe.MatchString(ts)) {
			return bad()
		}
		return parsedRef{Kind: "run", App: app, Workflow: wf, TS: ts}, nil
	case "experiment", "study":
		head, ver, hasVer := strings.Cut(rest, "#")
		app, exp, ok := strings.Cut(head, "/")
		if !ok || !refSlugRe.MatchString(app) || !refSlugRe.MatchString(exp) || (hasVer && ver == "") {
			return bad()
		}
		if hasVer {
			return parsedRef{Kind: "version", App: app, Experiment: exp, Version: ver}, nil
		}
		return parsedRef{Kind: "experiment", App: app, Experiment: exp}, nil
	}
	// No known prefix: `<app>:<wf>`, `<app>/<wf>`, or `<app>`.
	_ = hasKind
	if a, w, ok := strings.Cut(s, ":"); ok && refSlugRe.MatchString(a) && refSlugRe.MatchString(w) {
		return parsedRef{Kind: "workflow", App: a, Workflow: w}, nil
	}
	if a, w, ok := strings.Cut(s, "/"); ok && refSlugRe.MatchString(a) && refSlugRe.MatchString(w) {
		return parsedRef{Kind: "workflow", App: a, Workflow: w}, nil
	}
	if refSlugRe.MatchString(s) {
		return parsedRef{Kind: "app", App: s}, nil
	}
	return bad()
}

// resolvedRef is the response body.
type resolvedRef struct {
	Ref       string      `json:"ref"`
	App       string      `json:"app"`
	Owner     string      `json:"owner"`
	IsOwner   bool        `json:"is_owner"`
	CloneURL  string      `json:"clone_url"`
	Checkout  refCheckout `json:"checkout"`
	Path      string      `json:"path"`
	StudioURL string      `json:"studio_url"`
	SessionID *string     `json:"session_id"`
	// The app's head (owner only; non-owners see published state) and its
	// latest published version, for app_get view=git.
	HeadSha          string `json:"head_sha"`
	PublishedVersion string `json:"published_version"`
	PublishedTag     string `json:"published_tag"`
	// Chat refs only: whether branch cc/<thread> exists on xp.io yet (set when
	// the source can tell; absent otherwise).
	Pushed *bool `json:"pushed,omitempty"`
	// Experiment refs with working notes only (owner only): where the newest
	// Claude Code session of that work ran (me_refs_notes.go).
	Machine    string `json:"machine,omitempty"`
	ProjectDir string `json:"project_dir,omitempty"`
}

// branchPusher is an optional refSource capability.
type branchPusher interface {
	BranchPushed(slug, branch string) bool
}

type refCheckout struct {
	Kind  string `json:"kind"` // sha | branch
	Value string `json:"value"`
}

// refSource is what resolution needs from the outside world; tests fake it.
type refSource interface {
	// Repo returns the repo slug ("<owner_sub>/<app>") and its owner's
	// sub + display handle for the app as the caller sees it, or ok=false when
	// the caller has no such app.
	Repo(userSub, app string) (slug, ownerSub, handle string, ok bool)
	// Installed: the caller has an install (or their own app) under this name.
	Installed(userSub, app string) bool
	// Head is the repo's current main sha ("" unknown).
	Head(slug string) string
	// Tags lists the repo's tag names.
	Tags(slug string) []string
	// RunProvenance finds the caller's run (ts may be "latest") and returns its
	// git sha and the ts it resolved to. Empty sha = run unknown or has no git.
	RunGit(userSub, app, workflow, ts string) (sha, resolvedTS string, found bool)
	// VersionRunSha: sha of the newest run that ran an experiment version.
	VersionRunSha(userSub, app, version string) string
	// Chat returns a chat's app and claude session.
	Chat(userSub, id string) (app, session string, ok bool)
}

const studioBase = "https://lum.id/studio"

var errRefNotFound = errors.New("not found")

// errRefNoRepo: the app exists only in Studio and has never been pushed to xp.io, so there is no
// repository to clone yet. Distinct from errRefNotFound so the dialog can say what to do.
var errRefNoRepo = errors.New("no repo")

// errRefNotInstalled: the caller has nothing installed under that name and no repo of their own by it
// (e.g. a published app they have not installed yet). Distinct from errRefNoRepo, whose words ("it only
// exists in Studio, publish it") are wrong for someone else's published app.
var errRefNotInstalled = errors.New("not installed")

// refNotInstalledError carries the app name with errRefNotInstalled (a chat ref names its app only
// after resolution).
type refNotInstalledError struct{ app string }

func (e refNotInstalledError) Error() string { return "not installed: " + e.app }
func (e refNotInstalledError) Unwrap() error { return errRefNotInstalled }

// notInstalledWords is what the dialog / Claude Code says for errRefNotInstalled.
func notInstalledWords(app string, published bool) string {
	if published {
		return fmt.Sprintf("%s is published, but you haven't installed it yet. Install it from the Studio "+
			"marketplace (or with app_install in Claude Code), then open this again.", app)
	}
	return fmt.Sprintf("You have no app called %s. Check the name, or install it from the Studio marketplace "+
		"first, then open this again.", app)
}

// latestPublishedTag picks the highest vX.Y.Z tag; "" when none.
func latestPublishedTag(tags []string) string {
	type vt struct {
		name string
		n    [3]int
	}
	var all []vt
	for _, t := range tags {
		m := regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`).FindStringSubmatch(t)
		if m == nil {
			continue
		}
		var n [3]int
		for i := 0; i < 3; i++ {
			n[i], _ = strconv.Atoi(m[i+1])
		}
		all = append(all, vt{t, n})
	}
	if len(all) == 0 {
		return ""
	}
	sort.Slice(all, func(i, j int) bool {
		for k := 0; k < 3; k++ {
			if all[i].n[k] != all[j].n[k] {
				return all[i].n[k] > all[j].n[k]
			}
		}
		return false
	})
	return all[0].name
}

func resolveRefWith(src refSource, userSub string, p parsedRef) (*resolvedRef, error) {
	app := p.App
	var chatSession string
	if p.Kind == "chat" {
		a, sess, ok := src.Chat(userSub, p.Thread)
		if !ok {
			return nil, errRefNotFound
		}
		app, chatSession = a, sess
	}
	out := &resolvedRef{Ref: p.canonical(), App: app, StudioURL: studioBase}
	if app == "" { // a general chat has no repo
		out.Checkout = refCheckout{"branch", "cc/" + p.Thread}
		if chatSession != "" {
			out.SessionID = &chatSession
		}
		return out, nil
	}
	slug, ownerSub, handle, ok := src.Repo(userSub, app)
	if !ok {
		if !src.Installed(userSub, app) {
			return nil, refNotInstalledError{app}
		}
		return nil, errRefNoRepo
	}
	out.Owner = handle
	out.IsOwner = ownerSub == userSub
	// The owner's sub, not the username: xpcloud's git routes resolve a handle only when
	// XPCLOUD_HANDLE_RESOLVER_URL is set (it isn't), so a username URL answered "not found".
	// The repo's own name: an install made under another name (`as`) clones its source.
	repoName := app
	if i := strings.LastIndex(slug, "/"); i >= 0 && i < len(slug)-1 {
		repoName = slug[i+1:]
	}
	out.CloneURL = "https://xp.io/" + ownerSub + "/" + repoName + ".git"
	out.StudioURL = studioBase + "/apps/" + app

	// Non-owners are pinned to published state: the latest tag.
	published := latestPublishedTag(src.Tags(slug))
	if !out.IsOwner && published == "" {
		return nil, errRefNotFound
	}
	out.PublishedTag = published
	out.PublishedVersion = strings.TrimPrefix(published, "v")
	if out.IsOwner {
		out.HeadSha = src.Head(slug)
	}
	main := refCheckout{"branch", "main"}
	if !out.IsOwner {
		main = refCheckout{"sha", published} // `git switch --detach <tag>` accepts a tag name
	}
	out.Checkout = main

	switch p.Kind {
	case "app":
	case "workflow":
		out.Path = "workflows/" + p.Workflow + ".yaml"
		out.StudioURL += "/w/" + p.Workflow
	case "experiment":
		out.Path = "experiments/" + p.Experiment + ".yaml"
		out.StudioURL = studioBase + "/library/experiments?app=" + app + "&id=" + p.Experiment
		if nr, ok := src.(notesReader); ok && out.IsOwner {
			if n, ok := nr.ExperimentNotes(slug, p.Experiment); ok {
				out.Checkout = refCheckout{"branch", notesBranch(p.Experiment)}
				out.Path = notesPath(p.Experiment)
				if n.SessionID != "" {
					out.SessionID = &n.SessionID
				}
				out.Machine, out.ProjectDir = n.Machine, n.ProjectDir
			}
		}
	case "version":
		out.Path = "experiments/" + p.Experiment + ".yaml"
		out.StudioURL = studioBase + "/library/experiments?app=" + app + "&id=" + p.Experiment
		if out.IsOwner {
			if sha := src.VersionRunSha(userSub, app, p.Version); sha != "" {
				out.Checkout = refCheckout{"sha", sha}
			}
		}
	case "run":
		sha, ts, found := src.RunGit(userSub, app, p.Workflow, p.TS)
		if !found {
			return nil, errRefNotFound
		}
		out.Path = "workflows/" + p.Workflow + ".yaml"
		out.StudioURL += "/w/" + p.Workflow + "/r/" + ts
		out.Ref = "run:" + app + "/" + p.Workflow + "@" + p.TS
		if out.IsOwner && sha != "" {
			out.Checkout = refCheckout{"sha", sha}
		}
	case "chat":
		out.Checkout = refCheckout{"branch", "cc/" + p.Thread}
		if !out.IsOwner {
			return nil, errRefNotFound // a chat's draft branch is private to its owner
		}
		if chatSession != "" {
			out.SessionID = &chatSession
		}
		out.StudioURL = studioBase + "/apps/" + app
		if bp, ok := src.(branchPusher); ok {
			v := bp.BranchPushed(slug, out.Checkout.Value)
			out.Pushed = &v
		}
	}
	return out, nil
}

// ── production source ────────────────────────────────────────────────────────

type liveRefSource struct{}

func (liveRefSource) Repo(userSub, app string) (string, string, string, bool) {
	bearer, err := xpcloudUserJWT(userSub)
	if err != nil {
		return "", "", "", false
	}
	from, installed := installedOrigin(userSub, app)
	for _, slug := range refRepoCandidates(userSub, app, from, installed, func() string { return appUpstreamSlug(userSub, app) }) {
		code, meta, err := xpcloudJSON(http.MethodGet, xpcloudBaseURL()+"/api/v1/repos/"+slug, bearer, nil)
		if err != nil || code != 200 {
			continue
		}
		owner, _ := splitSlug(slug)
		if v, _ := meta["owner_sub"].(string); v != "" {
			owner = v
		}
		return slug, owner, handleOfSub(owner), true
	}
	return "", "", "", false
}

// refRepoCandidates: the xp.io repos an app: ref may mean, in the order tried.
//
// An app the caller has installed from someone else's repo means THAT repo, and
// only that one. Trying the caller's own <sub>/<app> first (as this did until
// 2026-12-20) let a leftover same-named fork win: a tester who once forked
// onboarding (v0.2.18), then reinstalled the publisher's v0.2.24, was told
// is_owner:true and handed the stale fork to clone.
//
// The caller's own repo comes first only when nothing is installed under that
// name, when the install IS that repo (a fork install), or when the app was made
// or restored in the caller's own tree (from == ""); then the upstream.
func refRepoCandidates(userSub, app, from string, installed bool, upstream func() string) []string {
	own := userSub + "/" + app
	if installed && from != "" && from != own {
		return []string{from}
	}
	out := []string{own}
	if up := upstream(); up != "" && up != own {
		out = append(out, up)
	}
	return out
}

// installedOrigin: where the caller's live install of app came from, by the
// newest intent for that name. installed=false when the newest is an uninstall
// (done or pending) or there is none; from=="" when the app was made (new_app)
// or restored in the caller's own tree. Identity can't read the tenant volume,
// so the intent rows are the install record (as for the My Apps cards).
func installedOrigin(userSub, app string) (from string, installed bool) {
	if common.DB == nil {
		return "", false
	}
	var rows []models.MeAppIntent
	if err := common.DB.Select("action, status, payload, created_at").
		Where("user_sub = ? AND action IN ?", userSub, []string{"install", "uninstall", "new_app", "restore_app"}).
		Order("created_at desc").Limit(400).Find(&rows).Error; err != nil {
		return "", false
	}
	return installedOriginFromIntents(rows, app)
}

// installedOriginFromIntents is installedOrigin's decision; rows newest first.
// A failed uninstall falls through to the install below it (the app is still
// there); an install that didn't complete is not an install.
func installedOriginFromIntents(rows []models.MeAppIntent, app string) (string, bool) {
	for _, r := range rows {
		var payload map[string]any
		if r.Payload != "" {
			_ = json.Unmarshal([]byte(r.Payload), &payload)
		}
		if intentAppName(payload) != app {
			continue
		}
		switch r.Action {
		case "uninstall":
			if r.Status != "failed" {
				return "", false
			}
		case "install":
			if r.Status != "done" {
				continue
			}
			slug, _ := payload["slug"].(string)
			if !repoSlugOK(slug) {
				return "", true
			}
			return slug, true
		case "new_app", "restore_app":
			if r.Status == "done" {
				return "", true
			}
		}
	}
	return "", false
}

// handleOfSub is the owner's username when chosen, else the sub.
func handleOfSub(sub string) string {
	if common.DB == nil {
		return sub
	}
	var u models.User
	if err := common.DB.Select("id", "username").Where("id = ?", sub).First(&u).Error; err == nil &&
		u.Username != nil && *u.Username != "" {
		return *u.Username
	}
	return sub
}

func (liveRefSource) Head(slug string) string {
	owner, name := splitSlug(slug)
	if sha, ok := (liveHeadPoll{}).GetHead(slug, "refs/heads/main"); ok {
		return sha
	}
	for _, b := range xpcloudBranchesOwned(owner, name) {
		if b.IsDefault {
			return b.SHA
		}
	}
	return ""
}

func (liveRefSource) BranchPushed(slug, branch string) bool {
	owner, name := splitSlug(slug)
	for _, b := range xpcloudBranchesOwned(owner, name) {
		if b.Name == branch {
			return true
		}
	}
	return false
}

func (liveRefSource) Tags(slug string) []string {
	code, resp, err := xpcloudJSON(http.MethodGet, xpcloudBaseURL()+"/api/v1/repos/"+slug+"/tags", "", nil)
	if err == nil && code == 404 {
		// A private repo's tags are the owner's only (Repo() already gated the
		// caller): read them as the owner, or published_tag is always empty.
		owner, _ := splitSlug(slug)
		if bearer, berr := xpcloudOwnerBearer(owner); berr == nil {
			code, resp, err = xpcloudJSON(http.MethodGet, xpcloudBaseURL()+"/api/v1/repos/"+slug+"/tags", bearer, nil)
		}
	}
	if err != nil || code != 200 {
		return nil
	}
	var out []string
	if arr, ok := resp["tags"].([]any); ok {
		for _, t := range arr {
			switch v := t.(type) {
			case string:
				out = append(out, v)
			case map[string]any:
				if n, _ := v["name"].(string); n != "" {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

func (liveRefSource) Installed(userSub, app string) bool {
	_, installed := installedOrigin(userSub, app)
	return installed
}

// appPublished: an app of exactly this name is listed on xp.io's marketplace.
func appPublished(app string) bool {
	for _, row := range agentListMarketplace(url.QueryEscape(app), 20) {
		if n, _ := row["name"].(string); n == app {
			return true
		}
	}
	return false
}

func (liveRefSource) RunGit(userSub, app, wf, ts string) (string, string, bool) {
	now := time.Now().UTC()
	since, until := now.Add(-90*24*time.Hour), now.Add(time.Minute)
	if ts != "latest" {
		t, err := time.Parse("20060102T150405Z", ts)
		if err != nil {
			return "", "", false
		}
		since, until = t.Add(-2*time.Minute), t.Add(2*time.Minute)
	}
	store, _, _ := runRowsFromDBScan(userSub, since, until)
	rows := mergeRunRows(journalRuns(userSub, since, until), store)
	var best *RunRow
	for i := range rows {
		r := &rows[i]
		if r.App != app || r.Name != wf {
			continue
		}
		if ts != "latest" && r.StartedISO != ts {
			continue
		}
		if best == nil || r.StartedAt > best.StartedAt {
			best = r
		}
	}
	if best == nil {
		return "", "", false
	}
	sha, _ := best.Git["sha"].(string)
	return sha, best.StartedISO, true
}

func (liveRefSource) VersionRunSha(userSub, app, version string) string {
	now := time.Now().UTC()
	since := now.Add(-90 * 24 * time.Hour)
	store, _, _ := runRowsFromDBScan(userSub, since, now.Add(time.Minute))
	rows := mergeRunRows(journalRuns(userSub, since, now.Add(time.Minute)), store)
	var best float64
	sha := ""
	for _, r := range rows {
		if r.App == app && r.Version == version && r.StartedAt >= best {
			if s, _ := r.Git["sha"].(string); s != "" {
				best, sha = r.StartedAt, s
			}
		}
	}
	return sha
}

func (liveRefSource) Chat(userSub, id string) (string, string, bool) {
	rec, err := chatStoreGet(userSub, id)
	if err != nil || rec == nil {
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return "", "", false
		}
		return "", "", false
	}
	return rec.App, rec.ClaudeSessionID, true
}

// MeRefsResolve — GET /me/refs/resolve?ref=
func MeRefsResolve(c *gin.Context) {
	userSub, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	p, err := parseRef(c.Query("ref"))
	if err != nil {
		fail(c, http.StatusBadRequest, 1400, err.Error())
		return
	}
	res, err := resolveRefWith(liveRefSource{}, userSub, p)
	if err != nil {
		failRefResolve(c, err)
		return
	}
	c.JSON(http.StatusOK, res)
}

// failRefResolve answers a resolveRefWith error in words.
func failRefResolve(c *gin.Context, err error) {
	var ni refNotInstalledError
	switch {
	case errors.As(err, &ni):
		fail(c, http.StatusNotFound, 1406, notInstalledWords(ni.app, appPublished(ni.app)))
	case errors.Is(err, errRefNoRepo):
		fail(c, http.StatusNotFound, 1405, "This app isn't on xp.io yet: it only exists in Studio. Publish it once from the app's menu to create its git repository, then open this again.")
	default:
		fail(c, http.StatusNotFound, 1404, "ref not found (or not published)")
	}
}
