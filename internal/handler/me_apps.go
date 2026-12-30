package handler

// /api/v1/me/apps — user-scoped install + uninstall surface.
//
// Install/uninstall require running Python (sdk.ops.apps.app_install
// resolves the slug → repo URL, clones, parses xpcloud.yaml, validates
// the manifest, optionally pulls skill_imports). That Python lives on
// the operator host with the proper venv + secrets — not in this Go
// container. So the handler writes an INTENT FILE to
// ~/.lumilake/me-intents/<uuid>.json and returns 202 Accepted with the
// intent_id. A small picker on the scheduler side (separate task)
// consumes the intent dir, runs the action via the venv'd CLI, and
// writes <uuid>.result.json next to the intent file. The frontend
// polls GET /me/intents/:id for the result.
//
// Auth: session JWT or PAT with apps:write scope (PAT scope check is
// stubbed in P0 — currentUserID() is sufficient gate; full scope
// enforcement lands with task #6).

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

// tenantRoot returns the per-user app root on the operator host.
// Convention (multi-tenant phase 1, 2026-05-22): each user gets a
// HOME-shaped dir at /home/webmaster/.tenants/<user_sub>/ containing
// .xp/apps/ and .lumilake/. The intent picker sets HOME to this dir
// before calling app_install, so Path.home()-based installs land here.
//
// Operator's own apps stay at /home/webmaster/.xp/apps/ untouched; the
// scheduler discovers loops from BOTH that root and every tenant dir.
func tenantRoot(userSub string) string {
	return filepath.Join(operatorHome(), ".tenants", userSub)
}

// tenantAppsDir is the apps/ root for a specific user — composes with
// tenantRoot above. Equivalent to ~/.xp/apps for that tenant.
func tenantAppsDir(userSub string) string {
	return filepath.Join(tenantRoot(userSub), ".xp", "apps")
}

// slugRe — xp.io app slugs are alphanumeric+hyphen, optionally namespaced
// like `owner/name` or shorthand `name` (resolved by the scheduler).
var slugRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)

type meAppsInstallBody struct {
	Slug    string `json:"slug"    binding:"required"`
	Runtime string `json:"runtime"` // "local" | "cloud"; defaults to local in P0
	As      string `json:"as"`      // optional rename
	// Services: this install's own setup for services the app uses,
	// {<alias>: {setup: {...}}} — written to .user-overrides.yaml by the
	// installer and kept across updates (services plan §3/§4).
	Services map[string]installServiceSetup `json:"services"`
}

type installServiceSetup struct {
	Setup map[string]any `json:"setup"`
}

// installServicesProblem: why an install's service setups can't be taken, or "".
func installServicesProblem(sv map[string]installServiceSetup) string {
	if len(sv) == 0 {
		return ""
	}
	if len(sv) > 16 {
		return "at most 16 service setups"
	}
	for alias, e := range sv {
		if !moduleIDRe.MatchString(alias) {
			return "service " + alias + ": not a service name of this app"
		}
		if e.Setup == nil {
			return "service " + alias + ": setup is a mapping of the service's inputs"
		}
	}
	if raw, err := json.Marshal(sv); err != nil || len(raw) > 8<<10 {
		return "the service setups are at most 8 KiB"
	}
	return ""
}

// POST /api/v1/me/apps
// Body: {"slug":"owner/name","runtime":"local"}
// Returns: 202 {data: {intent_id, status:"pending"}}.
func MeAppsInstall(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	var body meAppsInstallBody
	if err := c.ShouldBindJSON(&body); err != nil {
		fail(c, http.StatusBadRequest, 1400, "invalid body: "+err.Error())
		return
	}
	if !slugRe.MatchString(body.Slug) {
		fail(c, http.StatusBadRequest, 1400, "invalid slug — expected alphanumeric, dot, slash, hyphen, underscore, ≤128 chars")
		return
	}
	if body.Runtime == "" {
		body.Runtime = "local"
	}
	if body.Runtime != "local" && body.Runtime != "cloud" {
		fail(c, http.StatusBadRequest, 1400, "runtime must be local|cloud")
		return
	}
	if body.As != "" && !slugRe.MatchString(body.As) {
		fail(c, http.StatusBadRequest, 1400, "invalid 'as' name")
		return
	}
	if why := installServicesProblem(body.Services); why != "" {
		fail(c, http.StatusBadRequest, 1400, why)
		return
	}
	// Kind gate — only kind=app (and legacy autoresearch) is installable.
	// Skills are imported by apps, agents are subscribed, datasets are
	// mounted, strategy/workflow are browse-only. Fail-OPEN when the kind
	// can't be resolved (bare slugs, drafts, xpcloud down) — the Python
	// installer re-checks authoritatively and returns the same pointers.
	if kind := marketplaceRepoKind(c, body.Slug); kind != "" && kind != "app" && kind != "autoresearch" {
		// `agent` needs a second look. app_push MIGRATES kind app -> agent on
		// publish (it reports "migrated": {"kind": "app -> agent"}), so an app
		// authored and validated as kind=app arrives here labelled agent and gets
		// told to subscribe — which is the wrong verb entirely: subscribing gives
		// you a knowledge bank, not the workspace, surfaces or tools. Every app
		// published through the normal path was uninstallable from the
		// marketplace because of this.
		//
		// The label cannot distinguish them, so ask whether the repo is RUNNABLE:
		// declares loops[] or tools[]. A knowledge agent is a memory bank and has
		// neither, so it still gets the subscribe pointer.
		if kind != "agent" || !repoIsRunnable(userID, body.Slug) {
			fail(c, http.StatusUnprocessableEntity, 1422, kindInstallPointer(kind, body.Slug))
			return
		}
	}

	payload := map[string]any{
		"slug":    body.Slug,
		"runtime": body.Runtime,
		"as":      body.As,
	}
	if len(body.Services) > 0 {
		payload["services"] = body.Services
	}
	id := writeIntent(c, "install", userID, payload)
	if id == "" {
		return // writeIntent already wrote the error response
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ret_code": 0, "message": "intent queued",
		"data": gin.H{"intent_id": id, "status": "pending"},
	})
}

// DELETE /api/v1/me/apps/:app — uninstall via intent.
func MeAppsUninstall(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	// Uninstall targets a single directory name under the caller's tenant app
	// tree. Be PERMISSIVE on charset (legacy drafts composed before slugs were
	// enforced can carry spaces / uppercase, e.g. "Musk X Trade Monitor-draft")
	// so the user can always clean them up — but hard-block path traversal.
	if app == "" || len(app) > 160 || strings.ContainsAny(app, "/\\") || strings.Contains(app, "..") || strings.HasPrefix(app, ".") {
		fail(c, http.StatusBadRequest, 1400, "invalid app name")
		return
	}
	id := writeIntent(c, "uninstall", userID, map[string]any{"app": app})
	if id == "" {
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ret_code": 0, "message": "intent queued",
		"data": gin.H{"intent_id": id, "status": "pending"},
	})
}

// POST /api/v1/me/apps/:app/restore — bring an uninstalled app back from
// .xp/.trash (2026-12-03).
//
// Uninstall has always ARCHIVED rather than destroyed and told the user so
// ("archived to .xp/.trash (recoverable)"), but there was no way to ask for it
// back: the operator deleted an app in Studio, moved to another computer, and
// it was gone for good short of editing the scheduler's volume by hand. The
// restore itself runs on the scheduler (it owns the apps PVC), as an intent;
// this handler only validates the name and says how it went.
//
// `trash` (optional in the body) names one archived entry (`<app>-<ts>`); with
// none the newest is restored. Two copies are refused by the picker, not
// silently overwritten.
func MeAppsRestore(c *gin.Context) {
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
	_ = c.ShouldBindJSON(&body) // an empty body is fine: newest entry wins
	payload := map[string]any{"app": app}
	if t := strings.TrimSpace(body.Trash); t != "" {
		// An archive entry name is <app>-<unix ts>; same charset rule as an app.
		if len(t) > 200 || strings.ContainsAny(t, "/\\") || strings.Contains(t, "..") || strings.HasPrefix(t, ".") {
			fail(c, http.StatusBadRequest, 1400, "invalid archive name")
			return
		}
		payload["trash"] = t
	}
	id := writeIntent(c, "restore_app", userID, payload)
	if id == "" {
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ret_code": 0, "message": "intent queued",
		"data": gin.H{"intent_id": id, "status": "pending"},
	})
}

// POST /api/v1/me/apps/:app/update — pull upstream updates into an installed
// app (three-way merge via ops.app_update). Queued as an intent the scheduler
// runs (it has the venv + tenant mounts), same pattern as install/uninstall.
func MeAppUpdate(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	app := c.Param("app")
	if !slugRe.MatchString(app) {
		fail(c, http.StatusBadRequest, 1400, "invalid app name")
		return
	}
	var body struct {
		DryRun bool `json:"dry_run"`
	}
	_ = c.ShouldBindJSON(&body) // optional
	id := writeIntent(c, "update", userID, map[string]any{"app": app, "dry_run": body.DryRun})
	if id == "" {
		return
	}
	c.JSON(http.StatusAccepted, gin.H{
		"ret_code": 0, "message": "update queued",
		"data": gin.H{"intent_id": id, "status": "pending"},
	})
}

// GET /api/v1/me/apps — list installed apps for the current user.
// Reads from the caller's tenant root + appends operator-shared apps
// (the historical ~/.xp/apps/ tree) so the operator's own loops still
// surface for everyone. Each row carries a `tenant` flag so the UI
// can disambiguate shared vs personal installs.
func MeAppsList(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	type appCard struct {
		Name     string `json:"name"`
		HasMfst  bool   `json:"has_manifest"`
		HasXPCld bool   `json:"has_xpcloud"`
		HasOverr bool   `json:"has_user_overrides"`
		Tenant   bool   `json:"tenant"` // true = this user's tenant root; false = operator-shared
		Status   string `json:"status"` // "ready" | "installing" | "failed"
		Error    string `json:"error,omitempty"`
		UI       *appUI `json:"ui,omitempty"` // optional Studio sidebar + surface declaration (xpcloud.yaml::ui)
		// Update: installed from someone else's repo whose published version is
		// newer ("Update available · v0.10.6 → v0.10.8"; me_app_updates.go).
		Update *appUpdate `json:"update,omitempty"`
		// InstalledAt: when the person's CURRENT install completed (RFC3339
		// UTC; installedAtFromIntents). Absent when unknown, never a zero time.
		InstalledAt string `json:"installed_at,omitempty"`
	}
	out := make([]appCard, 0, 16)
	onDisk := map[string]bool{} // names backed by a real install (dedupe vs pending intents)

	walk := func(root string, isTenant bool) {
		entries, err := os.ReadDir(root)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			dir := filepath.Join(root, e.Name())
			_, mfstOK := ResolveManifestPath(dir)
			_, xpOK := ResolveSpecPath(dir)
			_, ovErr := os.Stat(filepath.Join(dir, ".user-overrides.yaml"))
			// Best-effort parse of the optional ui: block (nil when absent
			// or unparseable) so the Studio sidebar can render app-declared
			// entries + surfaces. readAppUI lives in me_app_ui.go.
			var ui *appUI
			if xpOK {
				ui = readAppUI(dir)
			}
			onDisk[e.Name()] = true
			out = append(out, appCard{
				Name:     e.Name(),
				HasMfst:  mfstOK,
				HasXPCld: xpOK,
				HasOverr: ovErr == nil,
				Tenant:   isTenant,
				Status:   "ready",
				UI:       ui,
			})
		}
	}
	// Caller's own tenant — primary surface.
	walk(tenantAppsDir(userID), true)
	// Operator-shared apps (existing ~/.xp/apps tree) appear after,
	// flagged tenant:false so the UI can show them as read-only.
	walk(filepath.Join(operatorHome(), ".xp", "apps"), false)

	// Merge in-flight + failed installs for THIS caller so an optimistic
	// card shows immediately (the picker writes the real dir up to ~60s
	// later). Strictly user_sub-filtered: the me-intents dir is shared
	// across users, so an unfiltered scan would leak other tenants' installs.
	intentRows := installIntentRows(userID)
	for _, pc := range cardsFromIntents(intentRows, onDisk) {
		out = append(out, appCard{
			Name:   pc.name,
			Tenant: true,
			Status: pc.status,
			Error:  pc.err,
		})
	}
	// The install time of each ready card, from the same rows (no extra query).
	// The guide anchors "this take" on it (lumid-ui lib/guide guideAnchor).
	installedAt := installedAtFromIntents(intentRows)
	for i := range out {
		if t, ok := installedAt[out[i].Name]; ok && out[i].Tenant && out[i].Status == "ready" {
			out[i].InstalledAt = t.UTC().Format(time.RFC3339)
		}
	}

	// Cross-node enrichment: on UKS identity (svc node) can't read the
	// scheduler's app PVC (compute node, RWO), and kind=agent apps install to
	// .xp/agents (not the .xp/apps dir walk() scans) — so tenant cards arrive
	// as bare DB stubs with no ui: block, and the Studio sidebar has nothing to
	// render. Backfill the ui: (+ mark xpcloud-backed) from the INSTALLED spec
	// the scheduler echoed (me_app_specs), else the PUBLISHED xp.io spec — the
	// same order MeAppConfig reads. Best-effort; only for ready tenant cards
	// missing a ui block.
	for i := range out {
		if !out[i].Tenant || out[i].Status != "ready" || out[i].UI != nil {
			continue
		}
		name := out[i].Name
		if spec, ok := cardSpecForParse(storedAppSpec(userID, name), func() ([]byte, bool) {
			return fetchRepoSpecForParse(userID, name)
		}); ok {
			if ui := parseAppUI(spec); ui != nil {
				out[i].UI = ui
			}
			out[i].HasXPCld = true
		}
	}

	var ready []string
	for i := range out {
		if out[i].Tenant && out[i].Status == "ready" {
			ready = append(ready, out[i].Name)
		}
	}
	if ups := appUpdatesFor(userID, ready); len(ups) > 0 {
		for i := range out {
			if u := ups[out[i].Name]; u != nil && out[i].Tenant {
				out[i].Update = u
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{"apps": out},
	})
	return // (kept to mirror the early-return on error below; non-fatal)
}

// cardSpecForParse picks the spec an app card's ui: block is read from. The
// installed spec wins: the published one belongs to whoever PUBLISHED the app,
// so a user who renamed their install (title, ui.sidebar.label) or installed
// it under another name kept seeing the publisher's label in the sidebar —
// two rows both reading "MLSys Research" (2026-11-27). The published spec is
// the fallback for an install the scheduler has not echoed yet.
func cardSpecForParse(stored *models.MeAppSpec, published func() ([]byte, bool)) ([]byte, bool) {
	if stored != nil && stored.SpecYAML != "" {
		return normalizeSpecBytes([]byte(stored.SpecYAML), ""), true
	}
	return published()
}

// pendingCard is a synthetic app card derived from an unresolved or failed
// install intent (no on-disk app yet).
type pendingCard struct {
	name   string
	status string // "installing" | "failed"
	err    string
}

// pendingInstallCards reads THIS user's install intents from the DB queue and
// returns synthetic My-Apps cards. On UKS identity can't see the scheduler's
// apps PVC (different node, RWO), so `onDisk` is usually empty and the DB queue
// doubles as the node-agnostic install registry: a `done` row surfaces as a
// `ready` card here even though the file isn't locally visible. user_sub
// filtering is mandatory. Newest intent per app name wins.
//
// UNINSTALL MUST BE READ HERE TOO, and this is subtle enough to be worth
// stating: because the DB queue *is* the install registry on UKS, an app is
// only gone from My Apps once its install row stops producing a card. Scanning
// `install` alone meant the picker archived every copy on disk (correctly) and
// the card was still regenerated on the very next poll from the untouched
// `done` install row — the app came back, which is the "delete doesn't work"
// report. The `onDisk` guard cannot save us: identity can't read the PVC, so
// onDisk is empty precisely when this matters.
//
// So take both actions newest-first and let the newest intent per app decide.
// A FAILED uninstall deliberately falls through to the older install row: the
// app really is still installed, and hiding it would be a lie that leaves the
// user no way to retry.
func pendingInstallCards(userSub string, onDisk map[string]bool) []pendingCard {
	return cardsFromIntents(installIntentRows(userSub), onDisk)
}

// installIntentRows is THIS user's install-type intents, newest first: the
// rows cardsFromIntents and installedAtFromIntents decide from. nil on error.
func installIntentRows(userSub string) []models.MeAppIntent {
	var rows []models.MeAppIntent
	if err := common.DB.
		// new_app: an app created in Studio (POST /me/apps/new) is installed
		// the moment the scheduler scaffolds it, like an install.
		Where("user_sub = ? AND action IN ?", userSub, []string{"install", "uninstall", "new_app", "restore_app"}).
		Order("created_at desc").
		Limit(400).
		Find(&rows).Error; err != nil {
		return nil
	}
	return rows
}

// installedAtFromIntents is, per install name, when the person's CURRENT
// install completed: the completed_at of the completed install-type intent
// (install, a fork's install, new_app, restore_app) that began the install as
// it stands, i.e. the OLDEST one after the newest uninstall that did not fail.
// So an uninstall and a re-install give a new time.
//
// Oldest, not newest, after that uninstall: "Make my copy" (me_fork.go) is an
// install of the fork under the SAME name that switches the install in place,
// and a repeated Install of a present app is refused, not a new install. If
// the fork's time won, the guide's anchor (lumid-ui guideAnchor: saved rows
// older than it belong to an earlier take) would jump past every step the
// learner had done before making the copy.
//
// A name whose deciding row has no completed_at is left out (unknown, never a
// zero time). `rows` MUST be newest-first, as installIntentRows returns them.
func installedAtFromIntents(rows []models.MeAppIntent) map[string]time.Time {
	out := map[string]time.Time{}
	closed := map[string]bool{} // an uninstall newer than every row still to come
	for i := range rows {
		r := rows[i]
		var payload map[string]any
		if r.Payload != "" {
			_ = json.Unmarshal([]byte(r.Payload), &payload)
		}
		name := intentAppName(payload)
		if name == "" || closed[name] {
			continue
		}
		if r.Action == "uninstall" {
			// A failed uninstall removed nothing; any other ends the older
			// installs' story for this name.
			if r.Status != "failed" {
				closed[name] = true
			}
			continue
		}
		if r.Status != "done" {
			continue
		}
		if r.Result != "" {
			if ok, _ := installResultOK([]byte(r.Result)); !ok {
				continue // ok:true envelope around a failed install
			}
		}
		// Walking newest-first, each older completed row replaces the newer.
		if r.CompletedAt == nil || r.CompletedAt.IsZero() {
			delete(out, name) // the deciding row so far has no time
			continue
		}
		out[name] = r.CompletedAt.UTC()
	}
	return out
}

// cardsFromIntents is the newest-intent-wins decision, split out from the query
// so it can be tested without a database — the install/uninstall interplay is
// where this has gone wrong before. `rows` MUST be newest-first.
func cardsFromIntents(rows []models.MeAppIntent, onDisk map[string]bool) []pendingCard {
	seen := map[string]bool{}
	var cards []pendingCard
	for i := range rows {
		r := rows[i]
		var payload map[string]any
		if r.Payload != "" {
			_ = json.Unmarshal([]byte(r.Payload), &payload)
		}
		appName := intentAppName(payload)
		if appName == "" || onDisk[appName] || seen[appName] {
			continue
		}
		if r.Action == "uninstall" {
			// Newest intent for this app is an uninstall. Unless it outright
			// failed, the app is gone or going — emit no card AND mark the
			// name seen so the older install row can't resurrect it below.
			if r.Status != "failed" {
				seen[appName] = true
			}
			continue
		}
		if r.Action == "restore_app" {
			// The other half of uninstall (2026-12-03): an app comes back from
			// .xp/.trash, so its archived install row must be able to surface
			// again — the uninstall above marked the name seen. A restore that
			// FAILED restores nothing: say so quietly (the toast told them why)
			// rather than emitting a card, which would then be re-read as a
			// broken install ("a failed restore is not a failed install").
			switch r.Status {
			case "done":
				seen[appName] = true
				cards = append(cards, pendingCard{name: appName, status: "ready"})
			case "pending", "claimed":
				if time.Since(r.CreatedAt) > time.Hour {
					continue
				}
				seen[appName] = true
				cards = append(cards, pendingCard{name: appName, status: "installing"})
			default: // failed
				seen[appName] = true
			}
			continue
		}
		switch r.Status {
		case "done":
			seen[appName] = true
			ok, msg := true, ""
			if r.Result != "" {
				ok, msg = installResultOK([]byte(r.Result))
			}
			if ok {
				cards = append(cards, pendingCard{name: appName, status: "ready"})
			} else {
				cards = append(cards, pendingCard{name: appName, status: "failed", err: msg})
			}
		case "failed":
			seen[appName] = true
			// A FAILED install does not mean the app is absent. Re-installing
			// something already present fails by design ("app already installed
			// at …; use a different --new-name or uninstall first"), and a user
			// clicking Install twice — or re-installing to pick up an update —
			// hits exactly that.
			//
			// Reporting the app as `failed` on that basis is worse than
			// cosmetic: MeAppsList only backfills the `ui:` block for cards that
			// are `ready`, so a poisoned card loses its surfaces, its sidebar
			// label and its icon, and the Studio workspace silently downgrades a
			// working app to the bare workflow view. Measured 2026-08-29 on a
			// live account whose app was installed and healthy the whole time.
			//
			// So look further back: if an OLDER install for this app succeeded
			// and nothing uninstalled it since, the app is present and the newer
			// failure is a redundant attempt, not a broken install.
			if installedEarlier(rows[i+1:], appName) {
				cards = append(cards, pendingCard{name: appName, status: "ready"})
				continue
			}
			// A failed create made nothing: no card (the form said why).
			if r.Action == "new_app" {
				continue
			}
			_, msg := installResultOK([]byte(r.Result))
			if msg == "" {
				msg = "install failed"
			}
			cards = append(cards, pendingCard{name: appName, status: "failed", err: msg})
		default: // pending | claimed
			// Age guard: skip stale (>1h) unresolved intents so a dead/abandoned
			// intent doesn't clutter My Apps forever.
			if time.Since(r.CreatedAt) > time.Hour {
				continue
			}
			seen[appName] = true
			cards = append(cards, pendingCard{name: appName, status: "installing"})
		}
	}
	return cards
}

// installedEarlier reports whether `older` (newest-first, strictly older than
// the row being judged) shows this app successfully installed and NOT removed
// since. It scans newest-first and stops at the first decisive row, so an
// uninstall that came after the successful install correctly wins.
func installedEarlier(older []models.MeAppIntent, app string) bool {
	for i := range older {
		r := older[i]
		var payload map[string]any
		if r.Payload != "" {
			_ = json.Unmarshal([]byte(r.Payload), &payload)
		}
		if intentAppName(payload) != app {
			continue
		}
		if r.Action == "uninstall" {
			// Removed at some point after any older install — decisive.
			return r.Status == "failed"
		}
		if r.Action == "install" && r.Status == "done" {
			ok, _ := true, ""
			if r.Result != "" {
				ok, _ = installResultOK([]byte(r.Result))
			}
			if ok {
				return true
			}
		}
	}
	return false
}

// installResultOK interprets a picker result file. The picker writes
// top-level `ok:true` to mean "intent processed" even when the install
// itself failed — the real failure is nested in `data` as an HTTP-ish
// status (>=400) and/or an `error`/`body.detail` string. Returns
// (success, errorMessage).
func installResultOK(rb []byte) (bool, string) {
	var res struct {
		OK    bool           `json:"ok"`
		Error string         `json:"error"`
		Data  map[string]any `json:"data"`
	}
	if json.Unmarshal(rb, &res) != nil {
		return false, "install failed"
	}
	if !res.OK {
		if res.Error != "" {
			return false, res.Error
		}
		return false, "install failed"
	}
	// ok:true — inspect the nested data for an embedded failure.
	if res.Data != nil {
		if st, ok := res.Data["status"].(float64); ok && st >= 400 {
			if e, _ := res.Data["error"].(string); e != "" {
				return false, e
			}
			if body, ok := res.Data["body"].(map[string]any); ok {
				if d, _ := body["detail"].(string); d != "" {
					return false, d
				}
			}
			return false, "install failed (HTTP " + strconv.Itoa(int(st)) + ")"
		}
		if e, _ := res.Data["error"].(string); e != "" {
			return false, e
		}
	}
	return true, ""
}

// installAppName derives the display name for an install intent from its
// payload: the explicit `as` rename, else the last path segment of the slug.
// intentAppName resolves the app-directory name any queue intent refers to.
// Install intents carry {slug, as}; uninstall carries {app} (see MeAppsUninstall).
// Kept separate from installAppName so the install naming rules — `as` wins,
// slug basename, `-draft` stripped — stay exactly as they were.
func intentAppName(payload map[string]any) string {
	if n := installAppName(payload); n != "" {
		return n
	}
	if payload == nil {
		return ""
	}
	if app, _ := payload["app"].(string); strings.TrimSpace(app) != "" {
		return strings.TrimSpace(app)
	}
	return ""
}

func installAppName(payload map[string]any) string {
	if payload == nil {
		return ""
	}
	if as, _ := payload["as"].(string); strings.TrimSpace(as) != "" {
		return strings.TrimSpace(as)
	}
	slug, _ := payload["slug"].(string)
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return ""
	}
	if i := strings.LastIndex(slug, "/"); i >= 0 {
		slug = slug[i+1:]
	}
	return strings.TrimSuffix(slug, "-draft")
}

// GET /api/v1/me/intents/:id — fetch intent status + result from the DB queue.
// Returns status "completed" once the picker posts a result (done|failed),
// else "pending". The bearer column is NEVER included in the returned
// envelope (it lives outside `payload`).
func MeIntentGet(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	id := c.Param("id")
	if !meIntentIDRe.MatchString(id) {
		fail(c, http.StatusBadRequest, 1400, "invalid intent id")
		return
	}
	// Scoped to the CALLER's intents. The lookup used to match on id alone, so
	// any authenticated user who learned (or guessed) an intent UUID could
	// read another user's intent — payloads carry app names, loop args and
	// run subjects. A foreign id 404s indistinguishably from a nonexistent
	// one, so the endpoint leaks nothing about which ids exist. Admins are
	// not exempted here on purpose: nothing in the product polls another
	// user's intent by id, and an ops need reads the DB.
	var row models.MeAppIntent
	if err := common.DB.Where("id = ? AND user_sub = ?", id, userID).
		First(&row).Error; err != nil {
		fail(c, http.StatusNotFound, 1404, "intent not found")
		return
	}
	var payload map[string]any
	if row.Payload != "" {
		_ = json.Unmarshal([]byte(row.Payload), &payload)
	}
	envelope := gin.H{
		"intent_id":  row.ID,
		"action":     row.Action,
		"user_sub":   row.UserSub,
		"created_at": row.CreatedAt.UTC().Format(time.RFC3339),
		"payload":    payload,
	}
	if row.Status == "done" || row.Status == "failed" {
		var result map[string]any
		if row.Result != "" {
			_ = json.Unmarshal([]byte(row.Result), &result)
		}
		c.JSON(http.StatusOK, gin.H{
			"ret_code": 0, "message": "ok",
			"data": gin.H{
				"intent_id": id,
				"status":    "completed",
				"intent":    envelope,
				"result":    result,
			},
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ret_code": 0, "message": "ok",
		"data": gin.H{
			"intent_id": id,
			"status":    "pending",
			"intent":    envelope,
		},
	})
}

// MeInstallIntentDelete — DELETE /me/install-intents/:name. Permanently
// removes the caller's install intent(s) for an app NAME (json + result),
// so a failed/optimistic install card can actually be dismissed. Scoped to
// the caller's own intents (user_sub match); path-traversal blocked. This is
// a synchronous file delete — no picker round-trip — because a failed install
// has no app on disk to uninstall.
func MeInstallIntentDelete(c *gin.Context) {
	userID, ok := currentUserID(c)
	if !ok {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return
	}
	name := c.Param("name")
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		fail(c, http.StatusBadRequest, 1400, "invalid app name")
		return
	}
	// Delete THIS user's install intents whose derived app name matches.
	var rows []models.MeAppIntent
	if err := common.DB.Where("user_sub = ? AND action = ?", userID, "install").
		Find(&rows).Error; err != nil {
		ok_(c, "dismissed", gin.H{"removed": 0})
		return
	}
	var delIDs []string
	for i := range rows {
		var payload map[string]any
		if rows[i].Payload != "" {
			_ = json.Unmarshal([]byte(rows[i].Payload), &payload)
		}
		if installAppName(payload) == name {
			delIDs = append(delIDs, rows[i].ID)
		}
	}
	if len(delIDs) > 0 {
		common.DB.Where("id IN ?", delIDs).Delete(&models.MeAppIntent{})
	}
	ok_(c, "dismissed", gin.H{"removed": len(delIDs)})
}

// writeIntent enqueues an intent into the DB-backed queue (see
// me_intents_db.go / models.MeAppIntent) and returns its id. Replaces the old
// pod-local file queue, which never crossed from identity to the scheduler on
// UKS. On failure it writes a fail() response to c and returns "".
func writeIntent(c *gin.Context, action, userSub string, payload map[string]any) string {
	id, err := insertIntent(action, userSub, payload)
	if err != nil {
		fail(c, http.StatusInternalServerError, 1500, "queue intent: "+err.Error())
		return ""
	}
	return id
}
