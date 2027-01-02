package handler

// Terminals (docs/architecture/CLAUDE-CODE.md section 12.3): a short-lived record
// of each Claude Code that runs the Lumid plugin, so Studio can show what is open
// and ask one of them to move to another session.
//
//	POST   /me/terminals/heartbeat          PAT with mcp, or browser
//	GET    /me/terminals                    PAT with mcp, or browser, or a run (runMayRead)
//	POST   /me/terminals/:id/open           signed-in browser ONLY
//	POST   /me/terminals/:id/requests/:rid  PAT with mcp
//	DELETE /me/terminals/:id                PAT with mcp, or browser
//	GET    /me/apps/:app/work               PAT with mcp, or browser, or a run of that app
//	PUT    /me/apps/:app/repos              PAT with mcp (me_app_repos.go)
//	GET    /me/apps/:app/repos              PAT with mcp, or browser
//	POST   /me/deliveries/:run/approve      signed-in browser ONLY, admin (me_work_approve.go)
//
// Everything lives in Redis under the caller's sub (me_terminals_store.go), so
// another user's terminal or request is simply not there: 404. A request carries a
// ref and nothing else; the plugin resolves it with its own token.
//
// Cost of a heartbeat: MySQL only for auth (one indexed read for a PAT), and up to
// four Redis calls. Redis down: these routes answer 503 within a second or two.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	terminalMaxPerUser = 50
	terminalBodyMax    = 8 << 10
	// A PAT is shared by every terminal of a machine: 50 of them checking every
	// 3 s is 1,000 a minute, more than the ordinary /me bucket allows.
	terminalHeartbeatLimit = 1500
	terminalPollFast       = 3
	terminalPollSlow       = 20
	workMaxPRs             = 20
	workMaxRepos           = 12

	// webSessionClientID marks the `sessions` rows of a browser login (auth.go,
	// oauth_google.go). isWebSession depends on it.
	webSessionClientID = "lumid-web"
)

// Vars so tests can shorten them.
var (
	terminalRedisWait = time.Second
	terminalRefWait   = 2500 * time.Millisecond
	terminalOpenWait  = 8 * time.Second
)

func registerTerminalRoutes(v1 *gin.RouterGroup) {
	noStore := func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() }
	v1.POST("/me/terminals/heartbeat", meRateLimitWith("rl:me:hb:", terminalHeartbeatLimit, terminalRedisWait),
		noStore, MeTerminalHeartbeat)
	g := v1.Group("/me", meRateLimitWith("rl:me:", rateLimitN(), terminalRedisWait), noStore)
	g.GET("/terminals", MeTerminalsList)
	g.POST("/terminals/:id/open", MeTerminalOpen)
	g.POST("/terminals/:id/requests/:rid", MeTerminalRequestDone)
	g.DELETE("/terminals/:id", MeTerminalDelete)
	g.GET("/apps/:app/work", MeAppWork)
	g.PUT("/apps/:app/repos", MeAppReposPut)
	g.GET("/apps/:app/repos", MeAppRepos)
	g.POST("/deliveries/:run/approve", MeDeliveryApprove)
}

// ── who may call ─────────────────────────────────────────────────────────────

type terminalCallers int

const (
	callersPATOrBrowser terminalCallers = iota
	callersPATOnly
	callersBrowserOnly
	callersOrRun // as callersPATOrBrowser, and a live run of the person's app: reads only
)

// terminalCaller authenticates one terminal route and answers when it refuses.
// It is an allow-list of exactly two credentials: a PAT with scope mcp, and a
// browser login. Every other token lum.id issues (OAuth access tokens, a tenant
// run's bearer, internally minted ones, the chat sandbox's PAT, and any kind
// added later) gets 403. Three reads also take a run's bearer: see runMayRead.
func terminalCaller(c *gin.Context, allow terminalCallers) (string, bool) {
	tok := bearerToken(c)
	if strings.HasPrefix(tok, "lm_pat_") || strings.HasPrefix(tok, "rm_pat_") {
		// One lookup answers both "whose" and "which scopes".
		row, valid := lookupPAT(tok)
		switch {
		case !valid:
			fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		case allow == callersBrowserOnly:
			fail(c, http.StatusForbidden, 1403, "only a signed-in browser may do this: open it from Studio, not with a token")
		case !scopesHaveMCP(row.Scopes):
			fail(c, http.StatusForbidden, 1403, "token needs scope mcp")
		default:
			return row.UserID, true
		}
		return "", false
	}
	// The revocation check waits on Redis: bound it for these routes.
	orig := c.Request
	ctx, cancel := context.WithTimeout(orig.Context(), terminalRedisWait)
	defer cancel()
	c.Request = orig.WithContext(ctx)
	sub, authed := currentUserID(c)
	c.Request = orig
	if !authed {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return "", false
	}
	if allow == callersPATOnly {
		fail(c, http.StatusForbidden, 1403, "only Claude Code may do this, with a token that has scope mcp")
		return "", false
	}
	web, err := isWebSession(tok, sub)
	if err != nil {
		fail(c, http.StatusServiceUnavailable, 1503, "could not check your sign-in right now; try again")
		return "", false
	}
	if !web && allow == callersOrRun {
		app, err := runMayRead(c, tok, sub)
		if err != nil {
			fail(c, http.StatusServiceUnavailable, 1503, "could not check this run right now; try again")
			return "", false
		}
		if app != "" {
			c.Set(ctxReadingRunApp, app)
			return sub, true
		}
	}
	if !web {
		fail(c, http.StatusForbidden, 1403, "this kind of token is not accepted here: use a signed-in browser or a token with scope mcp")
		return "", false
	}
	return sub, true
}

// ctxReadingRunApp: set when the caller is a run; the value is the app it runs.
const ctxReadingRunApp = "reading_run_app"

// runMayRead returns the app of the run that tok was minted for, or "" when tok is
// not the bearer of one of sub's runs that is still going on (run_credential.go).
// An app's own check needs to know what is open before it puts a session to sleep.
// The bearer is held by app code, so this is for GET only and the handlers give it
// no more than that.
func runMayRead(c *gin.Context, tok, sub string) (string, error) {
	claims, err := common.VerifyJWTFor(tok, common.AudienceEcosystem)
	if c.Request.Method != http.MethodGet || err != nil || claims.Subject != sub || claims.App == "" || claims.RunID == "" {
		return "", nil
	}
	if common.DB == nil {
		return "", errors.New("no database")
	}
	var row models.RunCredential
	res := common.DB.Where("id = ?", claims.RunID).Limit(1).Find(&row)
	if res.Error != nil || res.RowsAffected == 0 {
		return "", res.Error
	}
	if row.UserID != sub || row.App != claims.App || row.RevokedAt != nil || !row.ExpiresAt.After(time.Now()) {
		return "", nil
	}
	return row.App, nil
}

// refForRun hides a ref that is not of the run's own app.
func refForRun(ref, app string) string {
	if p, err := parseRef(ref); err != nil || p.App != app {
		return ""
	}
	return ref
}

func scopesHaveMCP(scopes string) bool {
	for _, s := range strings.Fields(scopes) {
		if s == "mcp" || s == "*" {
			return true
		}
	}
	return false
}

// isWebSession: tok is a live browser login of sub. The JWT alone cannot say so
// (an OAuth access token and a tenant run's bearer have the same audience and
// shape), so the proof is the `sessions` row the login wrote for this jti. Tokens
// minted for other uses have no row, or a row with another client_id.
func isWebSession(tok, sub string) (bool, error) {
	claims, err := common.VerifyJWTFor(tok, common.AudienceEcosystem)
	if err != nil || claims.ID == "" || claims.Subject != sub || claims.RunClaims != (common.RunClaims{}) {
		return false, nil
	}
	for _, s := range strings.Fields(claims.Scopes) {
		if s == "openid" { // every OAuth token has it, no login does, whatever the client is called
			return false, nil
		}
	}
	if common.DB == nil {
		return false, errors.New("no database")
	}
	var row models.Session
	// Find, not First: no row is an ordinary answer here, not something to log.
	res := common.DB.Where("jti = ?", claims.ID).Limit(1).Find(&row)
	if res.Error != nil || res.RowsAffected == 0 {
		return false, res.Error
	}
	return row.UserID == sub && row.ClientID == webSessionClientID && row.RevokedAt == nil && row.ExpiresAt.After(time.Now()), nil
}

// ── shapes ───────────────────────────────────────────────────────────────────

type terminalRec struct {
	TerminalID      string `json:"terminal_id"`
	Name            string `json:"name"`
	Machine         string `json:"machine"`
	ProjectDir      string `json:"project_dir"`
	ClaudeSessionID string `json:"claude_session_id"`
	Ref             string `json:"ref"`
	State           string `json:"state"`
	PluginVersion   string `json:"plugin_version"`
	LastSeen        string `json:"last_seen"`
}

type workPR struct {
	Repo   string `json:"repo"`
	Number int    `json:"number"`
	State  string `json:"state"`
	Checks string `json:"checks"`
	URL    string `json:"url"`
}

type workStatus struct {
	PRs        []workPR `json:"prs"`
	PreviewURL *string  `json:"preview_url"`
	AsOf       string   `json:"as_of"`
	// Ids from the app's repos.yaml (keepRepoIDs); the first is the session's main repository.
	Repos []string `json:"repos,omitempty"`
}

type terminalRequest struct {
	ID  string `json:"id"`
	Ref string `json:"ref"`
}

type heartbeatBody struct {
	terminalRec
	Work *workStatus `json:"work"`
}

var (
	terminalStates   = map[string]bool{"idle": true, "busy": true, "waiting": true}
	requestStatuses  = map[string]bool{"done": true, "refused": true, "cancelled": true}
	workChecks       = map[string]bool{"passing": true, "failing": true, "running": true, "none": true}
	workPRStateRe    = regexp.MustCompile(`^[a-z_]{1,16}$`)
	errTerminalsFull = errors.New("too many terminals")
)

// cleanLabel makes a client string safe to show: no control or invisible
// characters, at most n characters.
func cleanLabel(s string, n int) string {
	return clipRunes(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s), n)
}

// webURL keeps an https link and drops anything else: it becomes an href.
func webURL(s string) string {
	if strings.HasPrefix(s, "https://") && len(s) <= 500 && printable(s) && !strings.Contains(s, " ") {
		return s
	}
	return ""
}

// canonicalUUID accepts the 36-character form only, in lower case.
func canonicalUUID(s string) (string, bool) {
	if len(s) != 36 || uuid.Validate(s) != nil {
		return "", false
	}
	return strings.ToLower(s), true
}

// check validates and cleans a heartbeat; the message is for the person.
func (b *heartbeatBody) check(now time.Time) string {
	id, valid := canonicalUUID(b.TerminalID)
	if !valid {
		return "terminal_id must be a UUID"
	}
	b.TerminalID = id
	if !terminalStates[b.State] {
		return `state must be "idle", "busy" or "waiting"`
	}
	if b.ClaudeSessionID != "" && !claudeSessionIDOK(b.ClaudeSessionID) {
		return "claude_session_id must be a UUID or empty"
	}
	if b.ProjectDir != "" && !absPathOK(b.ProjectDir) {
		return "project_dir must be a full path of at most 1024 characters"
	}
	b.Name = cleanLabel(b.Name, 128)
	b.Machine = cleanLabel(b.Machine, 128)
	b.PluginVersion = cleanLabel(b.PluginVersion, 32)
	b.LastSeen = now.UTC().Format(time.RFC3339)
	return ""
}

// reportTime reads a report's as_of; none is now. A time in the future is taken as
// now, so a machine with a wrong clock cannot block later reports.
func reportTime(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return now, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.After(now) {
		return now, err
	}
	return t, nil
}

// clean normalizes a work report and returns its time; the message is for the
// person.
func (w *workStatus) clean(now time.Time) (time.Time, string) {
	asOf, err := reportTime(w.AsOf, now)
	if err != nil {
		return now, "work.as_of must be a time like 2026-12-29T10:00:00Z"
	}
	w.AsOf = asOf.UTC().Format(time.RFC3339)
	prs := make([]workPR, 0, len(w.PRs))
	for _, p := range w.PRs {
		if len(prs) == workMaxPRs {
			break
		}
		p.Repo = cleanLabel(p.Repo, 200)
		if p.Repo == "" || p.Number <= 0 {
			continue
		}
		if p.State = strings.ToLower(p.State); !workPRStateRe.MatchString(p.State) {
			p.State = ""
		}
		if !workChecks[p.Checks] {
			p.Checks = "none"
		}
		p.URL = webURL(p.URL)
		prs = append(prs, p)
	}
	w.PRs = prs
	w.Repos = keepRepoIDs(w.Repos, workMaxRepos)
	if w.PreviewURL != nil && webURL(*w.PreviewURL) == "" {
		w.PreviewURL = nil
	}
	return asOf, ""
}

// ── stream frames ────────────────────────────────────────────────────────────

func publishTerminalFrame(sub string, f gin.H) {
	b, _ := json.Marshal(f)
	publishMeStreamFrame(sub, b)
}

func publishTerminal(sub string, rec terminalRec, gone bool) {
	publishTerminalFrame(sub, gin.H{"type": "terminal", "terminal": rec, "gone": gone})
}

// publishGone: for a terminal that timed out only its id is still known.
func publishGone(sub string, ids []string, except string) {
	for _, id := range ids {
		if id != except {
			publishTerminalFrame(sub, gin.H{"type": "terminal", "terminal": gin.H{"terminal_id": id}, "gone": true})
		}
	}
}

func publishTerminalRequest(sub, terminalID, requestID, status, reason string) {
	publishTerminalFrame(sub, gin.H{"type": "terminal_request", "terminal_id": terminalID,
		"request_id": requestID, "status": status, "reason": reason})
}

// ── access to a ref ──────────────────────────────────────────────────────────

// plainRefSource hides liveRefSource's optional capabilities (branch check, notes
// file): deciding access does not need those extra reads.
type plainRefSource struct{ refSource }

// terminalRefResolve says whether sub may open p. A var so tests can stand in.
var terminalRefResolve = func(sub string, p parsedRef) error {
	_, err := resolveRefWith(plainRefSource{liveRefSource{}}, sub, p)
	return err
}

// resolveWithin runs terminalRefResolve for at most wait. The lookup itself goes
// on (its HTTP calls have their own limits) and then runs `after`.
func resolveWithin(sub string, p parsedRef, wait time.Duration, after func(error)) (error, bool) {
	done := make(chan error, 1)
	go func() {
		err := errRefNotFound
		defer func() {
			if r := recover(); r != nil { // no gin recovery on this goroutine
				log.Printf("[terminals] ref check panicked: %v", r)
				err = errRefNotFound
			}
			if after != nil {
				after(err)
			}
			done <- err
		}()
		err = terminalRefResolve(sub, p)
	}()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case err := <-done:
		return err, true
	case <-t.C:
		return nil, false
	}
}

// heartbeatRefOK: may sub's terminal say it works on p? Checked at app level (chat
// refs: the chat itself) and remembered in Redis, so the MySQL and xp.io lookups
// behind it run when a terminal changes app, not on every heartbeat. An app that
// exists only in Studio is still the caller's own.
func heartbeatRefOK(ctx context.Context, sub string, p parsedRef) (bool, error) {
	q := p
	if p.Kind != "chat" {
		q = parsedRef{Kind: "app", App: p.App}
	}
	verdict, mine, err := refVerdict(ctx, sub, q.canonical())
	if err != nil {
		return false, err
	}
	if !mine {
		return verdict, nil
	}
	rerr, finished := resolveWithin(sub, q, terminalRefWait, func(e error) {
		saveRefVerdict(sub, q.canonical(), e == nil || errors.Is(e, errRefNoRepo))
	})
	return finished && (rerr == nil || errors.Is(rerr, errRefNoRepo)), nil
}

// ── handlers ─────────────────────────────────────────────────────────────────

func failTerminalStore(c *gin.Context) {
	c.Header("Retry-After", "20")
	fail(c, http.StatusServiceUnavailable, 1503, "terminals are not available right now; try again shortly")
}

func failNoTerminal(c *gin.Context) {
	fail(c, http.StatusNotFound, 1404, "no such terminal: it may have closed")
}

// bindTerminalBody reads a size-capped JSON body; on failure it has answered.
func bindTerminalBody(c *gin.Context, into any) bool {
	return bindCappedBody(c, into, terminalBodyMax)
}

func bindCappedBody(c *gin.Context, into any, limit int64) bool {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
	if err := json.NewDecoder(c.Request.Body).Decode(into); err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			fail(c, http.StatusRequestEntityTooLarge, 1413, fmt.Sprintf("body is over %d KB", limit>>10))
		} else {
			fail(c, http.StatusBadRequest, 1400, "body must be JSON of the documented shape")
		}
		return false
	}
	return true
}

// MeTerminalHeartbeat — POST /me/terminals/heartbeat
func MeTerminalHeartbeat(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOrBrowser)
	if !allowed {
		return
	}
	var b heartbeatBody
	if !bindTerminalBody(c, &b) {
		return
	}
	now := time.Now()
	if msg := b.check(now); msg != "" {
		fail(c, http.StatusBadRequest, 1400, msg)
		return
	}
	var asOf time.Time
	if b.Work != nil {
		var msg string
		if asOf, msg = b.Work.clean(now); msg != "" {
			fail(c, http.StatusBadRequest, 1400, msg)
			return
		}
	}
	var ref parsedRef
	if b.Ref != "" {
		var err error
		if ref, err = parseRef(b.Ref); err != nil {
			fail(c, http.StatusBadRequest, 1400, "ref is not a valid Lumid ref")
			return
		}
		b.Ref = ref.canonical()
		// A ref this terminal already has was checked when it was stored.
		stored, err := storedTerminalRef(c.Request.Context(), sub, b.TerminalID)
		usable := err == nil && stored == b.Ref
		if err == nil && !usable {
			usable, err = heartbeatRefOK(c.Request.Context(), sub, ref)
		}
		if err != nil {
			failTerminalStore(c)
			return
		}
		if !usable {
			// The terminal still counts as open; it just is not on anything we can name.
			b.Ref, ref = "", parsedRef{}
		}
	}
	hb, err := storeHeartbeat(c.Request.Context(), sub, b.terminalRec, now)
	if errors.Is(err, errTerminalsFull) {
		fail(c, http.StatusConflict, 1409, "you already have 50 terminals open; close some first")
		return
	}
	if err != nil {
		failTerminalStore(c)
		return
	}
	publishGone(sub, hb.Gone, b.TerminalID)
	if hb.Changed {
		publishTerminal(sub, b.terminalRec, false)
	}
	if b.Work != nil && ref.Experiment != "" {
		changed, err := storeWork(c.Request.Context(), sub, ref.App, ref.Experiment, *b.Work, asOf, now)
		if err != nil {
			failTerminalStore(c)
			return
		}
		if changed {
			publishTerminalFrame(sub, gin.H{"type": "work", "app": ref.App, "experiment": ref.Experiment, "work": b.Work})
		}
	}
	next := terminalPollSlow
	if hb.StreamOpen {
		next = terminalPollFast
	}
	c.JSON(http.StatusOK, gin.H{"next_poll_sec": next, "request": hb.Request})
}

// MeTerminalsList — GET /me/terminals
func MeTerminalsList(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersOrRun)
	if !allowed {
		return
	}
	list, err := listTerminals(c.Request.Context(), sub, time.Now())
	if err != nil {
		failTerminalStore(c)
		return
	}
	if app := c.GetString(ctxReadingRunApp); app != "" {
		// Every terminal counts as open, but its computer, folder and other apps are not the run's business.
		for i, t := range list {
			list[i] = terminalRec{TerminalID: t.TerminalID, ClaudeSessionID: t.ClaudeSessionID,
				Ref: refForRun(t.Ref, app), State: t.State, LastSeen: t.LastSeen}
		}
	}
	c.JSON(http.StatusOK, gin.H{"terminals": list})
}

// MeTerminalOpen — POST /me/terminals/:id/open
func MeTerminalOpen(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersBrowserOnly)
	if !allowed {
		return
	}
	// The cookie also travels from other *.lum.id pages; a JSON content type makes
	// the browser ask meCORS first, which only lets our own origins through.
	if c.ContentType() != "application/json" {
		fail(c, http.StatusUnsupportedMediaType, 1415, "send JSON")
		return
	}
	id, valid := canonicalUUID(c.Param("id"))
	if !valid {
		failNoTerminal(c)
		return
	}
	var body struct {
		Ref string `json:"ref"`
	}
	if !bindTerminalBody(c, &body) {
		return
	}
	p, err := parseRef(body.Ref)
	if err != nil {
		fail(c, http.StatusBadRequest, 1400, "ref is not a valid Lumid ref")
		return
	}
	alive, err := terminalAlive(c.Request.Context(), sub, id, time.Now())
	if err != nil {
		failTerminalStore(c)
		return
	}
	if !alive {
		failNoTerminal(c)
		return
	}
	rerr, finished := resolveWithin(sub, p, terminalOpenWait, nil)
	if !finished {
		fail(c, http.StatusServiceUnavailable, 1503, "could not check that ref in time; try again")
		return
	}
	if rerr != nil {
		failRefResolve(c, rerr)
		return
	}
	req := terminalRequest{ID: uuid.NewString(), Ref: p.canonical()}
	replaced, found, err := storeRequest(c.Request.Context(), sub, id, req, time.Now())
	if err != nil {
		failTerminalStore(c)
		return
	}
	if !found { // it closed while the ref was being checked
		failNoTerminal(c)
		return
	}
	if replaced != "" {
		publishTerminalRequest(sub, id, replaced, "cancelled", "replaced by a newer request")
	}
	c.JSON(http.StatusOK, gin.H{"request_id": req.ID})
}

// MeTerminalRequestDone — POST /me/terminals/:id/requests/:rid
//
// The first answer counts. A repeat gets the same 200 and sends no second frame.
func MeTerminalRequestDone(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOnly)
	if !allowed {
		return
	}
	id, ok1 := canonicalUUID(c.Param("id"))
	rid, ok2 := canonicalUUID(c.Param("rid"))
	var body struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if !bindTerminalBody(c, &body) {
		return
	}
	if !requestStatuses[body.Status] {
		fail(c, http.StatusBadRequest, 1400, `status must be "done", "refused" or "cancelled"`)
		return
	}
	status, first := "", false
	if ok1 && ok2 {
		var err error
		if status, first, err = finishRequest(c.Request.Context(), sub, id, rid, body.Status); err != nil {
			failTerminalStore(c)
			return
		}
	}
	if status == "" {
		fail(c, http.StatusNotFound, 1404, "no such request: it may have expired")
		return
	}
	if first {
		publishTerminalRequest(sub, id, rid, status, cleanLabel(body.Reason, 200))
	}
	c.JSON(http.StatusOK, gin.H{"status": status})
}

// MeTerminalDelete — DELETE /me/terminals/:id
func MeTerminalDelete(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOrBrowser)
	if !allowed {
		return
	}
	id, valid := canonicalUUID(c.Param("id"))
	if !valid {
		failNoTerminal(c)
		return
	}
	rec, pending, found, err := deleteTerminal(c.Request.Context(), sub, id, time.Now())
	if err != nil {
		failTerminalStore(c)
		return
	}
	if !found {
		failNoTerminal(c)
		return
	}
	publishTerminal(sub, rec, true)
	if pending != "" {
		publishTerminalRequest(sub, id, pending, "cancelled", "the terminal closed")
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// MeAppWork — GET /me/apps/:app/work. Always the caller's own reports; an app with
// none (or one the caller does not have) is an empty map.
func MeAppWork(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersOrRun)
	if !allowed {
		return
	}
	app := c.Param("app")
	if !refSlugRe.MatchString(app) {
		fail(c, http.StatusNotFound, 1404, "no such app")
		return
	}
	if run := c.GetString(ctxReadingRunApp); run != "" && run != app {
		fail(c, http.StatusForbidden, 1403, "a run may only read the work of its own app")
		return
	}
	work, err := listWork(c.Request.Context(), sub, app, time.Now())
	if err != nil {
		failTerminalStore(c)
		return
	}
	var runs map[string]workDelivery
	if hasWorkPR(work) && userIsAdmin(sub) {
		runs = deliveryRuns()
	}
	c.JSON(http.StatusOK, gin.H{"work": workViews(work, runs)})
}
