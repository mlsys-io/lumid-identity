package handler

// Repository status of an app (docs/architecture/CLAUDE-CODE.md section 12.9): what
// the Lumid plugin saw with the person's own `gh`, kept so Studio can show it.
//
//	PUT /me/apps/:app/repos   PAT with mcp
//	GET /me/apps/:app/repos   PAT with mcp, or browser
//
// Like a work report it is the caller's own word, stored under the caller's sub and
// shown to nobody else. Titles and names come from repositories: untrusted text,
// cleaned and capped here, never followed.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"

	"lumid_identity/internal/common"
)

const (
	reposMax       = 60
	reposBytesMax  = 128 << 10
	reposMaxFailed = 10
)

var (
	repoIDRe         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
	repoHealthStates = map[string]bool{"ok": true, "failing": true, "unknown": true}
)

// keepRepoIDs returns the usable ids in their order, at most n. An id is also a
// folder name, so two that differ only in case count as one: the first is kept, as written.
func keepRepoIDs(ids []string, n int) []string {
	var kept []string
	seen := map[string]bool{}
	for _, id := range ids {
		k := strings.ToLower(id)
		if len(kept) < n && repoIDRe.MatchString(id) && !strings.Contains(id, "..") && !seen[k] {
			seen[k] = true
			kept = append(kept, id)
		}
	}
	return kept
}

type repoPR struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Checks string `json:"checks"`
	URL    string `json:"url"`
	Branch string `json:"branch"`
}

type repoRelease struct {
	Tag string `json:"tag"`
	At  string `json:"at"`
}

type repoHealth struct {
	State   string   `json:"state"`
	Failing []string `json:"failing"`
}

type repoStatus struct {
	Head        string       `json:"head"`
	Checks      string       `json:"checks"`
	PRs         []repoPR     `json:"prs"`
	LastRelease *repoRelease `json:"last_release"`
	Unreleased  *int         `json:"unreleased"`
	Live        string       `json:"live"`
	Health      repoHealth   `json:"health"`
}

type repoReport struct {
	AsOf  *string               `json:"as_of"` // null: nothing was ever reported
	Repos map[string]repoStatus `json:"repos"`
}

// clean normalizes a report and returns its time; an entry that is not a repository
// id is dropped.
func (r *repoReport) clean(now time.Time) (time.Time, error) {
	given := ""
	if r.AsOf != nil {
		given = *r.AsOf
	}
	asOf, err := reportTime(given, now)
	if err != nil {
		return now, err
	}
	at := asOf.UTC().Format(time.RFC3339)
	r.AsOf = &at
	ids := make([]string, 0, len(r.Repos))
	for id := range r.Repos {
		ids = append(ids, id)
	}
	sort.Strings(ids) // the same ones are kept every time
	kept := map[string]repoStatus{}
	for _, id := range keepRepoIDs(ids, reposMax) {
		s := r.Repos[id]
		s.clean()
		kept[id] = s
	}
	r.Repos = kept
	return asOf, nil
}

func (s *repoStatus) clean() {
	if !deliveryFullRe.MatchString(s.Head) {
		s.Head = ""
	}
	if !workChecks[s.Checks] {
		s.Checks = "none"
	}
	prs := make([]repoPR, 0, min(len(s.PRs), workMaxPRs))
	for _, p := range s.PRs {
		if len(prs) == workMaxPRs {
			break
		}
		p.State = strings.ToLower(p.State)
		if p.Number <= 0 || p.State == "closed" || p.State == "merged" {
			continue
		}
		if !workPRStateRe.MatchString(p.State) {
			p.State = ""
		}
		if !workChecks[p.Checks] {
			p.Checks = "none"
		}
		p.Title = cleanLabel(p.Title, 200)
		p.Branch = cleanLabel(p.Branch, 200)
		p.URL = webURL(p.URL)
		prs = append(prs, p)
	}
	s.PRs = prs
	if s.LastRelease != nil {
		s.LastRelease.Tag = cleanLabel(s.LastRelease.Tag, 100)
		if _, err := time.Parse(time.RFC3339, s.LastRelease.At); err != nil {
			s.LastRelease.At = ""
		}
		if s.LastRelease.Tag == "" {
			s.LastRelease = nil
		}
	}
	if s.Unreleased != nil && *s.Unreleased < 0 {
		s.Unreleased = nil
	}
	s.Live = cleanLabel(s.Live, 200)
	if !repoHealthStates[s.Health.State] {
		s.Health.State = "unknown"
	}
	failing := []string{}
	for _, name := range s.Health.Failing {
		if name = cleanLabel(name, 100); name != "" && len(failing) < reposMaxFailed {
			failing = append(failing, name)
		}
	}
	s.Health.Failing = failing
}

// ── store ────────────────────────────────────────────────────────────────────

func reposKey(sub, app string) string { return "me:repos:" + sub + ":" + app }

// KEYS repos | ARGV asof json ttl
var reposStoreScript = redis.NewScript(`
local val = ARGV[1] .. '|' .. ARGV[2]
local old = redis.call('GET', KEYS[1])
if old and tonumber(string.match(old, '^(%d+)|')) > tonumber(ARGV[1]) then return {0} end
redis.call('SET', KEYS[1], val, 'PX', ARGV[3])
if old == val then return {0} end
return {1}`)

// storeRepos keeps the report with the newest as_of.
func storeRepos(ctx context.Context, sub, app string, js []byte, asOf time.Time) (changed bool, err error) {
	r, err := termEval(ctx, reposStoreScript, []string{reposKey(sub, app)},
		strconv.FormatInt(max(asOf.UnixMilli(), 0), 10), js, workTTL.Milliseconds())
	return err == nil && len(r) == 1 && luaInt(r[0]) == 1, err
}

func loadRepos(ctx context.Context, sub, app string) (repoReport, error) {
	none := repoReport{Repos: map[string]repoStatus{}}
	if common.Redis == nil {
		return none, errNoRedis
	}
	ctx, cancel := context.WithTimeout(ctx, terminalRedisWait)
	defer cancel()
	raw, err := common.Redis.Get(ctx, reposKey(sub, app)).Result()
	if errors.Is(err, redis.Nil) {
		return none, nil
	}
	if err != nil {
		return none, err
	}
	_, js, _ := strings.Cut(raw, "|")
	var out repoReport
	if json.Unmarshal([]byte(js), &out) != nil || out.Repos == nil {
		return none, nil
	}
	return out, nil
}

// ── handlers ─────────────────────────────────────────────────────────────────

// MeAppReposPut — PUT /me/apps/:app/repos
func MeAppReposPut(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOnly)
	if !allowed {
		return
	}
	app := c.Param("app")
	if !refSlugRe.MatchString(app) {
		fail(c, http.StatusNotFound, 1404, "no such app")
		return
	}
	var b repoReport
	if !bindCappedBody(c, &b, reposBytesMax) {
		return
	}
	asOf, err := b.clean(time.Now())
	if err != nil {
		fail(c, http.StatusBadRequest, 1400, "as_of must be a time like 2026-12-29T10:00:00Z")
		return
	}
	// Only for an app the caller has: otherwise one token could fill Redis with made-up names.
	usable, err := heartbeatRefOK(c.Request.Context(), sub, parsedRef{Kind: "app", App: app})
	if err != nil {
		failTerminalStore(c)
		return
	}
	if !usable {
		fail(c, http.StatusNotFound, 1404, "no such app, or it could not be checked yet; try again later")
		return
	}
	js, err := json.Marshal(b)
	if err != nil || len(js) > reposBytesMax { // escaping can make it longer than what was sent
		fail(c, http.StatusRequestEntityTooLarge, 1413, "the report is over 128 KB")
		return
	}
	changed, err := storeRepos(c.Request.Context(), sub, app, js, asOf)
	if err != nil {
		failTerminalStore(c)
		return
	}
	if changed {
		// Only the news that there is one: a report is too big for a stream frame.
		publishTerminalFrame(sub, gin.H{"type": "repos", "app": app, "as_of": b.AsOf})
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// MeAppRepos — GET /me/apps/:app/repos. The caller's own report; an app without one
// (or one the caller does not have) is empty.
func MeAppRepos(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOrBrowser)
	if !allowed {
		return
	}
	app := c.Param("app")
	if !refSlugRe.MatchString(app) {
		fail(c, http.StatusNotFound, 1404, "no such app")
		return
	}
	report, err := loadRepos(c.Request.Context(), sub, app)
	if err != nil {
		failTerminalStore(c)
		return
	}
	c.JSON(http.StatusOK, report)
}
