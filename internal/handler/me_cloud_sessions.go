package handler

// Cloud sessions (docs/architecture/CLAUDE-CODE.md section 12.7): a Claude Code
// conversation that its owner moved into one of their sandboxes, to go on while
// their computer is off.
//
//	POST   /me/cloud-sessions            PAT with mcp            -> the session and its token, once
//	GET    /me/cloud-sessions            PAT with mcp, or browser
//	POST   /me/cloud-sessions/:id/state  the session's own token ONLY
//	DELETE /me/cloud-sessions/:id        PAT with mcp, or browser; the token stops working
//
// Identity never sees the conversation: the plugin moves it with the person's own
// token. What it adds is a token that is safe to put into a sandbox (it can use
// Claude and nothing else, and dies with the session), one place that says where
// the session is, and sleep: when nothing happens there any more it shortens that
// sandbox's timer (me_cloud_job.go), since the plugin cannot while its computer is off.
//
// Five at a time for each person, one for each conversation. Redis, a hash for each
// of five places; the first has the key from when there was only one, so that its
// session goes on, also while an older identity still answers beside this one:
//
//	me:cloud:<sub>, me:cloud:<sub>:2 to :5
//	                {id, tok: token row id, rec: JSON, state, needs, seen,
//	                 quiet: ms since when it does nothing, ask: ms, no sleep is asked for before}
//
// It outlives the token by 30 days, as the paused sandbox does, so that a session
// nobody fetched can still be found. If Redis loses it, the token still ends by itself.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"lumid_identity/internal/common"
	"lumid_identity/models"
)

const (
	cloudSessionLife   = 8 * time.Hour
	cloudSandboxKept   = 30 * 24 * time.Hour // the plugin's paused_retention_s
	cloudSessionKept   = cloudSessionLife + cloudSandboxKept
	cloudSessionSource = "cloud_session"
	cloudPlaces        = 5
	cloudBeatSec       = 60
)

var (
	// The model routes only. Notes were saved before the conversation left, and
	// code travels with the plugin, so nothing in the sandbox needs git or the tools.
	cloudSessionScopes = []string{scopeModelOnly}
	cloudSandboxIDRe   = regexp.MustCompile(`^[a-z0-9]{8,64}$`)
	// ended: Claude stopped there (it finished, failed, or its time ran out).
	cloudStates = map[string]bool{"starting": true, "busy": true, "waiting": true, "idle": true, "ended": true}
)

func registerCloudSessionRoutes(v1 *gin.RouterGroup) {
	g := v1.Group("/me/cloud-sessions", meRateLimitWith("rl:me:", rateLimitN(), terminalRedisWait),
		func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() })
	g.POST("", MeCloudSessionStart)
	g.GET("", MeCloudSessionGet)
	g.POST("/:id/state", MeCloudSessionState)
	g.DELETE("/:id", MeCloudSessionEnd)
	registerCloudStandbyRoutes(v1)
}

type cloudSession struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Ref             string `json:"ref"`
	ClaudeSessionID string `json:"claude_session_id"`
	SandboxID       string `json:"sandbox_id"`
	Machine         string `json:"machine"` // where it came from
	StartedAt       string `json:"started_at"`
	EndsAt          string `json:"ends_at"`
	State           string `json:"state"`
	Needs           string `json:"needs"` // what it waits for, such as a tool's name
	LastSeen        string `json:"last_seen"`
	// The sandbox is kept for 30 days from when it fell asleep, so never less than this.
	KeptUntil string `json:"kept_until,omitempty"`
	Silent    bool   `json:"silent,omitempty"`    // said to work, but not heard from
	ByItself  bool   `json:"by_itself,omitempty"` // lum.id started it from a standby
}

// ── store ────────────────────────────────────────────────────────────────────

// cloudWatchKey is the set of everybody the job has to look at (me_cloud_job.go).
const cloudWatchKey = "me:cloud:watch"

func cloudKey(sub string) string { return "me:cloud:" + sub }

// cloudKeys are the KEYS of every script here: [1] to [5] sessions, [6] the watch set,
// [7] to [11] standbys (me_cloud_standby.go), [12] the person's terminals.
func cloudKeys(sub string) []string {
	keys := []string{cloudKey(sub)}
	for i := 2; i <= cloudPlaces; i++ {
		keys = append(keys, fmt.Sprintf("%s:%d", cloudKey(sub), i))
	}
	keys = append(keys, cloudWatchKey)
	for i := 1; i <= cloudPlaces; i++ {
		keys = append(keys, fmt.Sprintf("me:standby:%s:%d", sub, i))
	}
	return append(keys, termIdxKey(sub))
}

const cloudRead = `
local function read(k)
  local h = redis.call('HMGET', k, 'id', 'tok', 'rec', 'state', 'needs', 'seen', 'time_up')
  for i = 1, 7 do h[i] = h[i] or '' end
  return h
end
local function all()
  local out = {}
  for i = 1, 5 do if redis.call('EXISTS', KEYS[i]) == 1 then out[#out + 1] = read(KEYS[i]) end end
  return out
end
local function place(id)
  for i = 1, 5 do if redis.call('HGET', KEYS[i], 'id') == id then return KEYS[i] end end
end
-- The place, from KEYS[from] on, of the record of a conversation.
local function talk(from, conversation)
  for i = from, from + 4 do
    local rec = redis.call('HGET', KEYS[i], 'rec')
    if rec and cjson.decode(rec).claude_session_id == conversation then return KEYS[i] end
  end
end
`

var (
	// ARGV id rec state seen ttl sub conversation : those that are there, when it cannot start
	cloudStartScript = redis.NewScript(cloudRead + `
local free
for i = 1, 5 do if redis.call('EXISTS', KEYS[i]) == 0 then free = free or KEYS[i] end end
if not free or talk(1, ARGV[7]) then return all() end
redis.call('HSET', free, 'id', ARGV[1], 'rec', ARGV[2], 'state', ARGV[3], 'seen', ARGV[4])
redis.call('PEXPIRE', free, ARGV[5])
redis.call('SADD', KEYS[6], ARGV[6])
return {}`)
	// ARGV sub : reading also puts a session from before the job under its eyes
	cloudListScript = redis.NewScript(cloudRead + `
local out = all()
local some = #out > 0
for i = 7, 11 do some = some or redis.call('EXISTS', KEYS[i]) == 1 end
redis.call(some and 'SADD' or 'SREM', KEYS[6], ARGV[1])
return out`)
	// ARGV id tok : nothing when it was ended in the meantime
	cloudTokenScript = redis.NewScript(cloudRead + `
local k = place(ARGV[1])
if not k then return {} end
redis.call('HSET', k, 'tok', ARGV[2])
return {1}`)
	// ARGV id tok state needs seen now is_time_up : the fields as they are now, and whether they changed
	//
	// Asleep stays until it works again: the sandbox goes on for a minute after it was asked.
	cloudStateScript = redis.NewScript(cloudRead + `
local k = place(ARGV[1])
local old = k and read(k)
if not k or old[2] ~= ARGV[2] then return {} end
redis.call('HSET', k, 'seen', ARGV[5])
local works = ARGV[3] == 'busy' or ARGV[3] == 'starting'
local changed = 0
if works or old[4] ~= 'asleep' then
  if old[4] ~= ARGV[3] or old[5] ~= ARGV[4] then
    changed = 1
    redis.call('HSET', k, 'state', ARGV[3], 'needs', ARGV[4])
  end
  if works or changed == 1 then redis.call('HDEL', k, 'quiet', 'ask') end
  if not works then redis.call('HSETNX', k, 'quiet', ARGV[6]) end
  redis.call('HSET', k, 'time_up', ARGV[7])
end
local now = read(k)
now[#now + 1] = changed
return now`)
	// ARGV id : a person ended it, so its standby waits for a terminal before it starts another
	cloudEndScript = redis.NewScript(cloudRead + `
local k = place(ARGV[1])
if not k then return {} end
local old = read(k)
local standby = talk(7, cjson.decode(old[3]).claude_session_id)
if standby then redis.call('HSET', standby, 'armed', '0', 'session', '') end
redis.call('DEL', k)
return old`)
)

// cloudFrom reads a script's answer; found is false for an empty one.
func cloudFrom(r []any) (s cloudSession, tokenID string, found bool) {
	if len(r) < 6 || json.Unmarshal([]byte(luaStr(r[2])), &s) != nil {
		return cloudSession{}, "", false
	}
	s.State, s.Needs, s.LastSeen = luaStr(r[3]), luaStr(r[4]), luaStr(r[5])
	return s, luaStr(r[1]), true
}

// heldSession is a session with the id of its token's row.
type heldSession struct {
	cloudSession
	tokenID  string
	isTimeUp bool // it would have gone on, but its 8 hours were over
}

// cloudSessions is a script's list, newest first.
func cloudSessions(r []any) []heldSession {
	out := make([]heldSession, 0, len(r))
	for _, v := range r {
		f, _ := v.([]any)
		if s, tok, found := cloudFrom(f); found {
			out = append(out, heldSession{s, tok, luaStr(f[6]) == "1"})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].StartedAt > out[j].StartedAt })
	return out
}

func listCloudSessions(ctx context.Context, sub string) ([]heldSession, error) {
	r, err := termEval(ctx, cloudListScript, cloudKeys(sub), sub)
	return cloudSessions(r), err
}

// publishCloudSession: a nil session is the end of the one with that id.
func publishCloudSession(sub, id string, s *cloudSession) {
	publishTerminalFrame(sub, gin.H{"type": "cloud_session", "session": s, "id": id})
}

// flag is how a yes or no reaches a script.
func flag(is bool) string {
	if is {
		return "1"
	}
	return "0"
}

func failCloudStore(c *gin.Context) {
	c.Header("Retry-After", "20")
	fail(c, http.StatusServiceUnavailable, 1503, "cloud sessions are not available right now; try again shortly")
}

func failNoCloudSession(c *gin.Context) {
	fail(c, http.StatusNotFound, 1404, "no such cloud session: it may have ended")
}

// revokeCloudToken is by id AND source, so that no token of another kind can be hit by it.
func revokeCloudToken(ctx context.Context, sub, tokenID string) error {
	if tokenID == "" {
		return nil
	}
	return common.DB.WithContext(ctx).Model(&models.Token{}).
		Where("id = ? AND user_id = ? AND source IN ? AND revoked_at IS NULL", tokenID, sub, []string{cloudSessionSource, cloudSleepSource}).
		Update("revoked_at", gorm.Expr("NOW()")).Error
}

// cloudRef is the ref to keep; one the person cannot name is left out, as for a
// terminal. answered: it refused.
func cloudRef(c *gin.Context, sub, said string) (ref string, answered bool) {
	if said == "" {
		return "", false
	}
	p, err := parseRef(said)
	if err != nil {
		fail(c, http.StatusBadRequest, 1400, "ref is not a valid Lumid ref")
		return "", true
	}
	usable, err := heartbeatRefOK(c.Request.Context(), sub, p)
	if err != nil {
		failCloudStore(c)
		return "", true
	}
	if usable {
		ref = p.canonical()
	}
	return ref, false
}

// ── handlers ─────────────────────────────────────────────────────────────────

// MeCloudSessionStart — POST /me/cloud-sessions {sandbox_id, claude_session_id, ref, name, machine}
//
// The sandbox exists already, so a session never points at nothing.
func MeCloudSessionStart(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOnly)
	if !allowed {
		return
	}
	var b struct {
		SandboxID       string `json:"sandbox_id"`
		ClaudeSessionID string `json:"claude_session_id"`
		Ref             string `json:"ref"`
		Name            string `json:"name"`
		Machine         string `json:"machine"`
	}
	if !bindTerminalBody(c, &b) {
		return
	}
	sid, valid := canonicalUUID(b.ClaudeSessionID)
	switch {
	case !cloudSandboxIDRe.MatchString(b.SandboxID):
		fail(c, http.StatusBadRequest, 1400, "sandbox_id is not a sandbox id")
		return
	case !valid:
		fail(c, http.StatusBadRequest, 1400, "claude_session_id must be a UUID")
		return
	}
	ref, answered := cloudRef(c, sub, b.Ref)
	if answered {
		return
	}
	if !checkPATMintRate(c.Request.Context(), sub) {
		fail(c, http.StatusTooManyRequests, 1429, "too many new tokens in the last hour; try again later")
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	ends := now.Add(cloudSessionLife)
	s := cloudSession{
		ID: uuid.NewString(), Name: cleanLabel(b.Name, 80), Ref: ref, ClaudeSessionID: sid, SandboxID: b.SandboxID,
		Machine: cleanLabel(b.Machine, 128), StartedAt: now.Format(time.RFC3339), EndsAt: ends.Format(time.RFC3339),
		State: "starting", LastSeen: now.Format(time.RFC3339), KeptUntil: now.Add(cloudSandboxKept).Format(time.RFC3339),
	}
	if s.Name == "" {
		s.Name = "session"
	}
	rec, _ := json.Marshal(s)
	// The place is taken before the token is made, so that two at once cannot both get one.
	r, err := termEval(c.Request.Context(), cloudStartScript, cloudKeys(sub),
		s.ID, rec, s.State, s.LastSeen, cloudSessionKept.Milliseconds(), sub, sid)
	if err != nil {
		failCloudStore(c)
		return
	}
	if old := cloudSessions(r); len(old) > 0 {
		first, msg := old[0], "you already have five sessions in the cloud: bring one back or end it first"
		for _, o := range old {
			if o.ClaudeSessionID == sid {
				first, msg = o, "this conversation is in the cloud already: bring it back or end it first"
			}
		}
		c.JSON(http.StatusConflict, gin.H{"ret_code": 1409, "message": msg, "session": first, "sessions": old})
		return
	}
	giveUp := func() { // not the request's context: it may be what ended
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = termEval(ctx, cloudEndScript, cloudKeys(sub), s.ID)
	}
	tok, row, err := mintPATForUser(sub, "Cloud session: "+s.Name, cloudSessionScopes, &ends, cloudSessionSource)
	if err != nil {
		log.Printf("[cloud-session] mint: %v", err)
		giveUp()
		fail(c, http.StatusInternalServerError, 1500, "could not make the session's token; nothing was started")
		return
	}
	r, err = termEval(c.Request.Context(), cloudTokenScript, cloudKeys(sub), s.ID, row.ID)
	if err != nil || len(r) == 0 {
		giveUp()
		if rerr := revokeCloudToken(context.Background(), sub, row.ID); rerr != nil {
			log.Printf("[cloud-session] token %s not revoked: %v", row.ID, rerr)
		}
		failCloudStore(c)
		return
	}
	publishCloudSession(sub, s.ID, &s)
	c.JSON(http.StatusCreated, gin.H{"session": s, "token": tok, "next_state_sec": cloudBeatSec})
}

// MeCloudSessionGet — GET /me/cloud-sessions -> {session: null | {...}, sessions: [...]}
//
// Newest first. session is the first of them, for a plugin or a Studio from when
// there was only one.
func MeCloudSessionGet(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersOrRun)
	if !allowed {
		return
	}
	list, err := listCloudSessions(c.Request.Context(), sub)
	if err != nil {
		failCloudStore(c)
		return
	}
	out := make([]cloudSession, 0, len(list))
	for _, h := range list {
		s := h.cloudSession
		s.Silent = (s.State == "busy" || s.State == "starting") && cloudUnheard(s, time.Now()) > cloudSilentAfter
		if app := c.GetString(ctxReadingRunApp); app != "" { // as for terminals
			s = cloudSession{ID: s.ID, ClaudeSessionID: s.ClaudeSessionID, Ref: refForRun(s.Ref, app), State: s.State,
				StartedAt: s.StartedAt, EndsAt: s.EndsAt, LastSeen: s.LastSeen, Silent: s.Silent}
		}
		out = append(out, s)
	}
	var first *cloudSession
	if len(out) > 0 {
		first = &out[0]
	}
	c.JSON(http.StatusOK, gin.H{"session": first, "sessions": out})
}

// cloudSessionCaller accepts the one token that was made for a cloud session.
func cloudSessionCaller(c *gin.Context) (*models.Token, bool) {
	tok := bearerToken(c)
	if !strings.HasPrefix(tok, patCleartextPrefix) {
		fail(c, http.StatusForbidden, 1403, "only the cloud session itself may do this")
		return nil, false
	}
	row, valid := lookupPAT(tok)
	if !valid {
		fail(c, http.StatusUnauthorized, 1003, "not authenticated")
		return nil, false
	}
	if row.Source != cloudSessionSource {
		fail(c, http.StatusForbidden, 1403, "only the cloud session itself may do this")
		return nil, false
	}
	return row, true
}

// MeCloudSessionState — POST /me/cloud-sessions/:id/state {state, needs, time_up}
//
// The sandbox runs whatever Claude runs there, so this is untrusted: it can change
// two words of its own session and nothing else. 401 or 404 tells it to stop.
func MeCloudSessionState(c *gin.Context) {
	row, allowed := cloudSessionCaller(c)
	if !allowed {
		return
	}
	var b struct {
		State  string `json:"state"`
		Needs  string `json:"needs"`
		TimeUp bool   `json:"time_up"`
	}
	if !bindTerminalBody(c, &b) {
		return
	}
	if !cloudStates[b.State] {
		fail(c, http.StatusBadRequest, 1400, `state must be "starting", "busy", "waiting", "idle" or "ended"`)
		return
	}
	if b.Needs = cleanLabel(b.Needs, 80); b.State != "waiting" {
		b.Needs = ""
	}
	id, valid := canonicalUUID(c.Param("id"))
	if !valid {
		failNoCloudSession(c)
		return
	}
	now := time.Now()
	r, err := termEval(c.Request.Context(), cloudStateScript, cloudKeys(row.UserID), id, row.ID, b.State, b.Needs,
		now.UTC().Format(time.RFC3339), now.UnixMilli(), flag(b.TimeUp && b.State == "ended"))
	if err != nil {
		failCloudStore(c)
		return
	}
	s, _, found := cloudFrom(r)
	if !found {
		failNoCloudSession(c)
		return
	}
	if luaInt(r[len(r)-1]) == 1 {
		publishCloudSession(row.UserID, s.ID, &s)
	}
	c.JSON(http.StatusOK, gin.H{"next_state_sec": cloudBeatSec})
}

// MeCloudSessionEnd — DELETE /me/cloud-sessions/:id
//
// The token goes first: if that fails the session is still listed, and the person
// can try again. The sandbox is the plugin's to delete; a browser has none beside
// it, so there the sandbox is at least put to sleep.
func MeCloudSessionEnd(c *gin.Context) {
	sub, allowed := terminalCaller(c, callersPATOrBrowser)
	if !allowed {
		return
	}
	id, valid := canonicalUUID(c.Param("id"))
	if !valid {
		failNoCloudSession(c)
		return
	}
	ctx := c.Request.Context()
	list, err := listCloudSessions(ctx, sub)
	if err != nil {
		failCloudStore(c)
		return
	}
	i := slices.IndexFunc(list, func(h heldSession) bool { return h.ID == id })
	if i < 0 {
		failNoCloudSession(c)
		return
	}
	s, tokenID := list[i], list[i].tokenID
	if err := revokeCloudToken(ctx, sub, tokenID); err != nil {
		if !errors.Is(err, context.Canceled) {
			log.Printf("[cloud-session] token %s not revoked: %v", tokenID, err)
		}
		fail(c, http.StatusInternalServerError, 1500, "could not stop the session's token; try again")
		return
	}
	r, err := termEval(ctx, cloudEndScript, cloudKeys(sub), id)
	if err != nil {
		failCloudStore(c)
		return
	}
	if _, late, _ := cloudFrom(r); late != tokenID { // its token was made between the two reads
		if err := revokeCloudToken(ctx, sub, late); err != nil {
			log.Printf("[cloud-session] token %s not revoked: %v", late, err)
		}
	}
	publishCloudSession(sub, id, nil)
	if s.State != "asleep" && !strings.HasPrefix(bearerToken(c), patCleartextPrefix) {
		inCloudWork(func() { sleepEndedSandbox(sub, s.SandboxID) })
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "sandbox_id": s.SandboxID})
}
